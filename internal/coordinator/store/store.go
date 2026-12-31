// Package store persists coordinator state in SQLite (modernc.org/sqlite,
// CGo-free). Single write connection to avoid SQLITE_BUSY; reads share it —
// at homelab scale contention is irrelevant.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kaidstor/home-kai/internal/text"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound           = errors.New("store: not found")
	ErrLockBindingChanged = errors.New("store: lock binding changed")
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS nodes (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    os               TEXT NOT NULL DEFAULT '',
    arch             TEXT NOT NULL DEFAULT '',
    role             TEXT NOT NULL DEFAULT 'node',
    wg_pubkey        TEXT NOT NULL UNIQUE,
    wg_listen_port   INTEGER NOT NULL DEFAULT 0,
    overlay_ip       TEXT NOT NULL UNIQUE,
    dns_name         TEXT NOT NULL DEFAULT '',
    auth_secret_hash TEXT NOT NULL,
    created_at       TIMESTAMP NOT NULL,
    last_seen        TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS nodes_auth_secret_hash ON nodes(auth_secret_hash);
CREATE TABLE IF NOT EXISTS enroll_tokens (
    token_hash TEXT PRIMARY KEY,
    name_hint  TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMP NOT NULL,
    used_at    TIMESTAMP
);
CREATE TABLE IF NOT EXISTS static_peers (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    wg_pubkey  TEXT NOT NULL UNIQUE,
    wg_privkey TEXT NOT NULL,
    overlay_ip TEXT NOT NULL UNIQUE,
    dns_name   TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
    node_id    TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('local','observed')),
    addr       TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    PRIMARY KEY (node_id, kind, addr)
);
CREATE TABLE IF NOT EXISTS publishes (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    listen_port INTEGER NOT NULL UNIQUE,
    target      TEXT NOT NULL,
    created_at  TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    src_tags   TEXT NOT NULL DEFAULT '',
    dst_tags   TEXT NOT NULL DEFAULT '',
    protocol   TEXT NOT NULL DEFAULT 'any',
    ports      TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TIMESTAMP NOT NULL,
    kind       TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT '',
    message    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_id_desc ON events(id DESC);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('netmap_version', '1');
`)
	if err != nil {
		return err
	}
	// Columns added after the first release (SQLite has no ADD COLUMN IF NOT
	// EXISTS — probe the schema instead).
	for _, ddl := range []string{
		`ALTER TABLE nodes ADD COLUMN routes_advertised TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN routes_enabled TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN lock_sig TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE static_peers ADD COLUMN lock_sig TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN approved INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE nodes ADD COLUMN tags TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE static_peers ADD COLUMN tags TEXT NOT NULL DEFAULT ''`,
	} {
		if err := s.addColumnIfMissing(ddl); err != nil {
			return err
		}
	}
	return nil
}

// addColumnIfMissing runs an ALTER TABLE ... ADD COLUMN, treating "duplicate
// column name" as success.
func (s *Store) addColumnIfMissing(ddl string) error {
	_, err := s.db.Exec(ddl)
	if err != nil && strings.Contains(err.Error(), "duplicate column name") {
		return nil
	}
	return err
}

// execOne runs a statement that must affect at least one row; zero rows means
// the target does not exist (ErrNotFound).
func (s *Store) execOne(query string, args ...any) error {
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// The tagged binding is signed verbatim by existing network-lock clients.
// ':' cannot occur in a base64 WireGuard key.
func (n Node) IsKKTun() bool { return strings.HasPrefix(n.WGPubKey, "kktun:") }
func (n Node) Transport() string {
	if n.IsKKTun() {
		return "kktun"
	}
	return "wireguard"
}

type Node struct {
	ID             string
	Name           string
	OS             string
	Arch           string
	Role           string
	WGPubKey       string
	WGListenPort   int
	OverlayIP      string
	DNSName        string
	AuthSecretHash string
	CreatedAt      time.Time
	LastSeen       time.Time
	// Subnet router: RoutesAdvertised is what the agent reports, RoutesEnabled
	// is the admin-approved subset that actually enters netmaps.
	RoutesAdvertised []string
	RoutesEnabled    []string
	// LockSig: admin signature over (wg_pubkey, overlay_ip); cleared on rekey.
	LockSig string
	// Approved gates the node into the network (peer approval). Tags group
	// nodes for ACL policies.
	Approved bool
	Tags     []string
}

type StaticPeer struct {
	ID        string
	Name      string
	WGPubKey  string
	WGPrivKey string
	OverlayIP string
	DNSName   string
	CreatedAt time.Time
	LockSig   string
	Tags      []string
}

type Endpoint struct {
	NodeID    string
	Kind      string // "local" | "observed"
	Addr      string
	UpdatedAt time.Time
}

// --- netmap version ---

func (s *Store) NetmapVersion() (int64, error) {
	var v int64
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = 'netmap_version'`).Scan(&v)
	return v, err
}

func (s *Store) BumpNetmapVersion() (int64, error) {
	var v int64
	err := s.db.QueryRow(`UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'netmap_version' RETURNING CAST(value AS INTEGER)`).Scan(&v)
	return v, err
}

type NetmapSnapshot struct {
	Version     int64
	Nodes       []Node
	StaticPeers []StaticPeer
	Endpoints   map[string][]Endpoint
	Publishes   []Publish
	Policies    []Policy
	LockPubKey  string
	LockActive  bool
}

func (s *Store) LoadNetmapSnapshot() (NetmapSnapshot, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return NetmapSnapshot{}, err
	}
	defer tx.Rollback()

	var snap NetmapSnapshot

	rows, err := tx.Query(`SELECT key, value FROM meta WHERE key IN ('netmap_version', 'lock_pubkey', 'lock_active')`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	var hasVersion bool
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		switch k {
		case "netmap_version":
			ver, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				rows.Close()
				return NetmapSnapshot{}, fmt.Errorf("store: parse netmap_version %q: %w", v, err)
			}
			snap.Version = ver
			hasVersion = true
		case "lock_pubkey":
			snap.LockPubKey = v
		case "lock_active":
			snap.LockActive = v == "1"
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()
	if !hasVersion {
		return NetmapSnapshot{}, sql.ErrNoRows
	}

	// Do not reuse nodeCols here: auth_secret_hash must not enter the cached snapshot.
	rows, err = tx.Query(`SELECT id, name, os, arch, role, wg_pubkey, wg_listen_port, overlay_ip, dns_name, created_at, last_seen, routes_advertised, routes_enabled, lock_sig, approved, tags FROM nodes ORDER BY created_at`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	for rows.Next() {
		var n Node
		var adv, en, tags string
		if err := rows.Scan(&n.ID, &n.Name, &n.OS, &n.Arch, &n.Role, &n.WGPubKey, &n.WGListenPort,
			&n.OverlayIP, &n.DNSName, &n.CreatedAt, &n.LastSeen, &adv, &en, &n.LockSig, &n.Approved, &tags); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		n.RoutesAdvertised, n.RoutesEnabled, n.Tags = text.SplitCSV(adv), text.SplitCSV(en), text.SplitCSV(tags)
		snap.Nodes = append(snap.Nodes, n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()

	// Do not reuse staticPeerCols here: wg_privkey must not enter the cached snapshot.
	rows, err = tx.Query(`SELECT id, name, wg_pubkey, overlay_ip, dns_name, created_at, lock_sig, tags FROM static_peers ORDER BY created_at`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	for rows.Next() {
		var p StaticPeer
		var tags string
		if err := rows.Scan(&p.ID, &p.Name, &p.WGPubKey, &p.OverlayIP, &p.DNSName, &p.CreatedAt, &p.LockSig, &tags); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		p.Tags = text.SplitCSV(tags)
		snap.StaticPeers = append(snap.StaticPeers, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.Query(`SELECT node_id, kind, addr, updated_at FROM endpoints`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	snap.Endpoints = map[string][]Endpoint{}
	for rows.Next() {
		var e Endpoint
		if err := rows.Scan(&e.NodeID, &e.Kind, &e.Addr, &e.UpdatedAt); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		snap.Endpoints[e.NodeID] = append(snap.Endpoints[e.NodeID], e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.Query(`SELECT id, name, listen_port, target, created_at FROM publishes ORDER BY listen_port`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	for rows.Next() {
		var p Publish
		if err := rows.Scan(&p.ID, &p.Name, &p.ListenPort, &p.Target, &p.CreatedAt); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		snap.Publishes = append(snap.Publishes, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.Query(`SELECT id, name, src_tags, dst_tags, protocol, ports, enabled, created_at FROM policies ORDER BY created_at`)
	if err != nil {
		return NetmapSnapshot{}, err
	}
	for rows.Next() {
		var p Policy
		var src, dst, ports string
		if err := rows.Scan(&p.ID, &p.Name, &src, &dst, &p.Protocol, &ports, &p.Enabled, &p.CreatedAt); err != nil {
			rows.Close()
			return NetmapSnapshot{}, err
		}
		p.SrcTags, p.DstTags, p.Ports = text.SplitCSV(src), text.SplitCSV(dst), text.SplitCSV(ports)
		snap.Policies = append(snap.Policies, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return NetmapSnapshot{}, err
	}
	rows.Close()

	return snap, nil
}

// --- enroll tokens (only the hash is stored) ---

func (s *Store) CreateEnrollToken(tokenHash, nameHint string, expiresAt time.Time) error {
	_, err := s.db.Exec(`INSERT INTO enroll_tokens (token_hash, name_hint, expires_at) VALUES (?, ?, ?)`,
		tokenHash, nameHint, expiresAt.UTC())
	return err
}

// consumeEnrollToken marks a valid unused token as used within tx and returns
// its name hint. ErrNotFound covers unknown, expired and reused.
func consumeEnrollToken(tx *sql.Tx, tokenHash string, now time.Time) (string, error) {
	var hint string
	err := tx.QueryRow(`SELECT name_hint FROM enroll_tokens
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, tokenHash, now.UTC()).Scan(&hint)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE enroll_tokens SET used_at = ? WHERE token_hash = ?`, now.UTC(), tokenHash); err != nil {
		return "", err
	}
	return hint, nil
}

// ConsumeEnrollToken atomically marks a valid unused token as used and
// returns its name hint.
func (s *Store) ConsumeEnrollToken(tokenHash string, now time.Time) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	hint, err := consumeEnrollToken(tx, tokenHash, now)
	if err != nil {
		return "", err
	}
	return hint, tx.Commit()
}

// EnrollNode consumes an enroll token and creates the node in one
// transaction: a failed insert rolls the token back, and of two concurrent
// enrollments with the same token exactly one wins. A non-empty token name
// hint overrides the node's self-reported name. Returns the node as stored.
func (s *Store) EnrollNode(tokenHash string, now time.Time, n Node) (Node, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback()
	hint, err := consumeEnrollToken(tx, tokenHash, now)
	if err != nil {
		return Node{}, err
	}
	if hint != "" {
		n.Name = hint
	}
	if err := insertNode(tx, n); err != nil {
		return Node{}, err
	}
	return n, tx.Commit()
}

// --- nodes ---

// execer covers *sql.DB and *sql.Tx.
type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func insertNode(e execer, n Node) error {
	_, err := e.Exec(`INSERT INTO nodes
		(id, name, os, arch, role, wg_pubkey, wg_listen_port, overlay_ip, dns_name, auth_secret_hash, created_at, last_seen, approved, tags)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Name, n.OS, n.Arch, n.Role, n.WGPubKey, n.WGListenPort, n.OverlayIP, n.DNSName,
		n.AuthSecretHash, n.CreatedAt.UTC(), n.LastSeen.UTC(), n.Approved, text.JoinCSV(n.Tags))
	return err
}

func (s *Store) CreateNode(n Node) error { return insertNode(s.db, n) }

const nodeCols = `id, name, os, arch, role, wg_pubkey, wg_listen_port, overlay_ip, dns_name, auth_secret_hash, created_at, last_seen, routes_advertised, routes_enabled, lock_sig, approved, tags`

func scanNode(row interface{ Scan(...any) error }) (Node, error) {
	var n Node
	var adv, en, tags string
	err := row.Scan(&n.ID, &n.Name, &n.OS, &n.Arch, &n.Role, &n.WGPubKey, &n.WGListenPort,
		&n.OverlayIP, &n.DNSName, &n.AuthSecretHash, &n.CreatedAt, &n.LastSeen, &adv, &en, &n.LockSig, &n.Approved, &tags)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	n.RoutesAdvertised, n.RoutesEnabled, n.Tags = text.SplitCSV(adv), text.SplitCSV(en), text.SplitCSV(tags)
	return n, err
}

// SetNodeApproved gates a node into the network.
func (s *Store) SetNodeApproved(id string, approved bool) error {
	return s.execOne(`UPDATE nodes SET approved = ? WHERE id = ?`, approved, id)
}

func (s *Store) SetNodeTags(id string, tags []string) error {
	return s.execOne(`UPDATE nodes SET tags = ? WHERE id = ?`, text.JoinCSV(tags), id)
}

// SetNodeDNSName records a public DNS name only if the node does not have one
// yet (both post-enroll assignment and startup backfill race safely on
// dns_name = ''). Returns ErrNotFound when the node is missing or already named.
func (s *Store) SetNodeDNSName(id, name string) error {
	return s.execOne(`UPDATE nodes SET dns_name = ? WHERE id = ? AND dns_name = ''`, name, id)
}

func (s *Store) SetStaticPeerDNSName(id, name string) error {
	return s.execOne(`UPDATE static_peers SET dns_name = ? WHERE id = ? AND dns_name = ''`, name, id)
}

func (s *Store) SetStaticPeerTags(id string, tags []string) error {
	return s.execOne(`UPDATE static_peers SET tags = ? WHERE id = ?`, text.JoinCSV(tags), id)
}

// SetAdvertisedRoutes stores what the agent reports; enabled routes that are
// no longer advertised are dropped. advChanged reports any change,
// enabledChanged that a previously enabled route was retracted (the netmap
// must be rebuilt).
func (s *Store) SetAdvertisedRoutes(id string, routes []string) (advChanged, enabledChanged bool, err error) {
	n, err := s.NodeByID(id)
	if err != nil {
		return false, false, err
	}
	adv := text.JoinCSV(routes)
	stillAdvertised := map[string]bool{}
	for _, r := range routes {
		stillAdvertised[r] = true
	}
	var enabled []string
	for _, r := range n.RoutesEnabled {
		if stillAdvertised[r] {
			enabled = append(enabled, r)
		}
	}
	en := text.JoinCSV(enabled)
	advChanged = adv != text.JoinCSV(n.RoutesAdvertised) || en != text.JoinCSV(n.RoutesEnabled)
	enabledChanged = en != text.JoinCSV(n.RoutesEnabled)
	if !advChanged {
		return false, false, nil
	}
	_, err = s.db.Exec(`UPDATE nodes SET routes_advertised = ?, routes_enabled = ? WHERE id = ?`, adv, en, id)
	if err != nil {
		return false, false, err
	}
	return advChanged, enabledChanged, nil
}

// SetEnabledRoutes stores the admin-approved subset (caller validates it).
func (s *Store) SetEnabledRoutes(id string, routes []string) error {
	return s.execOne(`UPDATE nodes SET routes_enabled = ? WHERE id = ?`, text.JoinCSV(routes), id)
}

func (s *Store) NodeByID(id string) (Node, error) {
	return scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id = ?`, id))
}

func (s *Store) NodeByAuthHash(hash string) (Node, error) {
	return scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE auth_secret_hash = ?`, hash))
}

func (s *Store) Nodes() ([]Node, error) {
	rows, err := s.db.Query(`SELECT ` + nodeCols + ` FROM nodes ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) DeleteNode(id string) error {
	return s.execOne(`DELETE FROM nodes WHERE id = ?`, id)
}

func (s *Store) TouchNode(id string, now time.Time) error {
	_, err := s.db.Exec(`UPDATE nodes SET last_seen = ? WHERE id = ?`, now.UTC(), id)
	return err
}

// SetNodeKey stores a rotated WireGuard public key. The lock signature
// covers the old key, so it is cleared — the binding must be re-signed.
func (s *Store) SetNodeKey(id, pubkey string) error {
	return s.execOne(`UPDATE nodes SET wg_pubkey = ?, lock_sig = '' WHERE id = ?`, pubkey, id)
}

func (s *Store) SetNodeLockSig(id, sig string) error {
	return s.execOne(`UPDATE nodes SET lock_sig = ? WHERE id = ?`, sig, id)
}

func (s *Store) ClearLockSigs() error {
	if _, err := s.db.Exec(`UPDATE nodes SET lock_sig = ''`); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE static_peers SET lock_sig = ''`)
	return err
}

type LockSigUpdate struct {
	Kind      string // "node" | "static"
	ID        string
	WGPubKey  string
	OverlayIP string
	Sig       string
}

func (s *Store) ApplyLockSigs(sigs []LockSigUpdate, pubMetaKey, expectedPubKey, activeMetaKey string) (pending int, activated bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()

	if pubMetaKey != "" {
		var curPub string
		err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, pubMetaKey).Scan(&curPub)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (curPub == "" || curPub != expectedPubKey)) {
			return 0, false, fmt.Errorf("%w: lock public key changed", ErrLockBindingChanged)
		}
		if err != nil {
			return 0, false, err
		}
	}

	for _, u := range sigs {
		var res sql.Result
		switch u.Kind {
		case "node":
			res, err = tx.Exec(
				`UPDATE nodes SET lock_sig = ? WHERE id = ? AND wg_pubkey = ? AND overlay_ip = ?`,
				u.Sig, u.ID, u.WGPubKey, u.OverlayIP,
			)
		case "static":
			res, err = tx.Exec(
				`UPDATE static_peers SET lock_sig = ? WHERE id = ? AND wg_pubkey = ? AND overlay_ip = ?`,
				u.Sig, u.ID, u.WGPubKey, u.OverlayIP,
			)
		default:
			return 0, false, fmt.Errorf("store: unknown lock binding kind %q", u.Kind)
		}
		if err != nil {
			return 0, false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, false, err
		}
		if n == 0 {
			return 0, false, fmt.Errorf("%w: %s/%s", ErrLockBindingChanged, u.Kind, u.ID)
		}
	}

	var unsignedNodes, unsignedStatics int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM nodes WHERE lock_sig = ''`).Scan(&unsignedNodes); err != nil {
		return 0, false, err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM static_peers WHERE lock_sig = ''`).Scan(&unsignedStatics); err != nil {
		return 0, false, err
	}
	pending = unsignedNodes + unsignedStatics
	if pending == 0 && activeMetaKey != "" {
		var cur string
		err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, activeMetaKey).Scan(&cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, false, err
		}
		if cur != "1" {
			if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, '1')
				ON CONFLICT(key) DO UPDATE SET value = excluded.value`, activeMetaKey); err != nil {
				return 0, false, err
			}
			activated = true
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return pending, activated, nil
}

// --- meta key/value (netmap version, lock settings) ---

// GetMeta returns "" for missing keys.
func (s *Store) GetMeta(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) DeleteMeta(key string) error {
	_, err := s.db.Exec(`DELETE FROM meta WHERE key = ?`, key)
	return err
}

// --- static peers ---

func (s *Store) CreateStaticPeer(p StaticPeer) error {
	_, err := s.db.Exec(`INSERT INTO static_peers (id, name, wg_pubkey, wg_privkey, overlay_ip, dns_name, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.WGPubKey, p.WGPrivKey, p.OverlayIP, p.DNSName, p.CreatedAt.UTC())
	return err
}

const staticPeerCols = `id, name, wg_pubkey, wg_privkey, overlay_ip, dns_name, created_at, lock_sig, tags`

func scanStaticPeer(row interface{ Scan(...any) error }) (StaticPeer, error) {
	var p StaticPeer
	var tags string
	err := row.Scan(&p.ID, &p.Name, &p.WGPubKey, &p.WGPrivKey, &p.OverlayIP, &p.DNSName, &p.CreatedAt, &p.LockSig, &tags)
	if errors.Is(err, sql.ErrNoRows) {
		return StaticPeer{}, ErrNotFound
	}
	p.Tags = text.SplitCSV(tags)
	return p, err
}

func (s *Store) StaticPeerByID(id string) (StaticPeer, error) {
	return scanStaticPeer(s.db.QueryRow(`SELECT `+staticPeerCols+` FROM static_peers WHERE id = ?`, id))
}

func (s *Store) DeleteStaticPeer(id string) error {
	return s.execOne(`DELETE FROM static_peers WHERE id = ?`, id)
}

func (s *Store) StaticPeers() ([]StaticPeer, error) {
	rows, err := s.db.Query(`SELECT ` + staticPeerCols + ` FROM static_peers ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StaticPeer
	for rows.Next() {
		p, err := scanStaticPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// --- ACL policies ---

type Policy struct {
	ID        string
	Name      string
	SrcTags   []string
	DstTags   []string
	Protocol  string // "any" | "tcp" | "udp" | "icmp"
	Ports     []string
	Enabled   bool
	CreatedAt time.Time
}

func (s *Store) CreatePolicy(p Policy) error {
	_, err := s.db.Exec(`INSERT INTO policies (id, name, src_tags, dst_tags, protocol, ports, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, text.JoinCSV(p.SrcTags), text.JoinCSV(p.DstTags), p.Protocol, text.JoinCSV(p.Ports), p.Enabled, p.CreatedAt.UTC())
	return err
}

func (s *Store) Policies() ([]Policy, error) {
	rows, err := s.db.Query(`SELECT id, name, src_tags, dst_tags, protocol, ports, enabled, created_at FROM policies ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var p Policy
		var src, dst, ports string
		if err := rows.Scan(&p.ID, &p.Name, &src, &dst, &p.Protocol, &ports, &p.Enabled, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.SrcTags, p.DstTags, p.Ports = text.SplitCSV(src), text.SplitCSV(dst), text.SplitCSV(ports)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePolicy(id string) error {
	return s.execOne(`DELETE FROM policies WHERE id = ?`, id)
}

// --- events (activity log) ---

type Event struct {
	ID      int64
	TS      time.Time
	Kind    string
	Actor   string
	Message string
}

// AddEvent appends one entry and trims the log to the most recent
// eventRetention rows.
const eventRetention = 5000

func (s *Store) AddEvent(kind, actor, message string, now time.Time) (Event, error) {
	res, err := s.db.Exec(`INSERT INTO events (ts, kind, actor, message) VALUES (?, ?, ?, ?)`,
		now.UTC(), kind, actor, message)
	if err != nil {
		return Event{}, err
	}
	id, _ := res.LastInsertId()
	_, _ = s.db.Exec(`DELETE FROM events WHERE id <= ?`, id-eventRetention)
	return Event{ID: id, TS: now.UTC(), Kind: kind, Actor: actor, Message: message}, nil
}

// Events returns the newest entries first; beforeID=0 means from the top.
func (s *Store) Events(beforeID int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, ts, kind, actor, message FROM events`
	args := []any{}
	if beforeID > 0 {
		q += ` WHERE id < ?`
		args = append(args, beforeID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.TS, &e.Kind, &e.Actor, &e.Message); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- publishes (hub TCP forwarders exposing overlay services publicly) ---

type Publish struct {
	ID         string
	Name       string
	ListenPort int
	Target     string // "overlay-ip:port" or "name.kai:port"
	CreatedAt  time.Time
}

func (s *Store) CreatePublish(p Publish) error {
	_, err := s.db.Exec(`INSERT INTO publishes (id, name, listen_port, target, created_at) VALUES (?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.ListenPort, p.Target, p.CreatedAt.UTC())
	return err
}

func (s *Store) Publishes() ([]Publish, error) {
	rows, err := s.db.Query(`SELECT id, name, listen_port, target, created_at FROM publishes ORDER BY listen_port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Publish
	for rows.Next() {
		var p Publish
		if err := rows.Scan(&p.ID, &p.Name, &p.ListenPort, &p.Target, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePublish(id string) error {
	return s.execOne(`DELETE FROM publishes WHERE id = ?`, id)
}

// --- endpoints (M3 discovery data) ---

type EndpointUpdate struct {
	NodeID string
	Kind   string // "local" | "observed"
	Addrs  []string
}

func (s *Store) ReplaceEndpointsBatch(updates []EndpointUpdate, now time.Time, freshness time.Duration) (changed, refreshed bool, err error) {
	if len(updates) == 0 {
		return false, false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()

	type epKey struct {
		nodeID string
		kind   string
	}
	type epState struct {
		addrs      map[string]struct{}
		minUpdated time.Time
	}

	existing := make(map[epKey]*epState, len(updates))
	if len(updates) == 1 {
		u := updates[0]
		rows, err := tx.Query(`SELECT addr, updated_at FROM endpoints WHERE node_id = ? AND kind = ?`, u.NodeID, u.Kind)
		if err != nil {
			return false, false, err
		}
		st := &epState{addrs: map[string]struct{}{}}
		for rows.Next() {
			var addr string
			var ts time.Time
			if err := rows.Scan(&addr, &ts); err != nil {
				rows.Close()
				return false, false, err
			}
			st.addrs[addr] = struct{}{}
			if st.minUpdated.IsZero() || ts.Before(st.minUpdated) {
				st.minUpdated = ts
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, false, err
		}
		if len(st.addrs) > 0 {
			existing[epKey{u.NodeID, u.Kind}] = st
		}
	} else {
		rows, err := tx.Query(`SELECT node_id, kind, addr, updated_at FROM endpoints`)
		if err != nil {
			return false, false, err
		}
		for rows.Next() {
			var nodeID, kind, addr string
			var ts time.Time
			if err := rows.Scan(&nodeID, &kind, &addr, &ts); err != nil {
				rows.Close()
				return false, false, err
			}
			k := epKey{nodeID, kind}
			st := existing[k]
			if st == nil {
				st = &epState{addrs: map[string]struct{}{}}
				existing[k] = st
			}
			st.addrs[addr] = struct{}{}
			if st.minUpdated.IsZero() || ts.Before(st.minUpdated) {
				st.minUpdated = ts
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, false, err
		}
	}

	nowUTC := now.UTC()
	for _, u := range updates {
		want := make(map[string]struct{}, len(u.Addrs))
		unique := make([]string, 0, len(u.Addrs))
		for _, a := range u.Addrs {
			if _, dup := want[a]; dup {
				continue
			}
			want[a] = struct{}{}
			unique = append(unique, a)
		}

		k := epKey{u.NodeID, u.Kind}
		cur := existing[k]
		var oldAddrs map[string]struct{}
		if cur != nil {
			oldAddrs = cur.addrs
		}

		sameSet := len(oldAddrs) == len(want)
		if sameSet {
			for a := range want {
				if _, ok := oldAddrs[a]; !ok {
					sameSet = false
					break
				}
			}
		}

		if sameSet {
			if len(want) == 0 {
				continue
			}
			// freshness <= 0 preserves legacy ReplaceEndpoints semantics: always
			// refresh updated_at without reporting changed=true.
			if freshness <= 0 {
				if _, err := tx.Exec(`UPDATE endpoints SET updated_at = ? WHERE node_id = ? AND kind = ?`, nowUTC, u.NodeID, u.Kind); err != nil {
					return false, false, err
				}
				cur.minUpdated = nowUTC
				refreshed = true
				continue
			}
			age := nowUTC.Sub(cur.minUpdated)
			if age < freshness/3 {
				continue
			}
			if _, err := tx.Exec(`UPDATE endpoints SET updated_at = ? WHERE node_id = ? AND kind = ?`, nowUTC, u.NodeID, u.Kind); err != nil {
				return false, false, err
			}
			cur.minUpdated = nowUTC
			refreshed = true
			if age >= freshness {
				changed = true
			}
			continue
		}

		changed = true
		if len(oldAddrs) > 0 {
			if _, err := tx.Exec(`DELETE FROM endpoints WHERE node_id = ? AND kind = ?`, u.NodeID, u.Kind); err != nil {
				return false, false, err
			}
		}
		if len(unique) > 0 {
			placeholders := make([]string, 0, len(unique))
			args := make([]any, 0, len(unique)*4)
			for _, a := range unique {
				placeholders = append(placeholders, "(?, ?, ?, ?)")
				args = append(args, u.NodeID, u.Kind, a, nowUTC)
			}
			if _, err := tx.Exec(`INSERT INTO endpoints (node_id, kind, addr, updated_at) VALUES `+
				strings.Join(placeholders, ", "), args...); err != nil {
				return false, false, err
			}
			existing[k] = &epState{addrs: want, minUpdated: nowUTC}
		} else {
			delete(existing, k)
		}
	}

	return changed, refreshed, tx.Commit()
}

// ReplaceEndpoints swaps all endpoints of the given kind for a node and
// reports whether the address set actually changed (the timestamps are
// refreshed either way — freshness feeds M3 candidate filtering).
func (s *Store) ReplaceEndpoints(nodeID, kind string, addrs []string, now time.Time) (bool, error) {
	changed, _, err := s.ReplaceEndpointsBatch([]EndpointUpdate{{NodeID: nodeID, Kind: kind, Addrs: addrs}}, now, 0)
	return changed, err
}

func (s *Store) EndpointsByNode() (map[string][]Endpoint, error) {
	rows, err := s.db.Query(`SELECT node_id, kind, addr, updated_at FROM endpoints`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Endpoint{}
	for rows.Next() {
		var e Endpoint
		if err := rows.Scan(&e.NodeID, &e.Kind, &e.Addr, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out[e.NodeID] = append(out[e.NodeID], e)
	}
	return out, rows.Err()
}

// AllocatedIPs returns every overlay IP currently in use (nodes + static peers).
func (s *Store) AllocatedIPs() (map[string]bool, error) {
	out := map[string]bool{}
	for _, q := range []string{`SELECT overlay_ip FROM nodes`, `SELECT overlay_ip FROM static_peers`} {
		rows, err := s.db.Query(q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err != nil {
				rows.Close()
				return nil, err
			}
			out[ip] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}
