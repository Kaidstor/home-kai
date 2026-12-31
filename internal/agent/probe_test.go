package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/kaidstor/home-kai/internal/agent/wgdev"
	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

// fakeDevice records applied peers and serves canned runtime statuses.
type fakeDevice struct {
	applied         []wgdev.PeerConfig
	applyErr        error
	statuses        []wgdev.PeerStatus
	routes          []netip.Prefix
	syncRoutesCalls int
}

func (f *fakeDevice) Name() string { return "kai-test" }
func (f *fakeDevice) ApplyPeers(p []wgdev.PeerConfig) error {
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = p
	return nil
}
func (f *fakeDevice) Peers() ([]wgdev.PeerStatus, error) { return f.statuses, nil }
func (f *fakeDevice) SyncRoutes(p []netip.Prefix) error {
	f.syncRoutesCalls++
	f.routes = p
	return nil
}
func (f *fakeDevice) SetPrivateKey(_ wgtypes.Key) error { return nil }
func (f *fakeDevice) Close() error                      { return nil }

func testAgent(t *testing.T) (*Agent, *fakeDevice, *api.Netmap, string) {
	t.Helper()
	hubKey, _ := wgkeys.Generate()
	peerKey, _ := wgkeys.Generate()
	nm := &api.Netmap{
		Version: 1,
		Self:    api.NetmapSelf{NodeID: "n_self", Role: api.RoleNode, OverlayIP: "100.87.0.2", OverlayCIDR: "100.87.0.0/16"},
		Peers: []api.Peer{
			{NodeID: "n_hub", Hostname: "hub", Role: api.RoleHub, WGPublicKey: hubKey.Public.String(),
				Endpoint: "203.0.113.1:51820", AllowedIPs: []string{"100.87.0.0/16"}, KeepaliveSec: 25},
			{NodeID: "n_peer", Hostname: "he-3", Role: api.RoleNode, WGPublicKey: peerKey.Public.String(),
				AllowedIPs: []string{"100.87.0.3/32"}, KeepaliveSec: 25,
				Candidates: []string{"192.168.1.7:51820", "203.0.113.5:51820"}},
		},
	}
	dev := &fakeDevice{}
	a := &Agent{
		st:  &State{Role: api.RoleNode, OverlayIP: "100.87.0.2", OverlayCIDR: "100.87.0.0/16", NoHosts: true},
		dev: dev,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return a, dev, nm, peerKey.Public.String()
}

// appliedPeer finds the direct peer in the last ApplyPeers call.
func appliedPeer(t *testing.T, dev *fakeDevice, pub string) wgdev.PeerConfig {
	t.Helper()
	for _, p := range dev.applied {
		if p.PublicKey.String() == pub {
			return p
		}
	}
	t.Fatalf("peer %s not applied", pub)
	return wgdev.PeerConfig{}
}

func TestProbeLifecycle(t *testing.T) {
	a, dev, nm, peerPub := testAgent(t)
	now := time.Now()

	// Fresh netmap: the direct peer must be installed WITHOUT allowed IPs and
	// without endpoint — relaying via the hub stays untouched.
	if err := a.applyNetmap(nm); err != nil {
		t.Fatal(err)
	}
	pc := appliedPeer(t, dev, peerPub)
	if len(pc.AllowedIPs) != 0 || pc.Endpoint != "" {
		t.Fatalf("idle peer must be inert: %+v", pc)
	}
	// No endpoint → no keepalive (else wireguard-go logs "no known endpoint").
	if pc.Keepalive != 0 {
		t.Fatalf("idle peer must not carry keepalive: %+v", pc)
	}

	// First tick: probing starts with the first (LAN) candidate.
	a.probeStep(context.Background(), now)
	pc = appliedPeer(t, dev, peerPub)
	if pc.Endpoint != "192.168.1.7:51820" || len(pc.AllowedIPs) != 0 {
		t.Fatalf("probing peer: %+v", pc)
	}

	// No handshake within the window → next candidate.
	a.probeStep(context.Background(), now.Add(candidateWindow+time.Second))
	pc = appliedPeer(t, dev, peerPub)
	if pc.Endpoint != "203.0.113.5:51820" {
		t.Fatalf("second candidate expected: %+v", pc)
	}

	// Handshake arrives (roamed port) → promote: /32 + confirmed endpoint.
	key, _ := wgkeys.ParsePublic(peerPub)
	dev.statuses = []wgdev.PeerStatus{{
		PublicKey: key, Endpoint: "203.0.113.5:44444",
		LastHandshake: now.Add(candidateWindow + 5*time.Second),
	}}
	a.probeStep(context.Background(), now.Add(candidateWindow+6*time.Second))
	pc = appliedPeer(t, dev, peerPub)
	if pc.Endpoint != "203.0.113.5:44444" || len(pc.AllowedIPs) != 1 || pc.AllowedIPs[0].String() != "100.87.0.3/32" {
		t.Fatalf("direct peer: %+v", pc)
	}

	// Handshake goes stale → demote back to hub relay, retry later.
	a.probeStep(context.Background(), now.Add(candidateWindow+6*time.Second+directStaleAfter+time.Minute))
	pc = appliedPeer(t, dev, peerPub)
	if len(pc.AllowedIPs) != 0 || pc.Endpoint != "" {
		t.Fatalf("demoted peer must be inert: %+v", pc)
	}
	ps := a.probes[peerPub]
	if ps.phase != phaseIdle || ps.nextRetryAt.IsZero() {
		t.Fatalf("probe state after demote: %+v", ps)
	}
}

func TestProbeAllCandidatesFail(t *testing.T) {
	a, dev, nm, peerPub := testAgent(t)
	now := time.Now()
	if err := a.applyNetmap(nm); err != nil {
		t.Fatal(err)
	}
	a.probeStep(context.Background(), now)                                    // start: candidate 0
	a.probeStep(context.Background(), now.Add(candidateWindow+time.Second))   // candidate 1
	a.probeStep(context.Background(), now.Add(2*(candidateWindow+time.Second)))
	ps := a.probes[peerPub]
	if ps.phase != phaseIdle || !ps.nextRetryAt.After(now.Add(retryAfterFail/2)) {
		t.Fatalf("must back off after exhausting candidates: %+v", ps)
	}
	pc := appliedPeer(t, dev, peerPub)
	if len(pc.AllowedIPs) != 0 || pc.Endpoint != "" {
		t.Fatalf("failed peer must be inert: %+v", pc)
	}

	// Fresh candidates from a new netmap reset the backoff.
	nm2 := *nm
	nm2.Peers = append([]api.Peer{}, nm.Peers...)
	nm2.Peers[1].Candidates = []string{"198.51.100.9:51820"}
	if err := a.applyNetmap(&nm2); err != nil {
		t.Fatal(err)
	}
	a.probeStep(context.Background(), now.Add(3*candidateWindow))
	pc = appliedPeer(t, dev, peerPub)
	if pc.Endpoint != "198.51.100.9:51820" {
		t.Fatalf("new candidates must re-trigger probing: %+v", pc)
	}
}

// The peer reboots and its probe handshakes us while we sit in the 30-minute
// retry backoff: promotion must not wait for our own retry — the peer's
// replies already flow over the direct session where empty AllowedIPs would
// drop them.
func TestProbePeerInitiatedPromotion(t *testing.T) {
	a, dev, nm, peerPub := testAgent(t)
	now := time.Now()
	if err := a.applyNetmap(nm); err != nil {
		t.Fatal(err)
	}
	a.probeStep(context.Background(), now)                                          // candidate 0
	a.probeStep(context.Background(), now.Add(candidateWindow+time.Second))         // candidate 1
	a.probeStep(context.Background(), now.Add(2*(candidateWindow+time.Second)))     // exhausted → backoff
	if ps := a.probes[peerPub]; ps.phase != phaseIdle {
		t.Fatalf("expected idle backoff: %+v", ps)
	}

	key, _ := wgkeys.ParsePublic(peerPub)
	hsAt := now.Add(5 * time.Minute) // deep inside retryAfterFail
	dev.statuses = []wgdev.PeerStatus{{
		PublicKey: key, Endpoint: "198.51.100.7:51820", LastHandshake: hsAt,
	}}
	a.probeStep(context.Background(), hsAt.Add(probeTick))
	pc := appliedPeer(t, dev, peerPub)
	if pc.Endpoint != "198.51.100.7:51820" || len(pc.AllowedIPs) != 1 || pc.AllowedIPs[0].String() != "100.87.0.3/32" {
		t.Fatalf("peer-initiated handshake must promote: %+v", pc)
	}
	if ps := a.probes[peerPub]; ps.phase != phaseDirect {
		t.Fatalf("probe state after peer-initiated promotion: %+v", ps)
	}
}

// Withdrawn candidates mean the coordinator (e.g. the ACL) forced this pair
// onto the hub relay — a still-live handshake must not resurrect the direct
// path from idle.
func TestProbeWithdrawnCandidatesIgnoreHandshake(t *testing.T) {
	a, dev, nm, peerPub := testAgent(t)
	now := time.Now()
	if err := a.applyNetmap(nm); err != nil {
		t.Fatal(err)
	}
	a.probeStep(context.Background(), now) // probing starts

	nm2 := *nm
	nm2.Peers = append([]api.Peer{}, nm.Peers...)
	nm2.Peers[1].Candidates = nil
	if err := a.applyNetmap(&nm2); err != nil {
		t.Fatal(err)
	}

	key, _ := wgkeys.ParsePublic(peerPub)
	dev.statuses = []wgdev.PeerStatus{{
		PublicKey: key, Endpoint: "198.51.100.7:51820", LastHandshake: now.Add(2 * probeTick),
	}}
	a.probeStep(context.Background(), now.Add(3*probeTick))
	pc := appliedPeer(t, dev, peerPub)
	if len(pc.AllowedIPs) != 0 || pc.Endpoint != "" {
		t.Fatalf("withdrawn peer must stay inert: %+v", pc)
	}
}

func TestHubAppliesPeersVerbatim(t *testing.T) {
	hubKey, _ := wgkeys.Generate()
	spokeKey, _ := wgkeys.Generate()
	dev := &fakeDevice{}
	a := &Agent{
		st:  &State{Role: api.RoleHub, OverlayCIDR: "100.87.0.0/16", NoHosts: true},
		dev: dev,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	nm := &api.Netmap{
		Self: api.NetmapSelf{Role: api.RoleHub, OverlayCIDR: "100.87.0.0/16"},
		Peers: []api.Peer{
			{NodeID: "n_1", Role: api.RoleNode, WGPublicKey: spokeKey.Public.String(),
				AllowedIPs: []string{"100.87.0.2/32", "172.18.0.0/16"}},
			{NodeID: "n_2", Role: api.RoleNode, WGPublicKey: hubKey.Public.String(),
				AllowedIPs: []string{"100.87.0.3/32"}},
		},
	}
	if err := a.applyNetmap(nm); err != nil {
		t.Fatal(err)
	}
	if len(dev.applied) != 2 || len(dev.applied[0].AllowedIPs) != 2 {
		t.Fatalf("hub must apply verbatim: %+v", dev.applied)
	}
	if len(dev.routes) != 1 || dev.routes[0].String() != "172.18.0.0/16" {
		t.Fatalf("subnet route missing on hub: %+v", dev.routes)
	}
	if len(a.probes) != 0 {
		t.Fatalf("hub must not probe: %+v", a.probes)
	}
}

func TestValidCandidatesReservesPublicSlot(t *testing.T) {
	var in []string
	for i := range 10 {
		in = append(in, fmt.Sprintf("10.0.0.%d:51820", i+1))
	}
	pub := "203.0.113.7:41641"
	in = append(in, pub)

	got := validCandidates(in)
	if len(got) != maxCandidates {
		t.Fatalf("len=%d, want %d: %v", len(got), maxCandidates, got)
	}
	if !slices.Contains(got, pub) {
		t.Fatalf("public candidate evicted by local private addresses: %v", got)
	}
}

func TestSyncLoopBackoffOnApplyError(t *testing.T) {
	a, dev, nm, _ := testAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Sequence of ApplyPeers outcomes: fail x3, succeed, fail x1 (must reset to 1s), then 304 + fail x1.
	attempt := 0
	a.fetchNetmap = func(_ context.Context, _ int64) (*api.Netmap, error) {
		attempt++
		switch attempt {
		case 1, 2, 3:
			dev.applyErr = errors.New("apply failed")
			return nm, nil
		case 4:
			dev.applyErr = nil
			return nm, nil
		case 5:
			dev.applyErr = errors.New("apply failed again")
			return nm, nil
		case 6:
			return nil, nil // 304 resets backoff
		case 7:
			dev.applyErr = errors.New("apply failed after 304")
			return nm, nil
		default:
			cancel()
			return nil, context.Canceled
		}
	}

	var waits []time.Duration
	a.syncWait = func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		return len(waits) < 5
	}

	a.syncLoop(ctx)

	if len(waits) != 5 {
		t.Fatalf("got %d backoff waits %v, want 5", len(waits), waits)
	}
	// Backoff bases: 1s, 2s, 4s, then reset to 1s after success, then reset to 1s after 304.
	bases := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, time.Second, time.Second}
	for i, base := range bases {
		maxD := base + base/2
		if waits[i] < base || waits[i] > maxD {
			t.Fatalf("wait[%d] = %v, want in [%v, %v] (all=%v)", i, waits[i], base, maxD, waits)
		}
	}
}

func TestProbeStepAppliesCurrentNetmapNotStale(t *testing.T) {
	a, dev, nm1, peerPub := testAgent(t)
	nm1.Peers[0].Endpoint = "hub.example:51820"
	nm1.Peers[0].AllowedIPs = []string{"100.87.0.0/16", "172.18.0.0/16"}
	a.lookupEndpoint = func(_ context.Context, _ string) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("203.0.113.1:51820"), nil
	}
	if err := a.applyNetmap(nm1); err != nil {
		t.Fatal(err)
	}
	dev.syncRoutesCalls = 0

	// Clear cache so probeStep -> applyPeersOnly triggers DNS outside applyMu,
	// giving a deterministic window where a newer netmap (nm2) lands before
	// applyPeersOnly acquires applyMu.
	a.dnsMu.Lock()
	clear(a.dnsCache)
	a.dnsMu.Unlock()

	peer2Key, _ := wgkeys.Generate()
	nm2 := &api.Netmap{
		Version: 2,
		Self:    nm1.Self,
		Peers: []api.Peer{
			{NodeID: "n_hub", Hostname: "hub", Role: api.RoleHub, WGPublicKey: nm1.Peers[0].WGPublicKey,
				Endpoint: "hub.example:51820", AllowedIPs: []string{"100.87.0.0/16", "172.18.0.0/16"}, KeepaliveSec: 25},
			nm1.Peers[1],
			{NodeID: "n_peer2", Hostname: "he-4", Role: api.RoleNode, WGPublicKey: peer2Key.Public.String(),
				AllowedIPs: []string{"100.87.0.4/32"}, KeepaliveSec: 25},
		},
	}

	calls := 0
	a.lookupEndpoint = func(_ context.Context, _ string) (netip.AddrPort, error) {
		calls++
		if calls == 1 {
			if err := a.applyNetmap(nm2); err != nil {
				t.Errorf("concurrent applyNetmap(nm2): %v", err)
			}
			// Stale IP from the earlier lookup must not win over nm2's fresher IP.
			return netip.MustParseAddrPort("203.0.113.1:51820"), nil
		}
		return netip.MustParseAddrPort("203.0.113.2:51820"), nil
	}

	a.probeStep(context.Background(), time.Now())

	if a.nm != nm2 {
		t.Fatalf("probeStep overwrote newer netmap: got v%d, want v%d", a.nm.Version, nm2.Version)
	}
	if len(dev.applied) != 3 {
		t.Fatalf("expected 3 peers from nm2, got %d: %+v", len(dev.applied), dev.applied)
	}
	if pc := appliedPeer(t, dev, peerPub); pc.Endpoint != "192.168.1.7:51820" {
		t.Fatalf("probe candidate not applied on nm2: %+v", pc)
	}
	if hub := appliedPeer(t, dev, nm2.Peers[0].WGPublicKey); hub.Endpoint != "203.0.113.2:51820" {
		t.Fatalf("hub endpoint reverted to stale nm1: %+v", hub)
	}
	// Only applyNetmap(nm2) should call SyncRoutes; probeStep's applyPeersOnly must not.
	if dev.syncRoutesCalls != 1 {
		t.Fatalf("SyncRoutes called %d times, want 1 (only from applyNetmap)", dev.syncRoutesCalls)
	}
}

func TestApplyNetmapDNSOutsideApplyMuAndFallback(t *testing.T) {
	a, dev, nm1, _ := testAgent(t)
	nm1.Peers[0].Endpoint = "hub.example:51820"

	a.lookupEndpoint = func(_ context.Context, _ string) (netip.AddrPort, error) {
		if !a.applyMu.TryLock() {
			t.Error("applyMu must not be held during DNS lookup")
		} else {
			a.applyMu.Unlock()
		}
		return netip.MustParseAddrPort("203.0.113.10:51820"), nil
	}
	if err := a.applyNetmap(nm1); err != nil {
		t.Fatal(err)
	}
	if hub := appliedPeer(t, dev, nm1.Peers[0].WGPublicKey); hub.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("hub endpoint = %q, want 203.0.113.10:51820", hub.Endpoint)
	}

	// Temporary DNS outage must fall back to the last resolved IP.
	nm2 := *nm1
	nm2.Version = 2
	a.lookupEndpoint = func(_ context.Context, _ string) (netip.AddrPort, error) {
		return netip.AddrPort{}, errors.New("dns timeout")
	}
	if err := a.applyNetmap(&nm2); err != nil {
		t.Fatalf("expected DNS cache fallback, got error: %v", err)
	}
	if hub := appliedPeer(t, dev, nm1.Peers[0].WGPublicKey); hub.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("fallback hub endpoint = %q, want 203.0.113.10:51820", hub.Endpoint)
	}

	// If a newer netmap lands while DNS is resolving for an older one, the older
	// apply must not overwrite the newer netmap after acquiring applyMu.
	nmNew := *nm1
	nmNew.Version = 3
	nmNew.Peers = append([]api.Peer{}, nm1.Peers...)
	nmNew.Peers[0].Endpoint = "203.0.113.30:51820"

	nmOld := *nm1
	nmOld.Version = 2
	a.lookupEndpoint = func(_ context.Context, _ string) (netip.AddrPort, error) {
		if err := a.applyNetmap(&nmNew); err != nil {
			t.Errorf("applyNetmap(nmNew): %v", err)
		}
		return netip.MustParseAddrPort("203.0.113.20:51820"), nil
	}
	if err := a.applyNetmap(&nmOld); err != nil {
		t.Fatal(err)
	}
	if a.nm.Version != 3 {
		t.Fatalf("stale netmap overwrote v3: got v%d", a.nm.Version)
	}
	if hub := appliedPeer(t, dev, nm1.Peers[0].WGPublicKey); hub.Endpoint != "203.0.113.30:51820" {
		t.Fatalf("hub endpoint overwritten by stale map: %+v", hub)
	}
}

func TestApplyNetmapLockSkipsUnsignedPeerDNS(t *testing.T) {
	a, dev, nm, _ := testAgent(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	a.st.LockPublicKey = pubB64

	nm.Self.LockPublicKey = pubB64
	nm.Peers[0].OverlayIP = "100.87.0.1"
	nm.Peers[0].Endpoint = "hub.example:51820"
	sig := ed25519.Sign(priv, api.LockMessage(nm.Peers[0].WGPublicKey, nm.Peers[0].OverlayIP))
	nm.Peers[0].LockSig = base64.StdEncoding.EncodeToString(sig)

	// Unsigned peer with an unresolvable hostname must not trigger DNS or abort apply.
	nm.Peers[1].OverlayIP = "100.87.0.3"
	nm.Peers[1].Endpoint = "unsigned.invalid:51820"
	nm.Peers[1].LockSig = ""

	a.lookupEndpoint = func(_ context.Context, ep string) (netip.AddrPort, error) {
		if ep == "unsigned.invalid:51820" {
			t.Error("DNS lookup must not run for unsigned peer when lock is active")
			return netip.AddrPort{}, errors.New("dns failed")
		}
		return netip.MustParseAddrPort("203.0.113.10:51820"), nil
	}

	if err := a.applyNetmap(nm); err != nil {
		t.Fatalf("unsigned peer broke applyNetmap under lock: %v", err)
	}
	if len(dev.applied) != 1 || dev.applied[0].PublicKey.String() != nm.Peers[0].WGPublicKey || dev.applied[0].Endpoint != "203.0.113.10:51820" {
		t.Fatalf("unexpected applied peers: %+v", dev.applied)
	}
}
