package coordinator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

const adminToken = "test-admin-token"

func newTestServer(t *testing.T) *httptest.Server {
	ts, _ := newTestServerSrv(t)
	return ts
}

// newTestServerSrv also returns the *Server so tests can flip config toggles.
func newTestServerSrv(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "kai.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := NewServer(Config{
		PublicURL:      "https://coord.test:8443",
		HubEndpoint:    "coord.test:51820",
		OverlayCIDR:    netip.MustParsePrefix("100.87.0.0/16"),
		AdminTokenHash: sha256hex(adminToken),
		Fingerprint:    "ff00",
	}, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv
}

func call(t *testing.T, ts *httptest.Server, method, path, bearer string, in, out any) int {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.URL+path, body)
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

func createToken(t *testing.T, ts *httptest.Server) string {
	var resp api.TokenCreateResponse
	if code := call(t, ts, "POST", "/v1/admin/tokens", adminToken, api.TokenCreateRequest{}, &resp); code != 200 {
		t.Fatalf("token create: %d", code)
	}
	return resp.Token
}

func enroll(t *testing.T, ts *httptest.Server, token string, role api.NodeRole) api.EnrollResponse {
	t.Helper()
	pair, _ := wgkeys.Generate()
	var resp api.EnrollResponse
	code := call(t, ts, "POST", "/v1/enroll", token, api.EnrollRequest{
		Hostname: "host-" + string(role), OS: "linux", Role: role, WGPublicKey: pair.Public.String(),
	}, &resp)
	if code != 200 {
		t.Fatalf("enroll as %s: %d", role, code)
	}
	return resp
}

func TestFullFlow(t *testing.T) {
	ts := newTestServer(t)

	// Hub enrolls first and gets the fixed hub address.
	hub := enroll(t, ts, createToken(t, ts), api.RoleHub)
	if hub.OverlayIP != "100.87.0.1" {
		t.Fatalf("hub ip = %s", hub.OverlayIP)
	}
	// Spoke gets the next address.
	node := enroll(t, ts, createToken(t, ts), api.RoleNode)
	if node.OverlayIP != "100.87.0.2" {
		t.Fatalf("node ip = %s", node.OverlayIP)
	}

	// Spoke netmap: only the hub, whole overlay routed through it.
	var nm api.Netmap
	if code := call(t, ts, "GET", "/v1/netmap?since=0", node.AuthSecret, nil, &nm); code != 200 {
		t.Fatalf("netmap: %d", code)
	}
	if len(nm.Peers) != 1 || nm.Peers[0].Role != api.RoleHub || nm.Peers[0].Endpoint != "coord.test:51820" {
		t.Fatalf("spoke netmap: %+v", nm.Peers)
	}

	// Hub netmap: sees the spoke as /32.
	var hubNm api.Netmap
	call(t, ts, "GET", "/v1/netmap?since=0", hub.AuthSecret, nil, &hubNm)
	if len(hubNm.Peers) != 1 || hubNm.Peers[0].AllowedIPs[0] != "100.87.0.2/32" {
		t.Fatalf("hub netmap: %+v", hubNm.Peers)
	}

	// Static peer: conf must reference the hub and its endpoint.
	var sp api.StaticPeerCreateResponse
	if code := call(t, ts, "POST", "/v1/admin/static-peers", adminToken,
		api.StaticPeerCreateRequest{Name: "iphone"}, &sp); code != 200 {
		t.Fatalf("static peer: %d", code)
	}
	if !strings.Contains(sp.ConfINI, "Endpoint = coord.test:51820") ||
		!strings.Contains(sp.ConfINI, "AllowedIPs = 100.87.0.0/16") {
		t.Fatalf("bad conf:\n%s", sp.ConfINI)
	}

	// Netmap version advanced; hub now sees 2 peers.
	var hubNm2 api.Netmap
	call(t, ts, "GET", "/v1/netmap?since=0", hub.AuthSecret, nil, &hubNm2)
	if hubNm2.Version <= hubNm.Version || len(hubNm2.Peers) != 2 {
		t.Fatalf("after static peer: v%d peers=%d", hubNm2.Version, len(hubNm2.Peers))
	}

	// Admin node list, then delete the spoke.
	var nodes []api.NodeInfo
	call(t, ts, "GET", "/v1/admin/nodes", adminToken, nil, &nodes)
	if len(nodes) != 2 {
		t.Fatalf("nodes: %d", len(nodes))
	}
	if code := call(t, ts, "DELETE", "/v1/admin/nodes/"+node.NodeID, adminToken, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	// Deleted node's credentials must stop working.
	if code := call(t, ts, "GET", "/v1/netmap?since=999999", node.AuthSecret, nil, nil); code != 401 {
		t.Fatalf("deleted node still authorized: %d", code)
	}
}

func TestStaticPeerLifecycle(t *testing.T) {
	ts := newTestServer(t)
	hub := enroll(t, ts, createToken(t, ts), api.RoleHub)

	var created api.StaticPeerCreateResponse
	if code := call(t, ts, "POST", "/v1/admin/static-peers", adminToken,
		api.StaticPeerCreateRequest{Name: "iphone"}, &created); code != 200 {
		t.Fatalf("create: %d", code)
	}
	if created.ID == "" {
		t.Fatal("create response has no id")
	}

	var peers []api.StaticPeerInfo
	call(t, ts, "GET", "/v1/admin/static-peers", adminToken, nil, &peers)
	if len(peers) != 1 || peers[0].ID != created.ID || peers[0].Name != "iphone" {
		t.Fatalf("list: %+v", peers)
	}

	// Config re-render must match the one issued at creation, QR must be a PNG.
	var conf api.StaticPeerConfigResponse
	if code := call(t, ts, "GET", "/v1/admin/static-peers/"+created.ID+"/config", adminToken, nil, &conf); code != 200 {
		t.Fatalf("config: %d", code)
	}
	if conf.ConfINI != created.ConfINI {
		t.Fatalf("re-rendered conf differs:\n%s\nvs\n%s", conf.ConfINI, created.ConfINI)
	}
	png, err := base64.StdEncoding.DecodeString(conf.QRPNGBase64)
	if err != nil || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("qr is not a png (err=%v, %d bytes)", err, len(png))
	}

	// Static peers appear only in the hub's netmap; watch it shrink on delete.
	var before api.Netmap
	call(t, ts, "GET", "/v1/netmap?since=0", hub.AuthSecret, nil, &before)

	if code := call(t, ts, "DELETE", "/v1/admin/static-peers/"+created.ID, adminToken, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := call(t, ts, "GET", "/v1/admin/static-peers/"+created.ID+"/config", adminToken, nil, nil); code != 404 {
		t.Fatalf("config after delete must be 404, got %d", code)
	}
	var after api.Netmap
	call(t, ts, "GET", "/v1/netmap?since=0", hub.AuthSecret, nil, &after)
	if after.Version <= before.Version || len(after.Peers) != len(before.Peers)-1 {
		t.Fatalf("netmap after delete: v%d→v%d peers %d→%d",
			before.Version, after.Version, len(before.Peers), len(after.Peers))
	}
}

func TestUIServed(t *testing.T) {
	ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/ui")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") ||
		!bytes.Contains(body, []byte("kai — панель управления")) {
		t.Fatalf("ui: %d %s (%d bytes)", resp.StatusCode, resp.Header.Get("Content-Type"), len(body))
	}
	// Root redirects to the UI.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	root, err := noRedirect.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	root.Body.Close()
	if root.StatusCode != 302 || root.Header.Get("Location") != "/ui" {
		t.Fatalf("root: %d → %q", root.StatusCode, root.Header.Get("Location"))
	}
}

func TestEnrollTokenSingleUse(t *testing.T) {
	ts := newTestServer(t)
	token := createToken(t, ts)
	enroll(t, ts, token, api.RoleHub)

	pair, _ := wgkeys.Generate()
	code := call(t, ts, "POST", "/v1/enroll", token,
		api.EnrollRequest{Hostname: "x", WGPublicKey: pair.Public.String()}, nil)
	if code != 401 {
		t.Fatalf("token reuse must be 401, got %d", code)
	}
}

func TestSecondHubRejected(t *testing.T) {
	ts := newTestServer(t)
	enroll(t, ts, createToken(t, ts), api.RoleHub)

	pair, _ := wgkeys.Generate()
	code := call(t, ts, "POST", "/v1/enroll", createToken(t, ts),
		api.EnrollRequest{Hostname: "hub2", Role: api.RoleHub, WGPublicKey: pair.Public.String()}, nil)
	if code != 409 {
		t.Fatalf("second hub must be 409, got %d", code)
	}
}

func TestAdminSession(t *testing.T) {
	ts := newTestServer(t)

	post := func(body string) *http.Response {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/admin/session", strings.NewReader(body))
		req.Header.Set("X-Kai-UI", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	bad := post(`{"token":"wrong"}`)
	bad.Body.Close()
	if bad.StatusCode != 401 || len(bad.Cookies()) != 0 {
		t.Fatalf("bad login: %d, cookies=%v", bad.StatusCode, bad.Cookies())
	}

	good := post(`{"token":"` + adminToken + `"}`)
	good.Body.Close()
	if good.StatusCode != 204 {
		t.Fatalf("login: %d", good.StatusCode)
	}
	var sess *http.Cookie
	for _, c := range good.Cookies() {
		if c.Name == "kai_admin_session" {
			sess = c
		}
	}
	if sess == nil || sess.Value == "" || !sess.HttpOnly {
		t.Fatalf("session cookie: %+v", sess)
	}

	get := func(withHeader bool) int {
		req, _ := http.NewRequest("GET", ts.URL+"/v1/admin/nodes", nil)
		req.AddCookie(sess)
		if withHeader {
			req.Header.Set("X-Kai-UI", "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(true); code != 200 {
		t.Fatalf("cookie auth: %d", code)
	}
	// Cookie without the UI header must not authenticate (CSRF guard).
	if code := get(false); code != 401 {
		t.Fatalf("cookie without header must be 401, got %d", code)
	}

	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/admin/session", nil)
	req.AddCookie(sess)
	req.Header.Set("X-Kai-UI", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if code := get(true); code != 401 {
		t.Fatalf("session must die after logout, got %d", code)
	}
}

func TestAdminAuthRequired(t *testing.T) {
	ts := newTestServer(t)
	if code := call(t, ts, "POST", "/v1/admin/tokens", "wrong", api.TokenCreateRequest{}, nil); code != 401 {
		t.Fatalf("bad admin token must be 401, got %d", code)
	}
}

func TestWithNodeTouchThrottled(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	hub := enroll(t, ts, createToken(t, ts), api.RoleHub)

	recent := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second)
	if err := srv.store.TouchNode(hub.NodeID, recent); err != nil {
		t.Fatal(err)
	}
	if code := call(t, ts, "POST", "/v1/status", hub.AuthSecret, api.StatusReport{}, nil); code != 204 {
		t.Fatalf("status: %d", code)
	}
	got, err := srv.store.NodeByID(hub.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSeen.Equal(recent) {
		t.Fatalf("TouchNode wrote within 30s window: last_seen %v -> %v", recent, got.LastSeen)
	}

	stale := time.Now().UTC().Add(-touchInterval - time.Second).Truncate(time.Second)
	if err := srv.store.TouchNode(hub.NodeID, stale); err != nil {
		t.Fatal(err)
	}
	if code := call(t, ts, "POST", "/v1/status", hub.AuthSecret, api.StatusReport{}, nil); code != 204 {
		t.Fatalf("status: %d", code)
	}
	got, err = srv.store.NodeByID(hub.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSeen.After(stale) {
		t.Fatalf("TouchNode did not refresh after 30s window: %v", got.LastSeen)
	}
}

type blockingDNS struct {
	mu            sync.Mutex
	records       map[string]string
	ensureCalls   atomic.Int32
	ensureStarted chan string
	releaseEnsure chan struct{}
	deleteStarted chan string
	releaseDelete chan struct{}
}

type callResult struct {
	code int
	err  error
}

func callErr(ts *httptest.Server, method, path, bearer string, in, out any) callResult {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return callResult{err: err}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		return callResult{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return callResult{err: err}
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return callResult{code: resp.StatusCode, err: fmt.Errorf("%s %s: decode: %w", method, path, err)}
		}
	}
	return callResult{code: resp.StatusCode}
}

func (b *blockingDNS) EnsureA(ctx context.Context, fqdn, ip string) error {
	b.ensureCalls.Add(1)
	b.mu.Lock()
	started, release := b.ensureStarted, b.releaseEnsure
	b.mu.Unlock()
	if started != nil {
		started <- fqdn
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.Lock()
	b.records[fqdn] = ip
	b.mu.Unlock()
	return nil
}

func (b *blockingDNS) DeleteA(ctx context.Context, fqdn string) error {
	b.mu.Lock()
	started, release := b.deleteStarted, b.releaseDelete
	b.mu.Unlock()
	if started != nil {
		started <- fqdn
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.Lock()
	delete(b.records, fqdn)
	b.mu.Unlock()
	return nil
}

func TestNodeDeleteWakesBeforeSlowDNS(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	bd := &blockingDNS{records: map[string]string{}}
	srv.dns = bd
	srv.cfg.Domain = "kai.example.com"

	enroll(t, ts, createToken(t, ts), api.RoleHub)
	spoke := enroll(t, ts, createToken(t, ts), api.RoleNode)
	if spoke.DNSName == "" {
		t.Fatal("expected spoke to get a DNS name")
	}

	bd.mu.Lock()
	bd.deleteStarted = make(chan string, 1)
	bd.releaseDelete = make(chan struct{})
	bd.mu.Unlock()

	wake := srv.wakeChan()
	done := make(chan callResult, 1)
	go func() {
		done <- callErr(ts, "DELETE", "/v1/admin/nodes/"+spoke.NodeID, adminToken, nil, nil)
	}()

	select {
	case <-wake:
	case <-time.After(5 * time.Second):
		close(bd.releaseDelete)
		t.Fatal("wakeChan did not fire before slow DNS DeleteA completed")
	}
	select {
	case fqdn := <-bd.deleteStarted:
		if fqdn != spoke.DNSName {
			close(bd.releaseDelete)
			t.Fatalf("DeleteA fqdn = %q, want %q", fqdn, spoke.DNSName)
		}
	case <-time.After(5 * time.Second):
		close(bd.releaseDelete)
		t.Fatal("DeleteA was not called")
	}
	close(bd.releaseDelete)
	res := <-done
	if res.err != nil || res.code != 204 {
		t.Fatalf("delete = %d (err=%v), want 204", res.code, res.err)
	}
}

func TestEnrollTokenCheckedBeforeDNSAndReleasesLock(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	bd := &blockingDNS{records: map[string]string{}}
	srv.dns = bd
	srv.cfg.Domain = "kai.example.com"

	enroll(t, ts, createToken(t, ts), api.RoleHub)
	beforeBad := bd.ensureCalls.Load()

	// Invalid enroll token must fail before any external DNS call.
	pair, _ := wgkeys.Generate()
	if code := call(t, ts, "POST", "/v1/enroll", "invalid-token",
		api.EnrollRequest{Hostname: "bad", WGPublicKey: pair.Public.String()}, nil); code != 401 {
		t.Fatalf("bad token: %d, want 401", code)
	}
	if bd.ensureCalls.Load() != beforeBad {
		t.Fatalf("EnsureA called for invalid token: %d -> %d", beforeBad, bd.ensureCalls.Load())
	}

	// Slow EnsureA during node enroll must not block static peer IP allocation.
	bd.mu.Lock()
	bd.ensureStarted = make(chan string, 2)
	bd.releaseEnsure = make(chan struct{})
	bd.mu.Unlock()

	tok := createToken(t, ts)
	var enrollResp api.EnrollResponse
	var spResp api.StaticPeerCreateResponse
	enrollDone := make(chan callResult, 1)
	spDone := make(chan callResult, 1)

	go func() {
		p, err := wgkeys.Generate()
		if err != nil {
			enrollDone <- callResult{err: err}
			return
		}
		enrollDone <- callErr(ts, "POST", "/v1/enroll", tok,
			api.EnrollRequest{Hostname: "spoke-1", OS: "linux", Role: api.RoleNode, WGPublicKey: p.Public.String()}, &enrollResp)
	}()
	select {
	case <-bd.ensureStarted:
	case <-time.After(5 * time.Second):
		close(bd.releaseEnsure)
		t.Fatal("first EnsureA did not start")
	}

	go func() {
		spDone <- callErr(ts, "POST", "/v1/admin/static-peers", adminToken,
			api.StaticPeerCreateRequest{Name: "phone-1"}, &spResp)
	}()
	select {
	case <-bd.ensureStarted:
	case <-time.After(5 * time.Second):
		close(bd.releaseEnsure)
		t.Fatal("static peer blocked on enrollMu while node EnsureA was in flight")
	}

	close(bd.releaseEnsure)
	if res := <-enrollDone; res.err != nil || res.code != 200 {
		t.Fatalf("enroll: %d err=%v", res.code, res.err)
	}
	if res := <-spDone; res.err != nil || res.code != 200 {
		t.Fatalf("static peer: %d err=%v", res.code, res.err)
	}
	if enrollResp.OverlayIP == spResp.OverlayIP {
		t.Fatalf("duplicate overlay IP allocated: %s", enrollResp.OverlayIP)
	}
	if enrollResp.DNSName == "" || spResp.DNSName == "" {
		t.Fatalf("missing DNS names: node=%q static=%q", enrollResp.DNSName, spResp.DNSName)
	}
	if n, err := srv.store.NodeByID(enrollResp.NodeID); err != nil || n.DNSName != enrollResp.DNSName {
		t.Fatalf("stored node dns = %q (err=%v), want %q", n.DNSName, err, enrollResp.DNSName)
	}
	if sp, err := srv.store.StaticPeerByID(spResp.ID); err != nil || sp.DNSName != spResp.DNSName {
		t.Fatalf("stored static peer dns = %q (err=%v), want %q", sp.DNSName, err, spResp.DNSName)
	}
}

func TestEnrollDNSRaceAndDelete(t *testing.T) {
	t.Run("backfill_wins_race_cleans_orphan", func(t *testing.T) {
		ts, srv := newTestServerSrv(t)
		bd := &blockingDNS{records: map[string]string{}}
		srv.dns = bd
		srv.cfg.Domain = "kai.example.com"
		enroll(t, ts, createToken(t, ts), api.RoleHub)

		release := make(chan struct{})
		started := make(chan string, 1)
		bd.mu.Lock()
		bd.ensureStarted = started
		bd.releaseEnsure = release
		bd.mu.Unlock()

		tok := createToken(t, ts)
		var enrollResp api.EnrollResponse
		enrollDone := make(chan callResult, 1)
		go func() {
			p, err := wgkeys.Generate()
			if err != nil {
				enrollDone <- callResult{err: err}
				return
			}
			enrollDone <- callErr(ts, "POST", "/v1/enroll", tok,
				api.EnrollRequest{Hostname: "spoke-race", OS: "linux", Role: api.RoleNode, WGPublicKey: p.Public.String()}, &enrollResp)
		}()

		var losingFQDN string
		select {
		case losingFQDN = <-started:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("enroll EnsureA did not start")
		}

		// Let BackfillDNS run unblocked while handleEnroll is still inside EnsureA.
		bd.mu.Lock()
		bd.ensureStarted = nil
		bd.releaseEnsure = nil
		bd.mu.Unlock()
		srv.BackfillDNS(context.Background())

		close(release)
		res := <-enrollDone
		if res.err != nil || res.code != 200 {
			t.Fatalf("enroll: %d err=%v", res.code, res.err)
		}
		stored, err := srv.store.NodeByID(enrollResp.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.DNSName == "" || enrollResp.DNSName != stored.DNSName || stored.DNSName == losingFQDN {
			t.Fatalf("dns mismatch: resp=%q stored=%q losing=%q", enrollResp.DNSName, stored.DNSName, losingFQDN)
		}
		bd.mu.Lock()
		_, orphanLeft := bd.records[losingFQDN]
		_, winnerKept := bd.records[stored.DNSName]
		bd.mu.Unlock()
		if orphanLeft || !winnerKept {
			t.Fatalf("dns records after race: orphanLeft=%v winnerKept=%v", orphanLeft, winnerKept)
		}
	})

	t.Run("deleted_during_ensure_dns", func(t *testing.T) {
		ts, srv := newTestServerSrv(t)
		bd := &blockingDNS{records: map[string]string{}}
		srv.dns = bd
		srv.cfg.Domain = "kai.example.com"
		enroll(t, ts, createToken(t, ts), api.RoleHub)

		release := make(chan struct{})
		started := make(chan string, 1)
		bd.mu.Lock()
		bd.ensureStarted = started
		bd.releaseEnsure = release
		bd.mu.Unlock()

		tok := createToken(t, ts)
		enrollDone := make(chan callResult, 1)
		go func() {
			p, err := wgkeys.Generate()
			if err != nil {
				enrollDone <- callResult{err: err}
				return
			}
			enrollDone <- callErr(ts, "POST", "/v1/enroll", tok,
				api.EnrollRequest{Hostname: "spoke-del", OS: "linux", Role: api.RoleNode, WGPublicKey: p.Public.String()}, nil)
		}()

		var orphanFQDN string
		select {
		case orphanFQDN = <-started:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("enroll EnsureA did not start")
		}

		// Delete the node before EnsureA returns.
		nodes, err := srv.store.Nodes()
		if err != nil {
			close(release)
			t.Fatal(err)
		}
		var spokeID string
		for _, n := range nodes {
			if n.Name == "spoke-del" {
				spokeID = n.ID
			}
		}
		if spokeID == "" {
			close(release)
			t.Fatal("spoke-del not found in store")
		}
		if code := call(t, ts, "DELETE", "/v1/admin/nodes/"+spokeID, adminToken, nil, nil); code != 204 {
			close(release)
			t.Fatalf("delete spoke: %d", code)
		}
		verAfterDelete, _ := srv.store.NetmapVersion()

		close(release)
		res := <-enrollDone
		if res.err != nil || res.code != 409 {
			t.Fatalf("enroll after delete = %d (err=%v), want 409", res.code, res.err)
		}
		bd.mu.Lock()
		_, orphanLeft := bd.records[orphanFQDN]
		bd.mu.Unlock()
		if orphanLeft {
			t.Fatalf("orphan DNS record %q was not deleted", orphanFQDN)
		}
		if verNow, _ := srv.store.NetmapVersion(); verNow != verAfterDelete {
			t.Fatalf("netmap bumped after deleted enroll: %d -> %d", verAfterDelete, verNow)
		}
		evs, _ := srv.store.Events(0, 20)
		for _, ev := range evs {
			if ev.Kind == evNodeEnroll && ev.Actor == "spoke-del" {
				t.Fatalf("unexpected enroll event logged for deleted node: %+v", ev)
			}
		}
	})
}

func BenchmarkHubStatusReport(b *testing.B) {
	for _, nPeers := range []int{10, 100} {
		b.Run(fmt.Sprintf("%d_peers", nPeers), func(b *testing.B) {
			runHubStatusBench(b, nPeers, false)
		})
	}
	b.Run("100_peers_changed", func(b *testing.B) {
		runHubStatusBench(b, 100, true)
	})
}

func runHubStatusBench(b *testing.B, nPeers int, rotateEndpoints bool) {
	st, err := store.Open(filepath.Join(b.TempDir(), "kai.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
	srv := NewServer(Config{
		PublicURL:      "https://coord.test:8443",
		HubEndpoint:    "coord.test:51820",
		OverlayCIDR:    netip.MustParsePrefix("100.87.0.0/16"),
		AdminTokenHash: sha256hex(adminToken),
		Fingerprint:    "ff00",
	}, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := srv.Handler()

	now := time.Now()
	hubPair, err := wgkeys.Generate()
	if err != nil {
		b.Fatal(err)
	}
	const hubSecret = "bench-hub-secret"
	if err := st.CreateNode(store.Node{
		ID:             "n_hub",
		Name:           "hub",
		OS:             "linux",
		Role:           string(api.RoleHub),
		WGPubKey:       hubPair.Public.String(),
		OverlayIP:      "100.87.0.1",
		AuthSecretHash: sha256hex(hubSecret),
		CreatedAt:      now,
		LastSeen:       now,
		Approved:       true,
	}); err != nil {
		b.Fatal(err)
	}

	obsA := make([]api.PeerObserved, 0, nPeers)
	obsB := make([]api.PeerObserved, 0, nPeers)
	for i := range nPeers {
		pair, err := wgkeys.Generate()
		if err != nil {
			b.Fatal(err)
		}
		ip := netip.AddrFrom4([4]byte{100, 87, byte((i + 2) / 256), byte((i + 2) % 256)})
		if err := st.CreateNode(store.Node{
			ID:             fmt.Sprintf("n_%03d", i),
			Name:           fmt.Sprintf("node-%03d", i),
			OS:             "linux",
			Role:           string(api.RoleNode),
			WGPubKey:       pair.Public.String(),
			OverlayIP:      ip.String(),
			AuthSecretHash: sha256hex(fmt.Sprintf("secret-%03d", i)),
			CreatedAt:      now,
			LastSeen:       now,
			Approved:       true,
		}); err != nil {
			b.Fatal(err)
		}
		obsA = append(obsA, api.PeerObserved{
			WGPublicKey: pair.Public.String(),
			Endpoint:    fmt.Sprintf("198.51.100.%d:%d", (i%250)+1, 51820+i),
		})
		obsB = append(obsB, api.PeerObserved{
			WGPublicKey: pair.Public.String(),
			Endpoint:    fmt.Sprintf("198.51.100.%d:%d", (i%250)+1, 52820+i),
		})
	}

	payloadA, err := json.Marshal(api.StatusReport{
		EndpointsLocal: []string{"192.168.1.1:51820"},
		PeersObserved:  obsA,
	})
	if err != nil {
		b.Fatal(err)
	}
	payloadB, err := json.Marshal(api.StatusReport{
		EndpointsLocal: []string{"192.168.1.1:51820"},
		PeersObserved:  obsB,
	})
	if err != nil {
		b.Fatal(err)
	}

	// Warm up so endpoints exist in SQLite before timing.
	req := httptest.NewRequest("POST", "/v1/status", bytes.NewReader(payloadA))
	req.Header.Set("Authorization", "Bearer "+hubSecret)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		b.Fatalf("warmup status: %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		body := payloadA
		if rotateEndpoints && i%2 == 1 {
			body = payloadB
		}
		req := httptest.NewRequest("POST", "/v1/status", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+hubSecret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			b.Fatalf("status: %d", rec.Code)
		}
	}
}
