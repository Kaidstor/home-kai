package coordinator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/apiclient"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
	"github.com/kaidstor/home-kai/internal/kktun"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

func TestKKTunSignedStream(t *testing.T) {
	ts, s := newTestServerSrv(t)
	enroll(t, ts, createToken(t, ts), api.RoleHub)
	pub, priv, _ := ed25519.GenerateKey(nil)
	pin := base64.StdEncoding.EncodeToString(pub)
	if err := s.store.SetMeta(metaLockPubKey, pin); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetMeta(metaLockActive, "1"); err != nil {
		t.Fatal(err)
	}
	dev, peer := net.Pipe()
	defer peer.Close()
	defer dev.Close()
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	g := &ipGateway{pool: netip.MustParsePrefix("100.87.0.128/25"), pin: pin, tun: dev, peers: make(map[netip.Addr]*ipSession)}
	s.gateway = g
	go g.route(1420)
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	fp := sha256.Sum256(srv.Certificate().Raw)
	token := createToken(t, ts)
	legacy, err := wgkeys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	old := api.EnrollRequest{Hostname: "client", Role: api.RoleNode, WGPublicKey: legacy.Public.String()}
	if code := call(t, ts, "POST", "/v1/enroll", token, old, nil); code != 426 {
		t.Fatalf("old agent silently joined over WireGuard: %d", code)
	}
	key, identity, _ := ed25519.GenerateKey(nil)
	var resp api.EnrollResponse
	req := api.EnrollRequest{Transport: "kktun", Hostname: "client", Role: api.RoleNode, KKTunPublicKey: base64.StdEncoding.EncodeToString(key)}
	if code := call(t, ts, "POST", "/v1/enroll", token, req, &resp); code != 200 || resp.OverlayIP != "100.87.0.130" {
		t.Fatalf("enrollment: %d %s", code, resp.OverlayIP)
	}
	client, err := apiclient.New(srv.URL, hex.EncodeToString(fp[:]), resp.AuthSecret)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dial := func(seed []byte) (io.ReadCloser, *io.PipeWriter, error) {
		cert, err := kktun.Certificate(seed)
		if err != nil {
			t.Fatal(err)
		}
		r, w := io.Pipe()
		t.Cleanup(func() { r.Close(); w.Close() })
		body, err := client.ConnectIP(ctx, cert, r)
		return body, w, err
	}
	if _, _, err := dial(identity.Seed()); err == nil {
		t.Fatal("unsigned identity accepted")
	}
	sig := ed25519.Sign(priv, api.LockMessage("kktun:"+req.KKTunPublicKey, resp.OverlayIP))
	if err := s.store.SetNodeLockSig(resp.NodeID, base64.StdEncoding.EncodeToString(sig)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dial(priv.Seed()); err == nil {
		t.Fatal("wrong client certificate accepted")
	}
	body, w, err := dial(identity.Seed())
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	p := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 100, 87, 0, 130, 100, 87, 0, 2}
	if _, err := w.Write(kktun.Frame(p)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(p))
	if _, err := io.ReadFull(peer, b); err != nil || !bytes.Equal(b, p) {
		t.Fatalf("IP to hub: %x %v", b, err)
	}
	p[15], p[19] = 2, 130
	if _, err := peer.Write(p); err != nil {
		t.Fatal(err)
	}
	b = make([]byte, len(p)+2)
	if _, err := io.ReadFull(body, b); err != nil || !bytes.Equal(b, kktun.Frame(p)) {
		t.Fatalf("return: %x %v", b, err)
	}
	if err := s.store.DeleteNode(resp.NodeID); err != nil {
		t.Fatal(err)
	}
	s.notifyNetmapChanged()
	if _, err := body.Read(b); err == nil || ctx.Err() != nil {
		t.Fatalf("revoked stream still open: %v", err)
	}
}

type controlledResponseWriter struct {
	header          http.Header
	status          int
	initialFlush    chan struct{}
	flushOnce       sync.Once
	flushCount      atomic.Int32
	flushes         chan struct{}
	deadlineCleared chan struct{}
	writes          chan []byte

	mu             sync.Mutex
	gate           chan struct{}
	entered        chan struct{}
	writeDeadlines []time.Time
}

func newControlledResponseWriter() *controlledResponseWriter {
	return &controlledResponseWriter{
		header:          make(http.Header),
		initialFlush:    make(chan struct{}),
		flushes:         make(chan struct{}, 64),
		deadlineCleared: make(chan struct{}, 64),
		writes:          make(chan []byte, 32),
	}
}

func (w *controlledResponseWriter) Header() http.Header { return w.header }
func (w *controlledResponseWriter) WriteHeader(code int) {
	w.status = code
}
func (w *controlledResponseWriter) Flush() {
	w.flushCount.Add(1)
	w.flushOnce.Do(func() { close(w.initialFlush) })
	select {
	case w.flushes <- struct{}{}:
	default:
	}
}
func (w *controlledResponseWriter) SetReadDeadline(time.Time) error { return nil }
func (w *controlledResponseWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.writeDeadlines = append(w.writeDeadlines, t)
	w.mu.Unlock()
	if t.IsZero() {
		select {
		case w.deadlineCleared <- struct{}{}:
		default:
		}
	}
	return nil
}
func (w *controlledResponseWriter) armWriteGate() (entered <-chan struct{}, release func()) {
	e := make(chan struct{})
	g := make(chan struct{})
	w.mu.Lock()
	w.entered = e
	w.gate = g
	w.mu.Unlock()
	var once sync.Once
	return e, func() { once.Do(func() { close(g) }) }
}
func (w *controlledResponseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	entered, gate := w.entered, w.gate
	w.entered, w.gate = nil, nil
	w.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if gate != nil {
		<-gate
	}
	w.writes <- bytes.Clone(p)
	return len(p), nil
}
func (w *controlledResponseWriter) deadlines() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.writeDeadlines)
}

func newDirectKKTunTestSetup(t *testing.T, ipStr string) (*Server, store.Node, *x509.Certificate) {
	t.Helper()
	_, s := newTestServerSrv(t)
	s.gateway = newIPGateway(s.cfg.OverlayCIDR, netip.MustParsePrefix("100.87.0.128/25"), "", io.ReadWriter(&chanTun{rx: make(chan []byte, 16), stop: make(chan struct{})}))
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, err := kktun.Certificate(priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	node := store.Node{
		ID:             "node-" + ipStr,
		Name:           "kktun-test",
		Role:           string(api.RoleNode),
		WGPubKey:       "kktun:" + base64.StdEncoding.EncodeToString(pub),
		OverlayIP:      ipStr,
		AuthSecretHash: sha256hex("secret-" + ipStr),
		CreatedAt:      now,
		LastSeen:       now,
		Approved:       true,
	}
	if err := s.store.CreateNode(node); err != nil {
		t.Fatal(err)
	}
	return s, node, leaf
}

func startHandleIP(t *testing.T, s *Server, node store.Node, leaf *x509.Certificate) (context.CancelFunc, *controlledResponseWriter, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		cancel()
		pr.Close()
		pw.Close()
	})
	req := httptest.NewRequest(http.MethodConnect, "https://coord.test/", pr).WithContext(ctx)
	req.ProtoMajor = 2
	req.Header.Set(kktun.Header, "1")
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}}
	rw := newControlledResponseWriter()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleIP(rw, req, node)
	}()
	select {
	case <-rw.initialFlush:
		<-rw.flushes
		<-rw.deadlineCleared // initial SetWriteDeadline(time.Time{}) check
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial response Flush")
	}
	return cancel, rw, done
}

func enqueueDirect(s *Server, dst netip.Addr, p []byte) {
	s.gateway.mu.RLock()
	sess := s.gateway.peers[dst]
	s.gateway.mu.RUnlock()
	bp := s.gateway.getBuf(len(p))
	copy(*bp, p)
	sess.queue <- bp
}

func decodeBatchTags(t *testing.T, batch []byte) []byte {
	t.Helper()
	var tags []byte
	err := kktun.Receive(bytes.NewReader(batch), 1420, func(p []byte) error {
		tags = append(tags, p[20])
		return nil
	})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Receive batch: %v", err)
	}
	return tags
}

func TestKKTunBatchCoalescingAndSinglePacketImmediate(t *testing.T) {
	dst := netip.MustParseAddr("100.87.0.130")
	src := netip.MustParseAddr("100.87.0.2")
	s, node, leaf := newDirectKKTunTestSetup(t, dst.String())
	cancel, rw, done := startHandleIP(t, s, node, leaf)

	// Single packet must flush immediately without waiting for more packets.
	single := makeIPv4Packet(24, src, dst)
	single[20] = 0x10
	enqueueDirect(s, dst, single)
	select {
	case got := <-rw.writes:
		if !bytes.Equal(got, kktun.Frame(single)) {
			t.Fatalf("single packet mismatch: got %d bytes", len(got))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("single packet was not flushed immediately")
	}
	<-rw.flushes
	<-rw.deadlineCleared
	if flushes := rw.flushCount.Load(); flushes != 2 { // initial + single packet
		t.Fatalf("flush count after single packet = %d, want 2", flushes)
	}

	// Pause inside Write for a trigger packet, queue 5 packets while paused,
	// then verify all 5 coalesce into one Write, one Flush, and one deadline pair.
	entered, release := rw.armWriteGate()
	trigger := makeIPv4Packet(24, src, dst)
	trigger[20] = 0x20
	enqueueDirect(s, dst, trigger)
	<-entered

	deadlinesBefore := len(rw.deadlines())
	flushesBefore := rw.flushCount.Load()
	for i := range 5 {
		p := makeIPv4Packet(24, src, dst)
		p[20] = byte(0x31 + i)
		enqueueDirect(s, dst, p)
	}
	release()

	if gotTrigger := <-rw.writes; !bytes.Equal(gotTrigger, kktun.Frame(trigger)) {
		t.Fatalf("trigger write mismatch")
	}
	<-rw.flushes
	<-rw.deadlineCleared
	gotBatch := <-rw.writes
	<-rw.flushes
	<-rw.deadlineCleared
	if tags := decodeBatchTags(t, gotBatch); !slices.Equal(tags, []byte{0x31, 0x32, 0x33, 0x34, 0x35}) {
		t.Fatalf("coalesced tags = %x, want 3132333435", tags)
	}
	// Trigger write + 1 coalesced batch write = 2 additional flushes (not 6).
	if gotFlushes := rw.flushCount.Load() - flushesBefore; gotFlushes != 2 {
		t.Fatalf("flushes for trigger + 5-pkt batch = %d, want 2", gotFlushes)
	}
	// After trigger clears deadline (1), coalesced batch sets non-zero + clears zero (2).
	dl := rw.deadlines()[deadlinesBefore:]
	if len(dl) != 3 || !dl[0].IsZero() || dl[1].IsZero() || !dl[2].IsZero() {
		t.Fatalf("unexpected write deadline sequence: %v", dl)
	}

	cancel()
	<-done
}

func TestKKTunBatchFiltersDisallowedSrc(t *testing.T) {
	dst := netip.MustParseAddr("100.87.0.130")
	s, node, leaf := newDirectKKTunTestSetup(t, dst.String())
	cancel, rw, done := startHandleIP(t, s, node, leaf)

	entered, release := rw.armWriteGate()
	trigger := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.2"), dst)
	trigger[20] = 0x01
	enqueueDirect(s, dst, trigger)
	<-entered

	// Mix invalid/disallowed packets with valid ones in the same batch.
	badOverlayNet := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.0"), dst)
	goodA := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.2"), dst)
	goodA[20] = 0xaa
	badPoolBcast := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.255"), dst)
	malformed := []byte{0x45, 0, 0, 10, 1, 2, 3, 4, 5, 6}
	goodB := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.131"), dst)
	goodB[20] = 0xbb

	for _, p := range [][]byte{badOverlayNet, goodA, badPoolBcast, malformed, goodB} {
		enqueueDirect(s, dst, p)
	}
	release()

	<-rw.writes // trigger
	gotBatch := <-rw.writes
	if tags := decodeBatchTags(t, gotBatch); !slices.Equal(tags, []byte{0xaa, 0xbb}) {
		t.Fatalf("filtered batch tags = %x, want aabb", tags)
	}

	// A batch with only disallowed packets must not trigger any Write/Flush.
	entered2, release2 := rw.armWriteGate()
	enqueueDirect(s, dst, trigger)
	<-entered2
	flushesBefore := rw.flushCount.Load()
	enqueueDirect(s, dst, makeIPv4Packet(24, netip.MustParseAddr("100.87.0.128"), dst))
	enqueueDirect(s, dst, makeIPv4Packet(24, netip.MustParseAddr("100.87.255.255"), dst))
	release2()
	<-rw.writes // trigger2
	<-rw.flushes

	// Sentinel proves the 2 disallowed packets were already processed and dropped without writing.
	sentinel := makeIPv4Packet(24, netip.MustParseAddr("100.87.0.2"), dst)
	sentinel[20] = 0xee
	enqueueDirect(s, dst, sentinel)
	gotSentinel := <-rw.writes
	<-rw.flushes
	if tags := decodeBatchTags(t, gotSentinel); !slices.Equal(tags, []byte{0xee}) {
		t.Fatalf("sentinel tags = %x, want ee", tags)
	}
	if gotFlushes := rw.flushCount.Load() - flushesBefore; gotFlushes != 2 { // trigger2 + sentinel only
		t.Fatalf("unexpected flush for all-disallowed batch: flushes=%d, want 2", gotFlushes)
	}

	cancel()
	<-done
}

func TestKKTunSessionCancelAndReplacement(t *testing.T) {
	dst := netip.MustParseAddr("100.87.0.130")
	src := netip.MustParseAddr("100.87.0.2")
	s, node, leaf := newDirectKKTunTestSetup(t, dst.String())

	cancel1, _, done1 := startHandleIP(t, s, node, leaf)
	defer cancel1()

	// Opening a second session for the same IP must stop the first session cleanly.
	cancel2, rw2, done2 := startHandleIP(t, s, node, leaf)
	select {
	case <-done1:
	case <-time.After(5 * time.Second):
		t.Fatal("replaced session did not stop")
	}

	// New session receives packets.
	p := makeIPv4Packet(24, src, dst)
	p[20] = 0x42
	enqueueDirect(s, dst, p)
	if tags := decodeBatchTags(t, <-rw2.writes); !slices.Equal(tags, []byte{0x42}) {
		t.Fatalf("new session tags = %x, want 42", tags)
	}

	// Cancel while queue is packed: handler must exit promptly without writing queued packets.
	entered, release := rw2.armWriteGate()
	enqueueDirect(s, dst, p)
	<-entered
	for range 32 {
		enqueueDirect(s, dst, p)
	}
	cancel2()
	release()
	<-rw2.writes // in-flight write before cancel
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled session with full queue did not exit")
	}
	select {
	case extra := <-rw2.writes:
		t.Fatalf("unexpected write after cancel: %d bytes", len(extra))
	default:
	}
}

func TestKKTunWakeRevokesViaSnapshot(t *testing.T) {
	t.Run("policy_enabled", func(t *testing.T) {
		dst := netip.MustParseAddr("100.87.0.130")
		src := netip.MustParseAddr("100.87.0.2")
		s, node, leaf := newDirectKKTunTestSetup(t, dst.String())
		// Pre-warm the cached snapshot before the stream opens.
		if _, err := s.getNetmapSnapshot(); err != nil {
			t.Fatal(err)
		}
		cancel, rw, done := startHandleIP(t, s, node, leaf)
		defer cancel()

		// A disabled policy bump must refresh the snapshot without closing the stream.
		if err := s.store.CreatePolicy(store.Policy{
			ID: "pol_off", Name: "off", Protocol: "any", Enabled: false, CreatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.bumpNetmap(); err != nil {
			t.Fatal(err)
		}
		pkt := makeIPv4Packet(24, src, dst)
		pkt[20] = 0x55
		enqueueDirect(s, dst, pkt)
		select {
		case got := <-rw.writes:
			if tags := decodeBatchTags(t, got); !slices.Equal(tags, []byte{0x55}) {
				t.Fatalf("stream packet mismatch after disabled policy: %x", tags)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stream did not stay alive after disabled policy bump")
		}

		// Enabling a policy bumps netmap and must immediately revoke the KKTun tunnel via snapshot.
		if err := s.store.CreatePolicy(store.Policy{
			ID: "pol_on", Name: "on", Protocol: "any", Enabled: true, CreatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.bumpNetmap(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("KKTun stream stayed open after enabling ACL policy")
		}
	})

	t.Run("node_deleted", func(t *testing.T) {
		dst := netip.MustParseAddr("100.87.0.130")
		s, node, leaf := newDirectKKTunTestSetup(t, dst.String())
		if _, err := s.getNetmapSnapshot(); err != nil {
			t.Fatal(err)
		}
		cancel, _, done := startHandleIP(t, s, node, leaf)
		defer cancel()

		if err := s.store.DeleteNode(node.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.bumpNetmap(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("KKTun stream stayed open after deleting node")
		}
	})
}

func makeIPv4Packet(size int, src, dst netip.Addr) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	p[8] = 64
	p[9] = 17
	s4 := src.As4()
	d4 := dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	return p
}

type chanTun struct {
	rx   chan []byte
	stop chan struct{}
}

func (c *chanTun) Read(p []byte) (int, error) {
	select {
	case <-c.stop:
		return 0, io.EOF
	case pkt := <-c.rx:
		return copy(p, pkt), nil
	}
}

func (c *chanTun) Write(p []byte) (int, error) { return len(p), nil }

func newBenchKKTunServer(b *testing.B, tun io.ReadWriter) (*Server, *httptest.Server, string) {
	b.Helper()
	st, err := store.Open(filepath.Join(b.TempDir(), "kai.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
	s := NewServer(Config{
		PublicURL:      "https://coord.test:8443",
		HubEndpoint:    "coord.test:51820",
		OverlayCIDR:    netip.MustParsePrefix("100.87.0.0/16"),
		MTU:            1420,
		AdminTokenHash: sha256hex(adminToken),
		Fingerprint:    "ff00",
	}, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	g := newIPGateway(s.cfg.OverlayCIDR, netip.MustParsePrefix("100.87.0.128/25"), "", tun)
	s.gateway = g
	routeDone := make(chan struct{})
	go func() {
		defer close(routeDone)
		_ = g.route(1420)
	}()
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	b.Cleanup(func() {
		srv.Close()
		<-routeDone
	})
	fp := sha256.Sum256(srv.Certificate().Raw)
	return s, srv, hex.EncodeToString(fp[:])
}

func dialBenchKKTunPeer(b *testing.B, s *Server, srvURL, fp, id, ip string) (io.ReadCloser, func()) {
	b.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	secret := "secret-" + id
	now := time.Now()
	if err := s.store.CreateNode(store.Node{
		ID:             id,
		Name:           id,
		Role:           string(api.RoleNode),
		WGPubKey:       "kktun:" + base64.StdEncoding.EncodeToString(pub),
		OverlayIP:      ip,
		AuthSecretHash: sha256hex(secret),
		CreatedAt:      now,
		LastSeen:       now,
		Approved:       true,
	}); err != nil {
		b.Fatal(err)
	}
	client, err := apiclient.New(srvURL, fp, secret)
	if err != nil {
		b.Fatal(err)
	}
	cert, err := kktun.Certificate(priv.Seed())
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(b.Context())
	r, w := io.Pipe()
	body, err := client.ConnectIP(ctx, cert, r)
	if err != nil {
		cancel()
		r.Close()
		w.Close()
		b.Fatal(err)
	}
	cleanup := func() {
		cancel()
		body.Close()
		r.Close()
		w.Close()
	}
	return body, cleanup
}

func BenchmarkKKTunStreamDownlink(b *testing.B) {
	tun := &chanTun{rx: make(chan []byte, 256), stop: make(chan struct{})}
	s, srv, fp := newBenchKKTunServer(b, tun)
	defer close(tun.stop)

	body, cleanup := dialBenchKKTunPeer(b, s, srv.URL, fp, "bench-peer", "100.87.0.130")
	defer cleanup()

	pkt := makeIPv4Packet(1400, netip.MustParseAddr("100.87.0.2"), netip.MustParseAddr("100.87.0.130"))
	// Warmup one packet to guarantee the peer session is registered and H2 stream is live.
	tun.rx <- pkt
	warmDone := errors.New("warm")
	if err := kktun.Receive(body, 1420, func(p []byte) error { return warmDone }); !errors.Is(err, warmDone) {
		b.Fatalf("warmup receive: %v", err)
	}

	const window = 64
	tokens := make(chan struct{}, window)
	for range window {
		tokens <- struct{}{}
	}
	prodStop := make(chan struct{})
	prodDone := make(chan struct{})
	go func() {
		defer close(prodDone)
		for {
			select {
			case <-prodStop:
				return
			case <-tokens:
			}
			select {
			case <-prodStop:
				return
			case tun.rx <- pkt:
			}
		}
	}()
	defer func() {
		close(prodStop)
		<-prodDone
	}()

	errDone := errors.New("done")
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	received := 0
	err := kktun.Receive(body, 1420, func(p []byte) error {
		received++
		if received >= b.N {
			return errDone
		}
		select {
		case tokens <- struct{}{}:
		default:
		}
		return nil
	})
	b.StopTimer()
	if !errors.Is(err, errDone) {
		b.Fatalf("receive: %v", err)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "pkt/s")
}

func BenchmarkKKTunSinglePacketP99UnderLoad(b *testing.B) {
	tun := &chanTun{rx: make(chan []byte, 256), stop: make(chan struct{})}
	s, srv, fp := newBenchKKTunServer(b, tun)
	defer close(tun.stop)

	probeBody, probeCleanup := dialBenchKKTunPeer(b, s, srv.URL, fp, "probe-peer", "100.87.0.130")
	defer probeCleanup()
	loadBody, loadCleanup := dialBenchKKTunPeer(b, s, srv.URL, fp, "load-peer", "100.87.0.131")
	defer loadCleanup()

	probePkt := makeIPv4Packet(64, netip.MustParseAddr("100.87.0.2"), netip.MustParseAddr("100.87.0.130"))
	loadPkt := makeIPv4Packet(1400, netip.MustParseAddr("100.87.0.2"), netip.MustParseAddr("100.87.0.131"))

	// Background load peer: 64-packet sliding window keeping route/H2 active.
	const window = 64
	tokens := make(chan struct{}, window)
	for range window {
		tokens <- struct{}{}
	}
	bgStop := make(chan struct{})
	var bgDone [2]chan struct{}
	bgDone[0], bgDone[1] = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(bgDone[0])
		for {
			select {
			case <-bgStop:
				return
			case <-tokens:
			}
			select {
			case <-bgStop:
				return
			case tun.rx <- loadPkt:
			}
		}
	}()
	go func() {
		defer close(bgDone[1])
		_ = kktun.Receive(loadBody, 1420, func(p []byte) error {
			select {
			case <-bgStop:
				return io.EOF
			case tokens <- struct{}{}:
			default:
			}
			return nil
		})
	}()

	// Probe reader goroutine notifies on each single probe packet received.
	probeRecv := make(chan time.Time, 1)
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		_ = kktun.Receive(probeBody, 1420, func(p []byte) error {
			probeRecv <- time.Now()
			return nil
		})
	}()

	// Warmup one probe packet.
	tun.rx <- probePkt
	<-probeRecv

	latencies := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		start := time.Now()
		tun.rx <- probePkt
		end := <-probeRecv
		latencies = append(latencies, end.Sub(start))
	}
	b.StopTimer()

	close(bgStop)
	loadCleanup()
	probeCleanup()
	<-bgDone[0]
	<-bgDone[1]
	<-probeDone

	slices.Sort(latencies)
	if len(latencies) > 0 {
		p50 := latencies[len(latencies)*50/100]
		p99Idx := (len(latencies)*99 + 99) / 100
		if p99Idx >= len(latencies) {
			p99Idx = len(latencies) - 1
		}
		p99 := latencies[p99Idx]
		b.ReportMetric(float64(p50.Nanoseconds())/1e3, "p50-us")
		b.ReportMetric(float64(p99.Nanoseconds())/1e3, "p99-us")
	}
}
