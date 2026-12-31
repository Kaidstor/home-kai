package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/kktun"
)

func makeAgentIPv4(size int, src, dst netip.Addr, tag byte) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	p[8] = 64
	p[9] = 17
	s4 := src.As4()
	d4 := dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	if size > 20 {
		p[20] = tag
	}
	return p
}

func TestRunKKTunRestoresCachedHostsOn304(t *testing.T) {
	netmap304 := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/netmap":
			if r.URL.Query().Get("since") == "7" {
				select {
				case netmap304 <- struct{}{}:
				default:
				}
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		case r.Method == http.MethodConnect:
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	fp := sha256.Sum256(srv.Certificate().Raw)
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cachedHosts := []api.HostEntry{
		{Name: "hub.kai", IP: "100.87.0.1"},
		{Name: "mac.kai", IP: "100.87.0.130"},
	}
	st := &State{
		Transport:      "kktun",
		KKTunSeed:      priv.Seed(),
		CoordinatorURL: srv.URL,
		Fingerprint:    hex.EncodeToString(fp[:]),
		NodeID:         "n1",
		AuthSecret:     "secret",
		Role:           api.RoleNode,
		OverlayIP:      "100.87.0.130",
		OverlayCIDR:    "100.87.0.0/16",
		MTU:            1420,
		Netmap:         &api.Netmap{Version: 7, Hosts: cachedHosts},
	}
	a, err := New(st, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.overlay = netip.MustParsePrefix(st.OverlayCIDR)

	dev, peer := net.Pipe()
	defer peer.Close()
	hostUpdates := make(chan []api.HostEntry, 4)

	origOpen := openKKTunClient
	origSync := syncKKTunHosts
	origLocal := serveKKTunLocalAPI
	openKKTunClient = func(netip.Addr, netip.Prefix, int) (io.ReadWriteCloser, error) { return dev, nil }
	syncKKTunHosts = func(_ *Agent, entries []api.HostEntry) {
		hostUpdates <- slices.Clone(entries)
	}
	serveKKTunLocalAPI = func(*Agent, context.Context) {}
	t.Cleanup(func() {
		openKKTunClient = origOpen
		syncKKTunHosts = origSync
		serveKKTunLocalAPI = origLocal
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- a.runKKTun(ctx, netip.MustParseAddr(st.OverlayIP))
	}()

	select {
	case got := <-hostUpdates:
		if !slices.Equal(got, cachedHosts) {
			t.Fatalf("startup hosts = %+v, want %+v", got, cachedHosts)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cached hosts restore")
	}
	select {
	case <-netmap304:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for 304 netmap poll")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runKKTun: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runKKTun shutdown")
	}
	select {
	case got := <-hostUpdates:
		if len(got) != 0 {
			t.Fatalf("shutdown hosts = %+v, want empty", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for hosts cleanup on shutdown")
	}
}

type signalWriter struct {
	once   sync.Once
	signal chan struct{}
}

func (s *signalWriter) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.signal) })
	return len(p), nil
}

func TestStreamIPDrainsStaleQueueBeforeConnect(t *testing.T) {
	ip := netip.MustParseAddr("100.87.0.130")
	dst := netip.MustParseAddr("100.87.0.2")
	connectEntered := make(chan struct{})
	releaseConnect := make(chan struct{})
	received := make(chan byte, 8)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(connectEntered)
		<-releaseConnect
		w.Header().Set(kktun.Header, "1")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		// Send one downlink packet after 200 OK so the test observes streamIP
		// reaching Receive (after drainStale and connected=true) via an event.
		_, _ = w.Write(kktun.Frame(makeAgentIPv4(24, dst, ip, 0x55)))
		_ = rc.Flush()
		_ = kktun.Receive(r.Body, 1420, func(p []byte) error {
			received <- p[20]
			return nil
		})
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()

	fp := sha256.Sum256(srv.Certificate().Raw)
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := kktun.Certificate(priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	st := &State{
		Transport:      "kktun",
		CoordinatorURL: srv.URL,
		Fingerprint:    hex.EncodeToString(fp[:]),
		AuthSecret:     "secret",
		OverlayIP:      ip.String(),
		OverlayCIDR:    "100.87.0.0/16",
		MTU:            1420,
	}
	a, err := New(st, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.overlay = netip.MustParsePrefix(st.OverlayCIDR)

	pool := &sync.Pool{}
	packets := make(chan *[]byte, 16)
	for _, tag := range []byte{0x01, 0x02} {
		p := makeAgentIPv4(24, ip, dst, tag)
		packets <- &p
	}

	connected := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- a.streamIP(ctx, cert, packets, pool, &signalWriter{signal: connected}, ip)
	}()

	select {
	case <-connectEntered:
	case err := <-done:
		t.Fatalf("streamIP exited before CONNECT: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for CONNECT request")
	}
	if a.connected.Load() {
		t.Fatal("agent marked connected before CONNECT 200")
	}
	close(releaseConnect)

	select {
	case <-connected:
	case err := <-done:
		t.Fatalf("streamIP exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for KKTun stream connect")
	}
	if !a.connected.Load() {
		t.Fatal("agent not marked connected after CONNECT 200")
	}

	fresh := makeAgentIPv4(24, ip, dst, 0x99)
	packets <- &fresh

	select {
	case tag := <-received:
		if tag != 0x99 {
			t.Fatalf("received stale packet tag 0x%02x before fresh 0x99", tag)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fresh packet")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for streamIP shutdown")
	}
}

type gatedWriter struct {
	mu      sync.Mutex
	gate    chan struct{}
	entered chan struct{}
	writes  chan []byte
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	gate := g.gate
	entered := g.entered
	g.gate = nil
	g.entered = nil
	g.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if gate != nil {
		<-gate
	}
	g.writes <- bytes.Clone(p)
	return len(p), nil
}

func TestWriteKKTunBatchesCoalescesAndFlushesSingle(t *testing.T) {
	src := netip.MustParseAddr("100.87.0.130")
	dst := netip.MustParseAddr("100.87.0.2")
	pool := &sync.Pool{}
	packets := make(chan *[]byte, 16)
	gw := &gatedWriter{writes: make(chan []byte, 8)}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeKKTunBatches(ctx, packets, pool, 1420, gw)
	}()

	// Single packet must flush immediately without waiting for more packets.
	single := makeAgentIPv4(24, src, dst, 0x10)
	packets <- &single
	gotSingle := <-gw.writes
	if !bytes.Equal(gotSingle, kktun.Frame(single)) {
		t.Fatalf("single packet write mismatch: got %d bytes", len(gotSingle))
	}

	// Block the next write, queue 5 packets while blocked, then release and verify
	// all 5 coalesce into one Write call.
	gate := make(chan struct{})
	entered := make(chan struct{})
	gw.mu.Lock()
	gw.gate = gate
	gw.entered = entered
	gw.mu.Unlock()

	trigger := makeAgentIPv4(24, src, dst, 0x20)
	packets <- &trigger
	<-entered

	var expected []byte
	for i := range 5 {
		p := makeAgentIPv4(24, src, dst, byte(0x30+i))
		expected = kktun.AppendFrame(expected, p)
		packets <- &p
	}
	close(gate)

	if gotTrigger := <-gw.writes; !bytes.Equal(gotTrigger, kktun.Frame(trigger)) {
		t.Fatalf("trigger write mismatch")
	}
	gotBatch := <-gw.writes
	if !bytes.Equal(gotBatch, expected) {
		t.Fatalf("coalesced batch len=%d, want %d", len(gotBatch), len(expected))
	}

	// Verify round-trip decoding of the coalesced batch.
	var tags []byte
	err := kktun.Receive(bytes.NewReader(gotBatch), 1420, func(p []byte) error {
		tags = append(tags, p[20])
		return nil
	})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Receive: %v", err)
	}
	if !slices.Equal(tags, []byte{0x30, 0x31, 0x32, 0x33, 0x34}) {
		t.Fatalf("decoded tags = %x", tags)
	}

	cancel()
	<-done
}
