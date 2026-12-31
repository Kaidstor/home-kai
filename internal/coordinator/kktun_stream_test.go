package coordinator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/apiclient"
	"github.com/kaidstor/home-kai/internal/kktun"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

func TestKKTunBatchFiltersEveryFrameAndPreservesOrder(t *testing.T) {
	frame := func(src byte, size int) []byte {
		p := make([]byte, size)
		p[0], p[2], p[3], p[12], p[15] = 0x45, byte(size>>8), byte(size), 100, src
		return kktun.Frame(p)
	}
	first, last := frame(2, 20), frame(3, 1420)
	s := ipSession{queue: make(chan []byte, 2)}
	s.queue <- frame(0, 100)
	s.queue <- last
	got, count := s.batch(nil, first, 1420, func(ip netip.Addr) bool { return ip.As4()[3] != 0 })
	if count != 2 || !bytes.Equal(got, append(first, last...)) {
		t.Fatalf("mixed burst returned %d packets, %d bytes", count, len(got))
	}
}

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
