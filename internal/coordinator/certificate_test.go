package coordinator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/certificates"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
)

type testCertificateIssuer struct {
	calls   atomic.Int32
	started chan string
	release chan struct{}
}

func (i *testCertificateIssuer) Issue(ctx context.Context, names []string, der []byte) ([]byte, error) {
	i.calls.Add(1)
	if i.started != nil {
		select {
		case i.started <- names[0]:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-i.release:
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	out, err := x509.CreateCertificate(rand.Reader, cert, cert, csr.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: out}), nil
}

func csrFor(t testing.TB, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestCertificateAuthorizationAndCache(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	node := enroll(t, ts, createToken(t, ts), api.RoleNode)
	const name = "assigned.kai.example.com"
	srv.cfg.Domain = "kai.example.com"
	if err := srv.store.SetNodeDNSName(node.NodeID, name); err != nil {
		t.Fatal(err)
	}
	issuer := &testCertificateIssuer{release: make(chan struct{})}
	dir := t.TempDir()
	if err := srv.EnableCertificates(dir, issuer, nil); err != nil {
		t.Fatal(err)
	}
	good := api.CertificateRequest{CSR: csrFor(t, name)}
	for _, tc := range []struct {
		token string
		csr   []byte
		want  int
	}{
		{"", good.CSR, 401}, {adminToken, good.CSR, 401},
		{node.AuthSecret, csrFor(t, "other.kai.example.com"), 400},
		{node.AuthSecret, csrFor(t, name, "other.kai.example.com"), 400},
		{node.AuthSecret, []byte("bad"), 400},
	} {
		if code := call(t, ts, "POST", "/v1/certificate", tc.token, api.CertificateRequest{CSR: tc.csr}, nil); code != tc.want {
			t.Fatalf("status %d, want %d", code, tc.want)
		}
	}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, nil); code != 202 {
		t.Fatalf("start: %d", code)
	}
	done := srv.certificates.issuanceDone(node.NodeID)
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, nil); code != 202 {
		t.Fatalf("pending: %d", code)
	}
	close(issuer.release)
	waitDone(t, done)
	var out api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, &out); code != 200 {
		t.Fatalf("issuance status: %d", code)
	}
	if issuer.calls.Load() != 1 || out.FullchainPEM == "" {
		t.Fatal("duplicate issuance or missing certificate")
	}
	if _, err := matchesCertificate([]byte(out.FullchainPEM), mustCSR(t, good.CSR)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, sha256hex(node.NodeID)+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record certificateRecord
	if err := json.Unmarshal(b, &record); err != nil {
		t.Fatal(err)
	}
	if record.NextAttempt.Before(time.Now()) {
		t.Fatal("retry fence not persisted")
	}
	if err := srv.EnableCertificates(dir, issuer, nil); err != nil {
		t.Fatal(err)
	}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, nil); code != 200 {
		t.Fatalf("cache after restart: %d", code)
	}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, api.CertificateRequest{CSR: csrFor(t, name)}, nil); code != 202 {
		t.Fatalf("key replacement must respect cooldown: %d", code)
	}
}

func waitDone(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("certificate issuance did not finish")
	}
}

func mustCSR(t *testing.T, der []byte) *x509.CertificateRequest {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestCertificateUnapprovedAndDisabled(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	srv.cfg.RequireApproval = true
	node := enroll(t, ts, createToken(t, ts), api.RoleNode)
	req := api.CertificateRequest{CSR: csrFor(t, "pending.kai.example.com")}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, req, nil); code != 503 {
		t.Fatalf("disabled: %d", code)
	}
	srv.cfg.Domain = "kai.example.com"
	if err := srv.store.SetNodeDNSName(node.NodeID, "pending.kai.example.com"); err != nil {
		t.Fatal(err)
	}
	issuer := &testCertificateIssuer{release: make(chan struct{})}
	if err := srv.EnableCertificates(t.TempDir(), issuer, nil); err != nil {
		t.Fatal(err)
	}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, req, nil); code != 403 {
		t.Fatalf("unapproved: %d", code)
	}
	if issuer.calls.Load() != 0 {
		t.Fatal("unapproved node reached issuer")
	}
}

func TestCertificateServiceNames(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	mac := enroll(t, ts, createToken(t, ts), api.RoleNode)
	other := enroll(t, ts, createToken(t, ts), api.RoleNode)
	srv.cfg.Domain = "kai.example.com"
	const (
		macDNS   = "mac.kai.example.com"
		otherDNS = "other.kai.example.com"
		findler  = "findler-dev.kai.example.com"
		elastic  = "elastic-mcp.kai.example.com"
	)
	if err := srv.store.SetNodeDNSName(mac.NodeID, macDNS); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetNodeDNSName(other.NodeID, otherDNS); err != nil {
		t.Fatal(err)
	}
	issuer := &testCertificateIssuer{release: make(chan struct{})}
	if err := srv.EnableCertificates(t.TempDir(), issuer, map[string][]string{macDNS: {findler, elastic}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token string
		names []string
	}{
		{mac.AuthSecret, []string{macDNS, findler}},
		{mac.AuthSecret, []string{macDNS, findler, findler}},
		{mac.AuthSecret, []string{macDNS, findler, elastic, otherDNS}},
		{other.AuthSecret, []string{otherDNS, findler, elastic}},
	} {
		if code := call(t, ts, "POST", "/v1/certificate", tc.token, api.CertificateRequest{CSR: csrFor(t, tc.names...)}, nil); code != 400 {
			t.Fatalf("unexpected status %d for %v", code, tc.names)
		}
	}
	if issuer.calls.Load() != 0 {
		t.Fatal("an unauthorized CSR reached the issuer")
	}
	req := api.CertificateRequest{CSR: csrFor(t, elastic, macDNS, findler)}
	if code := call(t, ts, "POST", "/v1/certificate", mac.AuthSecret, req, nil); code != 202 {
		t.Fatalf("start status: %d", code)
	}
	done := srv.certificates.issuanceDone(mac.NodeID)
	close(issuer.release)
	waitDone(t, done)
	var out api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", mac.AuthSecret, req, &out); code != 200 {
		t.Fatalf("issuance status: %d", code)
	}
	if issuer.calls.Load() != 1 {
		t.Fatal("duplicate issuance")
	}
	if _, err := matchesCertificate([]byte(out.FullchainPEM), mustCSR(t, req.CSR)); err != nil {
		t.Fatal(err)
	}
}

func TestValidateServiceNamesRejectsOverlapsAndWildcards(t *testing.T) {
	const domain = "kai.example.com"
	const node = "mac." + domain
	for _, aliases := range []map[string][]string{
		{node: {"*." + domain}},
		{node: {"elastic-mcp.other.example.com"}},
		{node: {"p562fx1wys961qi6." + domain}},
		{node: {node}},
		{node: {"service." + domain, "service." + domain}},
		{node: {"service." + domain}, "other." + domain: {"service." + domain}},
	} {
		if err := validateServiceNames(domain, aliases); err == nil {
			t.Fatalf("accepted invalid names: %v", aliases)
		}
	}
}

func TestCertificateParallelNodesAndPerNodeSerialization(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	type testNode struct {
		enrolled api.EnrollResponse
		dns      string
		req      api.CertificateRequest
	}
	nodes := make([]testNode, maxConcurrentIssuances+1)
	for i := range nodes {
		en := enroll(t, ts, createToken(t, ts), api.RoleNode)
		nodes[i] = testNode{enrolled: en}
	}
	srv.cfg.Domain = "kai.example.com"
	for i := range nodes {
		dnsName := string(rune('a'+i)) + ".kai.example.com"
		if err := srv.store.SetNodeDNSName(nodes[i].enrolled.NodeID, dnsName); err != nil {
			t.Fatal(err)
		}
		nodes[i].dns = dnsName
		nodes[i].req = api.CertificateRequest{CSR: csrFor(t, dnsName)}
	}
	issuer := &testCertificateIssuer{
		started: make(chan string, maxConcurrentIssuances+2),
		release: make(chan struct{}),
	}
	if err := srv.EnableCertificates(t.TempDir(), issuer, nil); err != nil {
		t.Fatal(err)
	}

	// Two different nodes must issue in parallel; a repeat from the same node must return 202.
	dones := make([]<-chan struct{}, maxConcurrentIssuances)
	for i := 0; i < 2; i++ {
		if code := call(t, ts, "POST", "/v1/certificate", nodes[i].enrolled.AuthSecret, nodes[i].req, nil); code != 202 {
			t.Fatalf("node %d start: %d", i, code)
		}
		dones[i] = srv.certificates.issuanceDone(nodes[i].enrolled.NodeID)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-issuer.started:
		case <-time.After(5 * time.Second):
			t.Fatal("expected two nodes to enter Issue concurrently")
		}
	}
	var dupResp api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", nodes[0].enrolled.AuthSecret, nodes[0].req, &dupResp); code != 202 || dupResp.RetryAfterSec != 30 {
		t.Fatalf("duplicate node request: code=%d retry=%d", code, dupResp.RetryAfterSec)
	}
	if issuer.calls.Load() != 2 {
		t.Fatalf("same node started duplicate issuance: calls=%d", issuer.calls.Load())
	}

	// Fill remaining semaphore slots; the 5th node must get 202 without entering Issue or burning cooldown.
	for i := 2; i < maxConcurrentIssuances; i++ {
		if code := call(t, ts, "POST", "/v1/certificate", nodes[i].enrolled.AuthSecret, nodes[i].req, nil); code != 202 {
			t.Fatalf("node %d start: %d", i, code)
		}
		dones[i] = srv.certificates.issuanceDone(nodes[i].enrolled.NodeID)
		select {
		case <-issuer.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("node %d did not enter Issue", i)
		}
	}
	overflow := nodes[maxConcurrentIssuances]
	var busyResp api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", overflow.enrolled.AuthSecret, overflow.req, &busyResp); code != 202 || busyResp.RetryAfterSec != 30 {
		t.Fatalf("semaphore-full request: code=%d retry=%d", code, busyResp.RetryAfterSec)
	}
	if issuer.calls.Load() != int32(maxConcurrentIssuances) {
		t.Fatalf("semaphore limit exceeded: calls=%d", issuer.calls.Load())
	}

	close(issuer.release)
	for _, ch := range dones {
		waitDone(t, ch)
	}
	for i := 0; i < maxConcurrentIssuances; i++ {
		var out api.CertificateResponse
		if code := call(t, ts, "POST", "/v1/certificate", nodes[i].enrolled.AuthSecret, nodes[i].req, &out); code != 200 || out.FullchainPEM == "" {
			t.Fatalf("node %d final: code=%d", i, code)
		}
	}

	// Once slots are free, the previously deferred node can issue immediately.
	if code := call(t, ts, "POST", "/v1/certificate", overflow.enrolled.AuthSecret, overflow.req, nil); code != 202 {
		t.Fatalf("overflow start: %d", code)
	}
	waitDone(t, srv.certificates.issuanceDone(overflow.enrolled.NodeID))
	var out api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", overflow.enrolled.AuthSecret, overflow.req, &out); code != 200 || out.FullchainPEM == "" {
		t.Fatalf("overflow final: code=%d", code)
	}
	if issuer.calls.Load() != int32(maxConcurrentIssuances+1) {
		t.Fatalf("unexpected total issuer calls: %d", issuer.calls.Load())
	}
}

func TestCertificateCacheHitSkipsDisk(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	node := enroll(t, ts, createToken(t, ts), api.RoleNode)
	const name = "cached.kai.example.com"
	srv.cfg.Domain = "kai.example.com"
	if err := srv.store.SetNodeDNSName(node.NodeID, name); err != nil {
		t.Fatal(err)
	}
	issuer := &testCertificateIssuer{release: make(chan struct{})}
	dir := t.TempDir()
	if err := srv.EnableCertificates(dir, issuer, nil); err != nil {
		t.Fatal(err)
	}
	req := api.CertificateRequest{CSR: csrFor(t, name)}
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, req, nil); code != 202 {
		t.Fatalf("start: %d", code)
	}
	done := srv.certificates.issuanceDone(node.NodeID)
	close(issuer.release)
	waitDone(t, done)

	var first api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, req, &first); code != 200 || first.FullchainPEM == "" {
		t.Fatalf("first fetch: code=%d", code)
	}
	// Corrupt the on-disk record: any disk read would fail JSON unmarshaling with 500.
	path := filepath.Join(dir, sha256hex(node.NodeID)+".json")
	if err := os.WriteFile(path, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	var second api.CertificateResponse
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, req, &second); code != 200 {
		t.Fatalf("cache hit read disk: code=%d", code)
	}
	if second.FullchainPEM != first.FullchainPEM || issuer.calls.Load() != 1 {
		t.Fatal("cache hit returned unexpected certificate or re-issued")
	}
}

func BenchmarkCertificateCacheHit(b *testing.B) {
	dir := b.TempDir()
	srv := NewServer(Config{Domain: "kai.example.com"}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	issuer := &testCertificateIssuer{release: make(chan struct{})}
	close(issuer.release)
	if err := srv.EnableCertificates(dir, issuer, nil); err != nil {
		b.Fatal(err)
	}
	const dnsName = "bench.kai.example.com"
	node := store.Node{ID: "node-bench", Name: "bench", Approved: true, DNSName: dnsName}
	csrDER := csrFor(b, dnsName)
	chain, err := issuer.Issue(context.Background(), []string{dnsName}, csrDER)
	if err != nil {
		b.Fatal(err)
	}
	data, err := json.Marshal(certificateRecord{Fullchain: chain, NextAttempt: time.Now().Add(time.Hour)})
	if err != nil {
		b.Fatal(err)
	}
	if err := certificates.WriteFile(filepath.Join(dir, sha256hex(node.ID)+".json"), data, 0600); err != nil {
		b.Fatal(err)
	}
	payload, err := json.Marshal(api.CertificateRequest{CSR: csrDER})
	if err != nil {
		b.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleCertificate(rec, httptest.NewRequest("POST", "/v1/certificate", bytes.NewReader(payload)), node)
	if rec.Code != 200 {
		b.Fatalf("warmup status: %d", rec.Code)
	}
	b.Run("serial", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/v1/certificate", bytes.NewReader(payload))
			srv.handleCertificate(rec, req, node)
			if rec.Code != 200 {
				b.Fatalf("status: %d", rec.Code)
			}
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest("POST", "/v1/certificate", bytes.NewReader(payload))
				srv.handleCertificate(rec, req, node)
				if rec.Code != 200 {
					b.Fatalf("status: %d", rec.Code)
				}
			}
		})
	})
}
