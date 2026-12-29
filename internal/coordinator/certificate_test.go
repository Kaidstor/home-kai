package coordinator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
)

type testCertificateIssuer struct {
	calls   atomic.Int32
	release chan struct{}
}

func (i *testCertificateIssuer) Issue(ctx context.Context, names []string, der []byte) ([]byte, error) {
	i.calls.Add(1)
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

func csrFor(t *testing.T, names ...string) []byte {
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
	if code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, nil); code != 202 {
		t.Fatalf("pending: %d", code)
	}
	close(issuer.release)
	deadline := time.Now().Add(5 * time.Second)
	var out api.CertificateResponse
	for {
		code := call(t, ts, "POST", "/v1/certificate", node.AuthSecret, good, &out)
		if code == 200 {
			break
		}
		if code != 202 || time.Now().After(deadline) {
			t.Fatalf("issuance status: %d", code)
		}
		time.Sleep(10 * time.Millisecond)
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
	for {
		srv.certificates.mu.Lock()
		active := srv.certificates.active
		srv.certificates.mu.Unlock()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job not finished")
		}
		time.Sleep(time.Millisecond)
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
	close(issuer.release)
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
	deadline := time.Now().Add(5 * time.Second)
	var out api.CertificateResponse
	for {
		code := call(t, ts, "POST", "/v1/certificate", mac.AuthSecret, req, &out)
		if code == 200 {
			break
		}
		if code != 202 || time.Now().After(deadline) {
			t.Fatalf("issuance status: %d", code)
		}
		time.Sleep(10 * time.Millisecond)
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
