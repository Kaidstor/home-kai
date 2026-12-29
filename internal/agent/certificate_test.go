package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/certificates"
)

func TestCertificatePendingAndRejectWrongKey(t *testing.T) {
	dir := t.TempDir()
	old := []byte("old certificate")
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), old, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"node.example.com", "findler-dev.example.com", "elastic-mcp.example.com"}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pending := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/certificate" || r.Header.Get("Authorization") != "Bearer test-auth" {
			t.Error("wrong request")
		}
		var req api.CertificateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		csr, err := x509.ParseCertificateRequest(req.CSR)
		if err != nil || csr.CheckSignature() != nil || !certificates.SameDNSNames(csr.DNSNames, names) {
			t.Error("invalid CSR")
		}
		if pending {
			w.WriteHeader(202)
			_ = json.NewEncoder(w).Encode(api.CertificateResponse{RetryAfterSec: 30})
			return
		}
		_ = json.NewEncoder(w).Encode(api.CertificateResponse{FullchainPEM: string(chain)})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	client, err := NewClient(srv.URL, hex.EncodeToString(sum[:]), "test-auth")
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{st: &State{CertDir: dir, CertNames: names[1:], Netmap: &api.Netmap{Self: api.NetmapSelf{DNSName: names[0]}}}, client: client, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delay, err := a.syncCertificate(context.Background())
	if err != nil || delay != 30*time.Second {
		t.Fatalf("pending: %v %v", delay, err)
	}
	localKey, err := certificates.LoadKey(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pending = false
	if _, err := a.syncCertificate(context.Background()); err == nil {
		t.Fatal("wrong certificate key accepted")
	}
	after, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil || string(after) != string(old) {
		t.Fatal("old certificate overwritten by invalid response")
	}
	sameKey, err := certificates.LoadKey(filepath.Join(dir, "privkey.pem"))
	if err != nil || !sameKey.Equal(localKey) {
		t.Fatal("key changed while polling")
	}
	if _, err := validateCertificate(chain, key, names); err == nil {
		t.Fatal("untrusted chain accepted")
	}
	srv.Close()
	if delay, err := a.syncCertificate(context.Background()); err == nil || delay != time.Minute {
		t.Fatalf("coordinator startup failure must retry in one minute: %v %v", delay, err)
	}
}

func TestReloadRetryAndPersistence(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "reload")
	count := filepath.Join(dir, "calls")
	script := fmt.Sprintf("#!/bin/sh\nprintf 'call\\n' >> '%s'\n[ -f \"$1/allow\" ]\n", count)
	if err := os.WriteFile(hook, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{st: &State{CertDir: dir, CertReload: hook}}
	if err := a.reloadCertificate(context.Background(), []byte("chain")); err == nil {
		t.Fatal("failed hook accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "allow"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.reloadCertificate(context.Background(), []byte("chain")); err != nil {
		t.Fatal(err)
	}
	a = &Agent{st: &State{CertDir: dir, CertReload: hook}}
	if err := a.reloadCertificate(context.Background(), []byte("chain")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(count)
	if err != nil || string(b) != "call\ncall\n" {
		t.Fatalf("reload not retried or repeated after success: %q %v", b, err)
	}
	if err := a.reloadCertificate(context.Background(), []byte("renewed chain")); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(count)
	if string(b) != "call\ncall\ncall\n" {
		t.Fatalf("renewal hook skipped: %q", b)
	}
}
