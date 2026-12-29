package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/certificates"
)

func (a *Agent) certificateLoop(ctx context.Context) {
	if a.st.CertDir == "" {
		return
	}
	for ctx.Err() == nil {
		delay, err := a.syncCertificate(ctx)
		if err != nil && ctx.Err() == nil {
			a.log.Warn("certificate sync failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (a *Agent) syncCertificate(ctx context.Context) (time.Duration, error) {
	const retry = time.Minute
	a.applyMu.Lock()
	name := ""
	if a.st.Netmap != nil {
		name = a.st.Netmap.Self.DNSName
	}
	a.applyMu.Unlock()
	if name == "" {
		return retry, nil
	}
	names := append([]string{name}, a.st.CertNames...)
	dir := a.st.CertDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return retry, err
	}
	key, err := certificates.LoadKey(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return retry, err
	}
	chain, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err == nil {
		leaf, validateErr := validateCertificate(chain, key, names)
		if validateErr == nil {
			if err := a.reloadCertificate(ctx, chain); err != nil {
				return retry, err
			}
			if !certificates.RenewalDue(leaf, time.Now()) {
				return time.Hour, nil
			}
		}
	} else if !os.IsNotExist(err) {
		return retry, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		return retry, err
	}
	var out api.CertificateResponse
	code, err := a.client.Do(ctx, http.MethodPost, "/v1/certificate", api.CertificateRequest{CSR: csr}, &out)
	if err != nil {
		if code == 0 {
			return retry, err
		}
		return time.Hour, err
	}
	if code == http.StatusAccepted {
		return time.Duration(max(10, min(out.RetryAfterSec, 3600))) * time.Second, nil
	}
	if code != http.StatusOK {
		return time.Hour, fmt.Errorf("unexpected certificate response: %d", code)
	}
	chain = []byte(out.FullchainPEM)
	leaf, err := validateCertificate(chain, key, names)
	if err != nil {
		return time.Hour, err
	}
	if certificates.RenewalDue(leaf, time.Now()) {
		return time.Hour, fmt.Errorf("received certificate is already due for renewal")
	}
	if err := certificates.WriteFile(filepath.Join(dir, "fullchain.pem"), chain, 0644); err != nil {
		return retry, err
	}
	a.log.Info("HTTPS certificate installed", "dns_names", names, "expires", leaf.NotAfter, "directory", dir)
	return retry, a.reloadCertificate(ctx, chain)
}

func validateCertificate(chain []byte, key *ecdsa.PrivateKey, names []string) (*x509.Certificate, error) {
	leaf, err := certificates.Leaf(chain)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) || !certificates.SameDNSNames(leaf.DNSNames, names) {
		return nil, fmt.Errorf("certificate does not match local key and DNS names")
	}
	// Verify with the system trust store before handing the certificate to a service.
	intermediates := x509.NewCertPool()
	_, rest := pem.Decode(chain)
	for len(bytes.TrimSpace(rest)) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("invalid certificate chain")
		}
		rest = tail
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: names[0], Intermediates: intermediates})
	return leaf, err
}

func (a *Agent) reloadCertificate(ctx context.Context, chain []byte) error {
	if a.st.CertReload == "" {
		return nil
	}
	sum := sha256.Sum256(append([]byte(a.st.CertReload+"\x00"), chain...))
	marker := []byte(hex.EncodeToString(sum[:]))
	path := filepath.Join(a.st.CertDir, ".reloaded")
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, marker) {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	hookCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(hookCtx, a.st.CertReload, a.st.CertDir).Run(); err != nil {
		return fmt.Errorf("certificate reload: %w", err)
	}
	return certificates.WriteFile(path, marker, 0600)
}
