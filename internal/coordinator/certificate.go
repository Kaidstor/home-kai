package coordinator

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/certificates"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
)

type certificateIssuer interface {
	Issue(context.Context, []string, []byte) ([]byte, error)
}

type CertificateService struct {
	dir          string
	issuer       certificateIssuer
	serviceNames map[string][]string
	mu           sync.Mutex
	active       bool
}

type certificateRecord struct {
	Fullchain   []byte    `json:"fullchain"`
	NextAttempt time.Time `json:"next_attempt"`
}

func (s *Server) EnableCertificates(dir string, issuer certificateIssuer, serviceNames map[string][]string) error {
	if s.cfg.Domain == "" || issuer == nil {
		return fmt.Errorf("certificates require DNS and an issuer")
	}
	if err := validateServiceNames(s.cfg.Domain, serviceNames); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	s.certificates = &CertificateService{dir: dir, issuer: issuer, serviceNames: serviceNames}
	return nil
}

var (
	certificateLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	deviceLabel      = regexp.MustCompile(`^[a-z0-9]{16}$`)
)

func validateServiceNames(domain string, serviceNames map[string][]string) error {
	assigned := make(map[string]bool)
	suffix := "." + domain
	for node := range serviceNames {
		if !strings.HasSuffix(node, suffix) || !certificateLabel.MatchString(strings.TrimSuffix(node, suffix)) {
			return fmt.Errorf("invalid certificate owner %q", node)
		}
		assigned[node] = true
	}
	for node, names := range serviceNames {
		for _, name := range names {
			label := strings.TrimSuffix(name, suffix)
			if label == name || !certificateLabel.MatchString(label) || deviceLabel.MatchString(label) || assigned[name] {
				return fmt.Errorf("invalid or duplicate certificate service name %q for %q", name, node)
			}
			assigned[name] = true
		}
	}
	return nil
}

func validCSR(der []byte, names []string) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	if !certificates.SameDNSNames(csr.DNSNames, names) || len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) != 0 || (csr.Subject.CommonName != "" && csr.Subject.CommonName != names[0]) {
		return nil, fmt.Errorf("CSR DNS names do not match the names assigned to the node")
	}
	return csr, nil
}

func matchesCertificate(chain []byte, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	leaf, err := certificates.Leaf(chain)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) || !certificates.SameDNSNames(leaf.DNSNames, csr.DNSNames) || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		return nil, fmt.Errorf("issued certificate does not match CSR")
	}
	return leaf, nil
}

func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request, node store.Node) {
	w.Header().Set("Cache-Control", "no-store")
	service := s.certificates
	if service == nil {
		writeErr(w, http.StatusServiceUnavailable, "certificate issuance is disabled")
		return
	}
	if !node.Approved || node.DNSName == "" || !strings.HasSuffix(node.DNSName, "."+s.cfg.Domain) {
		writeErr(w, http.StatusForbidden, "node is not approved or has no assigned DNS name")
		return
	}
	var req api.CertificateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.CSR) > 16384 {
		writeErr(w, 400, "invalid CSR request")
		return
	}
	names := append([]string{node.DNSName}, service.serviceNames[node.DNSName]...)
	csr, err := validCSR(req.CSR, names)
	if err != nil {
		writeErr(w, 400, "CSR must be signed and match the DNS names assigned to the node")
		return
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	path := filepath.Join(service.dir, sha256hex(node.ID)+".json")
	var record certificateRecord
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &record)
	}
	if err != nil && !os.IsNotExist(err) {
		s.errInternal(w, err)
		return
	}
	if leaf, err := matchesCertificate(record.Fullchain, csr); err == nil && !certificates.RenewalDue(leaf, time.Now()) {
		writeJSON(w, 200, api.CertificateResponse{FullchainPEM: string(record.Fullchain)})
		return
	}
	if service.active || time.Now().Before(record.NextAttempt) {
		retry := 30
		if !service.active {
			retry = max(30, int(time.Until(record.NextAttempt).Seconds())+1)
		}
		writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: retry})
		return
	}
	// Persist the retry fence before contacting the CA; restarts must not burn its rate limit.
	record.NextAttempt = time.Now().Add(time.Hour)
	data, err = json.Marshal(record)
	if err == nil {
		err = certificates.WriteFile(path, data, 0600)
	}
	if err != nil {
		s.errInternal(w, err)
		return
	}
	service.active = true
	go func() {
		defer func() { service.mu.Lock(); service.active = false; service.mu.Unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		current, err := s.store.NodeByID(node.ID)
		if err != nil || !current.Approved || current.DNSName != node.DNSName {
			return
		}
		chain, err := service.issuer.Issue(ctx, names, req.CSR)
		if err == nil {
			var leaf *x509.Certificate
			leaf, err = matchesCertificate(chain, csr)
			if err == nil && certificates.RenewalDue(leaf, time.Now()) {
				err = fmt.Errorf("CA returned a certificate already due for renewal")
			}
		}
		if err != nil {
			s.log.Error("certificate issuance failed", "node", node.Name, "err", err)
			return
		}
		record.Fullchain = chain
		data, err := json.Marshal(record)
		if err == nil {
			err = certificates.WriteFile(path, data, 0600)
		}
		if err != nil {
			s.log.Error("certificate cache write failed", "node", node.Name, "err", err)
			return
		}
		s.logEvent("certificate.issued", node.ID, "Certificate issued for "+node.DNSName)
	}()
	writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: 30})
}
