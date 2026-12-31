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

const maxConcurrentIssuances = 4

type certificateIssuer interface {
	Issue(context.Context, []string, []byte) ([]byte, error)
}

type cachedCert struct {
	record certificateRecord
	leaf   *x509.Certificate
}

type CertificateService struct {
	dir          string
	issuer       certificateIssuer
	serviceNames map[string][]string
	sem          chan struct{}

	mu     sync.RWMutex
	active map[string]bool
	done   map[string]chan struct{}
	cache  map[string]cachedCert
}

type certificateRecord struct {
	Fullchain   []byte    `json:"fullchain"`
	NextAttempt time.Time `json:"next_attempt"`
}

func (c *CertificateService) issuanceDone(nodeID string) <-chan struct{} {
	c.mu.RLock()
	ch := c.done[nodeID]
	c.mu.RUnlock()
	if ch == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return ch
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
	s.certificates = &CertificateService{
		dir:          dir,
		issuer:       issuer,
		serviceNames: serviceNames,
		sem:          make(chan struct{}, maxConcurrentIssuances),
		active:       make(map[string]bool),
		done:         make(map[string]chan struct{}),
		cache:        make(map[string]cachedCert),
	}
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

func matchesLeaf(leaf *x509.Certificate, csr *x509.CertificateRequest) bool {
	return leaf != nil &&
		bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) &&
		certificates.SameDNSNames(leaf.DNSNames, csr.DNSNames) &&
		len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) == 0
}

func matchesCertificate(chain []byte, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	leaf, err := certificates.Leaf(chain)
	if err != nil {
		return nil, err
	}
	if !matchesLeaf(leaf, csr) {
		return nil, fmt.Errorf("issued certificate does not match CSR")
	}
	return leaf, nil
}

func loadCertificateFile(path string) (cachedCert, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cachedCert{}, nil
	}
	if err != nil {
		return cachedCert{}, err
	}
	var record certificateRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return cachedCert{}, err
	}
	var leaf *x509.Certificate
	if len(record.Fullchain) > 0 {
		leaf, _ = certificates.Leaf(record.Fullchain)
	}
	return cachedCert{record: record, leaf: leaf}, nil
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
	now := time.Now()
	service.mu.RLock()
	entry, cached := service.cache[node.ID]
	service.mu.RUnlock()
	if cached && matchesLeaf(entry.leaf, csr) && !certificates.RenewalDue(entry.leaf, now) {
		writeJSON(w, 200, api.CertificateResponse{FullchainPEM: string(entry.record.Fullchain)})
		return
	}

	path := filepath.Join(service.dir, sha256hex(node.ID)+".json")
	if !cached {
		loaded, err := loadCertificateFile(path)
		if err != nil {
			s.errInternal(w, err)
			return
		}
		service.mu.Lock()
		if current, ok := service.cache[node.ID]; ok {
			entry = current
		} else {
			entry = loaded
			service.cache[node.ID] = loaded
		}
	} else {
		service.mu.Lock()
		if current, ok := service.cache[node.ID]; ok {
			entry = current
		}
	}

	if matchesLeaf(entry.leaf, csr) && !certificates.RenewalDue(entry.leaf, now) {
		service.mu.Unlock()
		writeJSON(w, 200, api.CertificateResponse{FullchainPEM: string(entry.record.Fullchain)})
		return
	}
	if service.active[node.ID] {
		service.mu.Unlock()
		writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: 30})
		return
	}
	if now.Before(entry.record.NextAttempt) {
		retry := max(30, int(time.Until(entry.record.NextAttempt).Seconds())+1)
		service.mu.Unlock()
		writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: retry})
		return
	}
	select {
	case service.sem <- struct{}{}:
	default:
		service.mu.Unlock()
		writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: 30})
		return
	}
	done := make(chan struct{})
	service.active[node.ID] = true
	service.done[node.ID] = done
	nextRecord := entry.record
	nextRecord.NextAttempt = now.Add(time.Hour)
	oldLeaf := entry.leaf
	service.mu.Unlock()

	release := func() {
		service.mu.Lock()
		delete(service.active, node.ID)
		delete(service.done, node.ID)
		// Release semaphore before closing done so waiters see a free slot immediately.
		<-service.sem
		service.mu.Unlock()
		close(done)
	}

	// Persist the retry fence before contacting the CA; restarts must not burn its rate limit.
	data, err := json.Marshal(nextRecord)
	if err == nil {
		err = certificates.WriteFile(path, data, 0600)
	}
	if err != nil {
		release()
		s.errInternal(w, err)
		return
	}
	service.mu.Lock()
	service.cache[node.ID] = cachedCert{record: nextRecord, leaf: oldLeaf}
	service.mu.Unlock()

	go func() {
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		current, err := s.store.NodeByID(node.ID)
		if err != nil || !current.Approved || current.DNSName != node.DNSName {
			return
		}
		chain, err := service.issuer.Issue(ctx, names, req.CSR)
		var leaf *x509.Certificate
		if err == nil {
			leaf, err = matchesCertificate(chain, csr)
			if err == nil && certificates.RenewalDue(leaf, time.Now()) {
				err = fmt.Errorf("CA returned a certificate already due for renewal")
			}
		}
		if err != nil {
			s.log.Error("certificate issuance failed", "node", node.Name, "err", err)
			return
		}
		issued := certificateRecord{Fullchain: chain, NextAttempt: nextRecord.NextAttempt}
		data, err := json.Marshal(issued)
		if err == nil {
			err = certificates.WriteFile(path, data, 0600)
		}
		if err != nil {
			s.log.Error("certificate cache write failed", "node", node.Name, "err", err)
			return
		}
		service.mu.Lock()
		service.cache[node.ID] = cachedCert{record: issued, leaf: leaf}
		service.mu.Unlock()
		s.logEvent("certificate.issued", node.ID, "Certificate issued for "+node.DNSName)
	}()
	writeJSON(w, 202, api.CertificateResponse{RetryAfterSec: 30})
}
