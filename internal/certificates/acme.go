package certificates

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
)

const (
	maxSANConcurrency      = 4
	maxDNSQueryConcurrency = 8
)

var (
	defaultRecursiveResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	defaultDNSClient          = &dns.Client{Timeout: 5 * time.Second}
	propagationBackoff        = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 10 * time.Second}
)

type TXTProvider interface {
	PresentTXT(context.Context, string, string) (int64, error)
	DeleteTXT(context.Context, string, int64) error
}

type Issuer struct {
	client *acme.Client
	dns    TXTProvider
	email  string
	zone   string
	log    *slog.Logger

	// x/crypto/acme's Register writes Client.KID without cacheMu; serialize once
	// so concurrent Issue calls on one Issuer do not race.
	regMu      sync.Mutex
	registered bool

	waitTXT   func(context.Context, string, string) error
	lookupNS  func(context.Context, string) ([]string, error)
	recursive []string
	sleep     func(context.Context, time.Duration) error
}

type dnsAuthorization struct {
	url       string
	fqdn      string
	value     string
	challenge *acme.Challenge
}

type publishedTXT struct {
	fqdn string
	id   int64
}

func NewIssuer(dir, directory, email, zone string, provider TXTProvider, log *slog.Logger) (*Issuer, error) {
	if zone == "" {
		return nil, fmt.Errorf("ACME DNS zone is required")
	}
	if directory == "" {
		directory = acme.LetsEncryptURL
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	key, err := LoadKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return nil, err
	}
	return &Issuer{
		client: &acme.Client{Key: key, DirectoryURL: directory, HTTPClient: &http.Client{Timeout: 30 * time.Second}},
		dns:    provider,
		email:  email,
		zone:   zone,
		log:    log,
	}, nil
}

func (i *Issuer) ensureRegistered(ctx context.Context) error {
	i.regMu.Lock()
	defer i.regMu.Unlock()
	if i.registered {
		return nil
	}
	account := &acme.Account{}
	if i.email != "" {
		account.Contact = []string{"mailto:" + i.email}
	}
	if _, err := i.client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("ACME account: %w", err)
	}
	i.registered = true
	return nil
}

func (i *Issuer) Issue(ctx context.Context, names []string, csr []byte) ([]byte, error) {
	if err := i.ensureRegistered(ctx); err != nil {
		return nil, err
	}
	order, err := i.client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, err
	}
	var pending []dnsAuthorization
	var published []publishedTXT
	defer func() {
		if len(published) == 0 {
			return
		}
		// Detach from order ctx so cancellation or failure still deletes every created TXT record.
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sem := make(chan struct{}, min(len(published), maxSANConcurrency))
		var wg sync.WaitGroup
		for _, rec := range published {
			wg.Add(1)
			sem <- struct{}{}
			go func(rec publishedTXT) {
				defer wg.Done()
				defer func() { <-sem }()
				if err := i.dns.DeleteTXT(cleanup, rec.fqdn, rec.id); err != nil {
					i.log.Warn("ACME TXT cleanup failed", "fqdn", rec.fqdn, "record_id", rec.id, "err", err)
				}
			}(rec)
		}
		wg.Wait()
	}()
	for _, authURL := range order.AuthzURLs {
		auth, err := i.client.GetAuthorization(ctx, authURL)
		if err != nil {
			return nil, err
		}
		if auth.Identifier.Type != "dns" || auth.Wildcard || !slices.Contains(names, auth.Identifier.Value) {
			return nil, fmt.Errorf("ACME returned an authorization outside the requested DNS names")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, ch := range auth.Challenges {
			if ch.Type == "dns-01" {
				challenge = ch
				break
			}
		}
		if challenge == nil {
			return nil, fmt.Errorf("ACME: no DNS-01 challenge")
		}
		value, err := i.client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return nil, err
		}
		fqdn := "_acme-challenge." + auth.Identifier.Value
		id, err := i.dns.PresentTXT(ctx, fqdn, value)
		if err != nil {
			return nil, err
		}
		published = append(published, publishedTXT{fqdn: fqdn, id: id})
		pending = append(pending, dnsAuthorization{url: authURL, fqdn: fqdn, value: value, challenge: challenge})
	}
	if len(pending) > 0 {
		waitFn := i.waitTXT
		if waitFn == nil {
			lookup := i.lookupNS
			if lookup == nil {
				lookup = resolveZoneNS
			}
			authServers, err := lookup(ctx, i.zone)
			if err != nil {
				return nil, err
			}
			sleepFn := i.sleep
			if sleepFn == nil {
				sleepFn = sleepWithContext
			}
			recursive := i.recursive
			if recursive == nil {
				recursive = defaultRecursiveResolvers
			}
			waitFn = func(ctx context.Context, fqdn, value string) error {
				return waitTXTServersWithWait(ctx, fqdn, value, authServers, recursive, sleepFn)
			}
		}
		if err := i.authorizePending(ctx, pending, waitFn); err != nil {
			return nil, err
		}
	}
	order, err = i.client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, err
	}
	chain, _, err := i.client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, der := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out, nil
}

func (i *Issuer) authorizePending(ctx context.Context, pending []dnsAuthorization, waitFn func(context.Context, string, string) error) error {
	stageCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, min(len(pending), maxSANConcurrency))
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	fail := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}
loop:
	for _, auth := range pending {
		select {
		case sem <- struct{}{}:
		case <-stageCtx.Done():
			break loop
		}
		if stageCtx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(auth dnsAuthorization) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := waitFn(stageCtx, auth.fqdn, auth.value); err != nil {
				fail(err)
				return
			}
			if _, err := i.client.Accept(stageCtx, auth.challenge); err != nil {
				fail(err)
				return
			}
			if _, err := i.client.WaitAuthorization(stageCtx, auth.url); err != nil {
				fail(err)
				return
			}
		}(auth)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func resolveZoneNS(ctx context.Context, zone string) ([]string, error) {
	nameservers, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("DNS zone nameservers: %w", err)
	}
	hosts := make([]string, 0, len(nameservers))
	for _, ns := range nameservers {
		host := strings.TrimSuffix(ns.Host, ".")
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("DNS zone has no nameservers")
	}
	return resolveNSHosts(ctx, net.DefaultResolver.LookupIPAddr, hosts), nil
}

func resolveNSHosts(ctx context.Context, lookupIP func(context.Context, string) ([]net.IPAddr, error), hosts []string) []string {
	resolved := make([]string, len(hosts))
	sem := make(chan struct{}, min(len(hosts), maxDNSQueryConcurrency))
	var wg sync.WaitGroup
	for idx, host := range hosts {
		if net.ParseIP(host) != nil {
			resolved[idx] = net.JoinHostPort(host, "53")
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			ipCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			addrs, err := lookupIP(ipCtx, host)
			if err == nil && len(addrs) > 0 {
				// Prefer IPv4 to avoid unreachable IPv6 NS addresses on IPv4-only hosts.
				chosen := addrs[0].IP
				for _, addr := range addrs {
					if addr.IP.To4() != nil {
						chosen = addr.IP
						break
					}
				}
				resolved[idx] = net.JoinHostPort(chosen.String(), "53")
				return
			}
			resolved[idx] = net.JoinHostPort(host, "53")
		}(idx, host)
	}
	wg.Wait()
	servers := make([]string, 0, len(resolved))
	for _, srv := range resolved {
		if !slices.Contains(servers, srv) {
			servers = append(servers, srv)
		}
	}
	return servers
}

func txtReady(ctx context.Context, name, value string, servers []string) bool {
	if len(servers) == 0 {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	fqdn := dns.Fqdn(name)
	sem := make(chan struct{}, min(len(servers), maxDNSQueryConcurrency))
	var allReady atomic.Bool
	allReady.Store(true)
	var wg sync.WaitGroup
	for _, server := range servers {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			allReady.Store(false)
			wg.Wait()
			return false
		}
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			defer func() { <-sem }()
			if !txtRecordPresent(ctx, defaultDNSClient, fqdn, value, server) {
				allReady.Store(false)
			}
		}(server)
	}
	wg.Wait()
	return allReady.Load() && ctx.Err() == nil
}

func txtRecordPresent(ctx context.Context, client *dns.Client, fqdn, value, server string) bool {
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, dns.TypeTXT)
	reply, _, err := client.ExchangeContext(ctx, msg, server)
	if err != nil || reply == nil || reply.Rcode != dns.RcodeSuccess {
		return false
	}
	for _, rr := range reply.Answer {
		if txt, ok := rr.(*dns.TXT); ok && strings.EqualFold(txt.Hdr.Name, fqdn) && strings.Join(txt.Txt, "") == value {
			return true
		}
	}
	return false
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func waitTXTServers(ctx context.Context, name, value string, authoritative, recursive []string) error {
	return waitTXTServersWithWait(ctx, name, value, authoritative, recursive, sleepWithContext)
}

func waitTXTServersWithWait(ctx context.Context, name, value string, authoritative, recursive []string, wait func(context.Context, time.Duration) error) error {
	if wait == nil {
		wait = sleepWithContext
	}
	authReady := false
	attempt := 0
	for {
		// Querying recursive resolvers before all NS are ready caches NXDOMAIN at the CA.
		if !authReady {
			authReady = txtReady(ctx, name, value, authoritative)
		}
		if authReady && txtReady(ctx, name, value, recursive) {
			return nil
		}
		delay := propagationBackoff[min(attempt, len(propagationBackoff)-1)]
		attempt++
		if err := wait(ctx, delay); err != nil {
			return fmt.Errorf("DNS-01 propagation: %w", err)
		}
	}
}
