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
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
)

type TXTProvider interface {
	PresentTXT(context.Context, string, string) (int64, error)
	DeleteTXT(context.Context, string, int64) error
}

type Issuer struct {
	client  *acme.Client
	dns     TXTProvider
	email   string
	log     *slog.Logger
	waitTXT func(context.Context, string, string) error
}

type dnsAuthorization struct {
	url       string
	fqdn      string
	value     string
	challenge *acme.Challenge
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
	return &Issuer{client: &acme.Client{Key: key, DirectoryURL: directory, HTTPClient: &http.Client{Timeout: 30 * time.Second}}, dns: provider, email: email, log: log, waitTXT: func(ctx context.Context, name, value string) error { return waitTXT(ctx, name, value, zone) }}, nil
}

func (i *Issuer) Issue(ctx context.Context, names []string, csr []byte) ([]byte, error) {
	account := &acme.Account{}
	if i.email != "" {
		account.Contact = []string{"mailto:" + i.email}
	}
	if _, err := i.client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("ACME account: %w", err)
	}
	order, err := i.client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, err
	}
	var pending []dnsAuthorization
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
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := i.dns.DeleteTXT(cleanup, fqdn, id); err != nil {
				i.log.Warn("ACME TXT cleanup failed", "fqdn", fqdn, "record_id", id, "err", err)
			}
		}()
		pending = append(pending, dnsAuthorization{url: authURL, fqdn: fqdn, value: value, challenge: challenge})
	}
	for _, auth := range pending {
		if err := i.waitTXT(ctx, auth.fqdn, auth.value); err != nil {
			return nil, err
		}
		if _, err := i.client.Accept(ctx, auth.challenge); err != nil {
			return nil, err
		}
		if _, err := i.client.WaitAuthorization(ctx, auth.url); err != nil {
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

func waitTXT(ctx context.Context, name, value, zone string) error {
	nameservers, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return fmt.Errorf("DNS zone nameservers: %w", err)
	}
	if len(nameservers) == 0 {
		return fmt.Errorf("DNS zone has no nameservers")
	}
	servers := make([]string, 0, len(nameservers))
	for _, ns := range nameservers {
		servers = append(servers, net.JoinHostPort(strings.TrimSuffix(ns.Host, "."), "53"))
	}
	return waitTXTServers(ctx, name, value, servers, []string{"1.1.1.1:53", "8.8.8.8:53"})
}

func txtReady(ctx context.Context, name, value string, servers []string) bool {
	for _, server := range servers {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
		reply, _, err := (&dns.Client{Timeout: 5 * time.Second}).ExchangeContext(ctx, msg, server)
		found := false
		if err == nil && reply.Rcode == dns.RcodeSuccess {
			for _, rr := range reply.Answer {
				if txt, ok := rr.(*dns.TXT); ok && strings.EqualFold(txt.Hdr.Name, dns.Fqdn(name)) && strings.Join(txt.Txt, "") == value {
					found = true
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func waitTXTServers(ctx context.Context, name, value string, authoritative, recursive []string) error {
	for {
		// Querying recursive resolvers before all NS are ready caches NXDOMAIN at the CA.
		if txtReady(ctx, name, value, authoritative) && txtReady(ctx, name, value, recursive) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("DNS-01 propagation: %w", ctx.Err())
		case <-time.After(10 * time.Second):
		}
	}
}
