package certificates

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testTXT struct {
	mu      sync.Mutex
	records map[int64]string
	names   []string
	created int64
	deleted int64
}

func (d *testTXT) PresentTXT(_ context.Context, name, value string) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.created++
	d.names = append(d.names, name)
	d.records[d.created] = value
	return d.created, nil
}
func (d *testTXT) DeleteTXT(_ context.Context, _ string, id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.records[id]; !ok {
		return fmt.Errorf("wrong record ID")
	}
	d.deleted++
	delete(d.records, id)
	return nil
}

func (d *testTXT) contains(value string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, current := range d.records {
		if value == "" || current == value {
			return true
		}
	}
	return false
}

func (d *testTXT) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.records)
}

func TestACMEIssueAndExistingAccount(t *testing.T) {
	names := []string{"node.example.com", "findler-dev.example.com", "elastic-mcp.example.com"}
	for _, failPropagation := range []bool{false, true} {
		t.Run(fmt.Sprint("propagation_error=", failPropagation), func(t *testing.T) {
			var mu sync.Mutex
			registered, finalized := false, false
			accepted := make(map[int]bool)
			provider := &testTXT{records: make(map[int64]string)}
			var base string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Replay-Nonce", "test-nonce")
				w.Header().Set("Content-Type", "application/json")
				reply := func(v any) {
					if err := json.NewEncoder(w).Encode(v); err != nil {
						t.Error(err)
					}
				}
				order := func() map[string]any {
					status := "pending"
					if len(accepted) == len(names) {
						status = "ready"
					}
					if finalized {
						status = "valid"
					}
					var ids []map[string]string
					var auths []string
					for i, name := range names {
						ids = append(ids, map[string]string{"type": "dns", "value": name})
						auths = append(auths, base+"/auth/"+strconv.Itoa(i))
					}
					return map[string]any{"status": status, "identifiers": ids, "authorizations": auths, "finalize": base + "/finalize", "certificate": base + "/cert"}
				}
				prefix, index, numbered := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
				if numbered && (prefix == "auth" || prefix == "challenge") {
					i, err := strconv.Atoi(index)
					if err != nil || i < 0 || i >= len(names) {
						t.Errorf("unexpected authorization %q", r.URL.Path)
						w.WriteHeader(404)
						return
					}
					if prefix == "auth" {
						status := "pending"
						if accepted[i] {
							status = "valid"
						}
						reply(map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": names[i]}, "challenges": []map[string]string{{"type": "dns-01", "url": base + "/challenge/" + index, "token": "test-token-" + index, "status": status}}})
						return
					}
					if !provider.contains("") {
						t.Error("accepted before TXT was published")
					}
					accepted[i] = true
					reply(map[string]string{"type": "dns-01", "url": base + r.URL.Path, "token": "test-token-" + index, "status": "valid"})
					return
				}
				switch r.URL.Path {
				case "/directory":
					reply(map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/orders"})
				case "/nonce":
					w.WriteHeader(200)
				case "/account":
					w.Header().Set("Location", base+"/account/1")
					if !registered {
						registered = true
						w.WriteHeader(201)
					}
					reply(map[string]string{"status": "valid"})
				case "/orders":
					clear(accepted)
					finalized = false
					var request struct {
						Identifiers []struct{ Value string }
					}
					var jws struct{ Payload string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
					}
					payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil || json.Unmarshal(payload, &request) != nil || len(request.Identifiers) != len(names) {
						t.Errorf("ACME order is missing identifiers: %s", payload)
					}
					for i, id := range request.Identifiers {
						if i >= len(names) || id.Value != names[i] {
							t.Errorf("unexpected ACME identifier %q", id.Value)
						}
					}
					w.Header().Set("Location", base+"/order/1")
					w.WriteHeader(201)
					reply(order())
				case "/order/1":
					reply(order())
				case "/finalize":
					var jws struct{ Payload string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
					}
					payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil {
						t.Error(err)
					}
					var request struct{ CSR string }
					if err := json.Unmarshal(payload, &request); err != nil {
						t.Error(err)
					}
					csr, err := base64.RawURLEncoding.DecodeString(request.CSR)
					if err != nil || string(csr) != "test-csr" {
						t.Error("CSR was not forwarded unchanged")
					}
					finalized = true
					w.Header().Set("Location", base+"/order/1")
					reply(order())
				case "/cert":
					w.Header().Set("Content-Type", "application/pem-certificate-chain")
					_, _ = io.WriteString(w, "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")
				default:
					t.Errorf("unexpected ACME path %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			base = srv.URL
			issuerDir := t.TempDir()
			issuer, err := NewIssuer(issuerDir, base+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			issuer.waitTXT = func(_ context.Context, name, value string) error {
				if !provider.contains(value) || value == "" {
					t.Errorf("propagation checked with wrong TXT")
					return fmt.Errorf("wrong TXT")
				}
				if provider.count() != len(names) {
					t.Errorf("all TXT records must be published before waiting for propagation")
					return fmt.Errorf("incomplete TXT set")
				}
				if failPropagation {
					return fmt.Errorf("DNS unavailable")
				}
				return nil
			}
			for attempt := 0; attempt < 2; attempt++ {
				if attempt == 1 {
					// Fresh issuer with the same key verifies ErrAccountAlreadyExists on restart.
					issuer, err = NewIssuer(issuerDir, base+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
					if err != nil {
						t.Fatal(err)
					}
					issuer.waitTXT = func(_ context.Context, name, value string) error {
						if !provider.contains(value) || value == "" {
							t.Errorf("propagation checked with wrong TXT")
							return fmt.Errorf("wrong TXT")
						}
						if provider.count() != len(names) {
							t.Errorf("all TXT records must be published before waiting for propagation")
							return fmt.Errorf("incomplete TXT set")
						}
						if failPropagation {
							return fmt.Errorf("DNS unavailable")
						}
						return nil
					}
				}
				chain, err := issuer.Issue(context.Background(), names, []byte("test-csr"))
				if failPropagation {
					if err == nil {
						t.Fatal("propagation failure ignored")
					}
				} else if err != nil || len(chain) == 0 {
					t.Fatalf("attempt %d: %v", attempt, err)
				}
				var wantNames []string
				for _, name := range names {
					wantNames = append(wantNames, "_acme-challenge."+name)
				}
				start := attempt * len(wantNames)
				if provider.contains("") || provider.deleted != int64(start+len(wantNames)) || !slices.Equal(provider.names[start:], wantNames) {
					t.Fatal("TXT not cleaned up")
				}
			}
		})
	}
}

func startMockACMEServer(t *testing.T, provider *testTXT) *httptest.Server {
	t.Helper()
	type orderState struct {
		names     []string
		accepted  map[int]bool
		finalized bool
	}
	var mu sync.Mutex
	orders := make(map[int]*orderState)
	nextOrder := 0
	registered := false
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.Header().Set("Content-Type", "application/json")
		reply := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		renderOrder := func(id int, st *orderState) map[string]any {
			status := "pending"
			if len(st.accepted) == len(st.names) {
				status = "ready"
			}
			if st.finalized {
				status = "valid"
			}
			var ids []map[string]string
			var auths []string
			for idx, name := range st.names {
				ids = append(ids, map[string]string{"type": "dns", "value": name})
				auths = append(auths, fmt.Sprintf("%s/order/%d/auth/%d", base, id, idx))
			}
			return map[string]any{
				"status":         status,
				"identifiers":    ids,
				"authorizations": auths,
				"finalize":       fmt.Sprintf("%s/order/%d/finalize", base, id),
				"certificate":    fmt.Sprintf("%s/order/%d/cert", base, id),
			}
		}
		switch r.URL.Path {
		case "/directory":
			reply(map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/orders"})
			return
		case "/nonce":
			w.WriteHeader(200)
			return
		case "/account":
			w.Header().Set("Location", base+"/account/1")
			if !registered {
				registered = true
				w.WriteHeader(201)
			}
			reply(map[string]string{"status": "valid"})
			return
		case "/orders":
			var jws struct{ Payload string }
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				t.Error(err)
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				t.Error(err)
				return
			}
			var req struct {
				Identifiers []struct{ Value string }
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				t.Error(err)
				return
			}
			nextOrder++
			id := nextOrder
			st := &orderState{accepted: make(map[int]bool)}
			for _, ident := range req.Identifiers {
				st.names = append(st.names, ident.Value)
			}
			orders[id] = st
			w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, id))
			w.WriteHeader(201)
			reply(renderOrder(id, st))
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] == "order" {
			id, err := strconv.Atoi(parts[1])
			st := orders[id]
			if err != nil || st == nil {
				w.WriteHeader(404)
				return
			}
			if len(parts) == 2 {
				reply(renderOrder(id, st))
				return
			}
			switch parts[2] {
			case "auth":
				idx, _ := strconv.Atoi(parts[3])
				status := "pending"
				if st.accepted[idx] {
					status = "valid"
				}
				reply(map[string]any{
					"status":     status,
					"identifier": map[string]string{"type": "dns", "value": st.names[idx]},
					"challenges": []map[string]string{{
						"type":   "dns-01",
						"url":    fmt.Sprintf("%s/order/%d/challenge/%d", base, id, idx),
						"token":  fmt.Sprintf("tok-%d-%d", id, idx),
						"status": status,
					}},
				})
				return
			case "challenge":
				idx, _ := strconv.Atoi(parts[3])
				if !provider.contains("") {
					t.Error("accepted before TXT was published")
				}
				st.accepted[idx] = true
				reply(map[string]string{
					"type":   "dns-01",
					"url":    base + r.URL.Path,
					"token":  fmt.Sprintf("tok-%d-%d", id, idx),
					"status": "valid",
				})
				return
			case "finalize":
				st.finalized = true
				w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, id))
				reply(renderOrder(id, st))
				return
			case "cert":
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = io.WriteString(w, "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")
				return
			}
		}
		t.Errorf("unexpected ACME path %s", r.URL.Path)
		w.WriteHeader(404)
	}))
	base = srv.URL
	t.Cleanup(srv.Close)
	return srv
}

func TestACMEIssueSingleNSLookupAndParallelSANs(t *testing.T) {
	names := []string{"a.example.com", "b.example.com", "c.example.com"}

	t.Run("single_ns_lookup_per_order", func(t *testing.T) {
		provider := &testTXT{records: make(map[int64]string)}
		srv := startMockACMEServer(t, provider)
		issuer, err := NewIssuer(t.TempDir(), srv.URL+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		dnsSrv := startTestDNSServer(t, func(req *dns.Msg) (string, bool) {
			qname := strings.TrimSuffix(strings.ToLower(req.Question[0].Name), ".")
			provider.mu.Lock()
			defer provider.mu.Unlock()
			for idx, n := range provider.names {
				if strings.EqualFold(n, qname) {
					if val, ok := provider.records[int64(idx+1)]; ok {
						return val, true
					}
				}
			}
			return "", false
		})
		var nsLookups atomic.Int32
		issuer.lookupNS = func(_ context.Context, zone string) ([]string, error) {
			nsLookups.Add(1)
			return []string{dnsSrv}, nil
		}
		issuer.recursive = []string{dnsSrv}
		issuer.sleep = func(context.Context, time.Duration) error { return nil }

		chain, err := issuer.Issue(context.Background(), names, []byte("test-csr"))
		if err != nil || len(chain) == 0 {
			t.Fatalf("Issue failed: %v", err)
		}
		if nsLookups.Load() != 1 {
			t.Fatalf("LookupNS called %d times for %d SANs, want 1", nsLookups.Load(), len(names))
		}
		if provider.contains("") || provider.deleted != int64(len(names)) {
			t.Fatalf("TXT records not cleaned up: remaining=%d deleted=%d", provider.count(), provider.deleted)
		}
	})

	t.Run("parallel_san_validation", func(t *testing.T) {
		provider := &testTXT{records: make(map[int64]string)}
		srv := startMockACMEServer(t, provider)
		issuer, err := NewIssuer(t.TempDir(), srv.URL+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		var arrived atomic.Int32
		allArrived := make(chan struct{})
		issuer.waitTXT = func(ctx context.Context, _, _ string) error {
			if arrived.Add(1) == int32(len(names)) {
				close(allArrived)
			}
			select {
			case <-allArrived:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := issuer.Issue(ctx, names, []byte("test-csr")); err != nil {
			t.Fatalf("parallel SAN Issue failed: %v", err)
		}
		if provider.contains("") || provider.deleted != int64(len(names)) {
			t.Fatal("TXT records not cleaned up")
		}
	})

	t.Run("single_san_failure_cleans_all_txt", func(t *testing.T) {
		provider := &testTXT{records: make(map[int64]string)}
		srv := startMockACMEServer(t, provider)
		issuer, err := NewIssuer(t.TempDir(), srv.URL+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		cStarted := make(chan struct{})
		var siblingCanceled atomic.Bool
		issuer.waitTXT = func(ctx context.Context, fqdn, _ string) error {
			switch fqdn {
			case "_acme-challenge.b.example.com":
				select {
				case <-cStarted:
				case <-ctx.Done():
					return ctx.Err()
				}
				return fmt.Errorf("DNS error on b")
			case "_acme-challenge.c.example.com":
				close(cStarted)
				<-ctx.Done()
				siblingCanceled.Store(true)
				return ctx.Err()
			default:
				return nil
			}
		}
		if _, err := issuer.Issue(context.Background(), names, []byte("test-csr")); err == nil {
			t.Fatal("expected error when one SAN fails")
		}
		if !siblingCanceled.Load() {
			t.Fatal("sibling SAN wait was not canceled on failure")
		}
		if provider.contains("") || provider.deleted != int64(len(names)) {
			t.Fatalf("not all TXT records deleted on single SAN failure: remaining=%d deleted=%d", provider.count(), provider.deleted)
		}
	})
}

func TestACMEConcurrentIssueCalls(t *testing.T) {
	provider := &testTXT{records: make(map[int64]string)}
	srv := startMockACMEServer(t, provider)
	issuer, err := NewIssuer(t.TempDir(), srv.URL+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	issuer.waitTXT = func(context.Context, string, string) error { return nil }

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, host := range []string{"node1.example.com", "node2.example.com"} {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			chain, err := issuer.Issue(context.Background(), []string{host}, []byte("test-csr"))
			if err != nil || len(chain) == 0 {
				errs <- fmt.Errorf("%s: %v", host, err)
			}
		}(host)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if provider.contains("") || provider.deleted != 2 {
		t.Fatalf("TXT records not cleaned up: remaining=%d deleted=%d", provider.count(), provider.deleted)
	}
}
