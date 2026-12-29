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
	"testing"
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
			issuer, err := NewIssuer(t.TempDir(), base+"/directory", "", "example.com", provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			issuer.waitTXT = func(_ context.Context, name, value string) error {
				if !provider.contains(value) || value == "" {
					t.Fatal("propagation checked with wrong TXT")
				}
				if len(provider.records) != len(names) {
					t.Fatal("all TXT records must be published before waiting for propagation")
				}
				if failPropagation {
					return fmt.Errorf("DNS unavailable")
				}
				return nil
			}
			for attempt := 0; attempt < 2; attempt++ {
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
