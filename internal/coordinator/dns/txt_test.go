package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTXTExactCleanup(t *testing.T) {
	deleted := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if r.URL.Path != "/api/v1/domains/example.com/dns-records" {
				t.Errorf("create path: %s", r.URL.Path)
			}
			var body struct {
				Type, Value, Subdomain string
				TTL                    int
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.Type != "TXT" || body.Value != "challenge" || body.Subdomain != "_acme-challenge.node.kai" {
				t.Errorf("body: %+v", body)
			}
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"dns_record":{"id":42}}`))
			return
		}
		deleted = r.URL.Path
		w.WriteHeader(204)
	}))
	defer srv.Close()
	tw := NewTimeweb("example.com", "test")
	tw.HTTP.Transport = rewriteHost{srv.URL}
	id, err := tw.PresentTXT(context.Background(), "_acme-challenge.node.kai.example.com", "challenge")
	if err != nil || id != 42 {
		t.Fatalf("create: %d, %v", id, err)
	}
	if err := tw.DeleteTXT(context.Background(), "_acme-challenge.node.kai.example.com", id); err != nil {
		t.Fatal(err)
	}
	if deleted != "/api/v1/domains/example.com/dns-records/42" {
		t.Fatalf("cleanup deleted wrong record: %s", deleted)
	}
	if _, err := tw.PresentTXT(context.Background(), "outside.org", "challenge"); err == nil {
		t.Fatal("outside zone accepted")
	}
}
