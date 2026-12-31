package dns

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeTimeweb mimics the empirically verified API model: records created via
// the zone with a `subdomain` field are visible only under their own fqdn.
func fakeTimeweb(t *testing.T) (*Timeweb, map[string]string) {
	t.Helper()
	records := map[string]string{} // fqdn → ip (single A record per fqdn, id=1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/domains/{fqdn}/dns-records", func(w http.ResponseWriter, r *http.Request) {
		fqdn := r.PathValue("fqdn")
		if _, ok := records[fqdn]; !ok {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dns_records": []map[string]any{{"id": 1, "type": "A"}},
		})
	})
	mux.HandleFunc("POST /api/v1/domains/{zone}/dns-records", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Value, Subdomain string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		records[body.Subdomain+"."+r.PathValue("zone")] = body.Value
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("PATCH /api/v1/domains/{fqdn}/dns-records/1", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Value string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		records[r.PathValue("fqdn")] = body.Value
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("DELETE /api/v1/domains/{fqdn}/dns-records/1", func(w http.ResponseWriter, r *http.Request) {
		delete(records, r.PathValue("fqdn"))
		w.WriteHeader(204)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	tw := NewTimeweb("example.com", "test-token")
	tw.HTTP = srv.Client()
	tw.HTTP.Transport = rewriteHost{srv.URL}
	return tw, records
}

// rewriteHost redirects twBaseURL requests to the test server.
type rewriteHost struct{ base string }

func (rw rewriteHost) RoundTrip(r *http.Request) (*http.Response, error) {
	r.URL.Scheme = "http"
	r.URL.Host = strings.TrimPrefix(rw.base, "http://")
	return http.DefaultTransport.RoundTrip(r)
}

type eofTrackingBody struct {
	io.ReadCloser
	sawEOF       bool
	closedUnread *atomic.Int64
}

func (b *eofTrackingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.sawEOF = true
	}
	return n, err
}

func (b *eofTrackingBody) Close() error {
	if !b.sawEOF {
		b.closedUnread.Add(1)
	}
	return b.ReadCloser.Close()
}

type rewriteTLS struct {
	base         http.RoundTripper
	host         string
	closedUnread *atomic.Int64
}

func (rw rewriteTLS) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.URL.Scheme = "https"
	clone.URL.Host = rw.host
	resp, err := rw.base.RoundTrip(clone)
	if err != nil {
		return nil, err
	}
	if rw.closedUnread != nil && resp.Body != nil {
		resp.Body = &eofTrackingBody{ReadCloser: resp.Body, closedUnread: rw.closedUnread}
	}
	return resp, nil
}

func fakeTimewebTLS(tb testing.TB, enableHTTP2 bool) (*Timeweb, *atomic.Int64, *atomic.Int32, *atomic.Int64) {
	tb.Helper()
	var (
		mu           sync.Mutex
		records      = map[string]string{}
		newConns     atomic.Int64
		proto        atomic.Int32
		closedUnread atomic.Int64
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/domains/{fqdn}/dns-records", func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
		mu.Lock()
		_, ok := records[r.PathValue("fqdn")]
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status_code":404,"message":"not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"dns_records":[{"id":1,"type":"A"}]}`))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte("\n"))
	})
	mux.HandleFunc("POST /api/v1/domains/{zone}/dns-records", func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
		var body struct{ Value, Subdomain string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		records[body.Subdomain+"."+r.PathValue("zone")] = body.Value
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"dns_record":{"id":1}}`))
	})
	mux.HandleFunc("PATCH /api/v1/domains/{fqdn}/dns-records/1", func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
		var body struct{ Value string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		records[r.PathValue("fqdn")] = body.Value
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"dns_record":{"id":1}}`))
	})
	mux.HandleFunc("DELETE /api/v1/domains/{fqdn}/dns-records/1", func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
		mu.Lock()
		delete(records, r.PathValue("fqdn"))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = enableHTTP2
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.StartTLS()

	tw := NewTimeweb("example.com", "test-token")
	tr, ok := tw.HTTP.Transport.(*http.Transport)
	if !ok || tr == nil {
		srv.Close()
		tb.Fatalf("NewTimeweb must configure explicit *http.Transport, got %T", tw.HTTP.Transport)
	}
	base := tr.Clone()
	base.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	base.Proxy = nil
	tw.HTTP.Transport = rewriteTLS{
		base:         base,
		host:         strings.TrimPrefix(srv.URL, "https://"),
		closedUnread: &closedUnread,
	}
	tb.Cleanup(func() {
		base.CloseIdleConnections()
		srv.Close()
	})
	return tw, &newConns, &proto, &closedUnread
}

func TestTimewebEnsureDelete(t *testing.T) {
	tw, records := fakeTimeweb(t)
	ctx := context.Background()

	// Create (subdomain namespace does not exist yet → 404 from findA → POST).
	if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.5"); err != nil {
		t.Fatal(err)
	}
	if records["dev1.kai.example.com"] != "100.87.0.5" {
		t.Fatalf("records: %v", records)
	}

	// Ensure again with a new IP → PATCH, not a duplicate.
	if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.6"); err != nil {
		t.Fatal(err)
	}
	if records["dev1.kai.example.com"] != "100.87.0.6" || len(records) != 1 {
		t.Fatalf("update: %v", records)
	}

	// Outside the zone → error.
	if err := tw.EnsureA(ctx, "dev1.other.org", "100.87.0.7"); err == nil {
		t.Fatal("fqdn outside zone must fail")
	}

	// Delete, then delete again (missing record is not an error).
	if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("delete: %v", records)
	}
	if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestTimewebReusesConn(t *testing.T) {
	t.Run("http1_fallback_reuses_conn", func(t *testing.T) {
		tw, newConns, proto, closedUnread := fakeTimewebTLS(t, false)
		ctx := context.Background()

		// 404 + POST, then GET + PATCH, then GET + DELETE, then 404.
		if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.5"); err != nil {
			t.Fatal(err)
		}
		if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.6"); err != nil {
			t.Fatal(err)
		}
		if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
			t.Fatal(err)
		}
		if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
			t.Fatal(err)
		}

		if got := proto.Load(); got != 1 {
			t.Fatalf("expected HTTP/1.1 (ProtoMajor=1), got %d", got)
		}
		if got := closedUnread.Load(); got != 0 {
			t.Fatalf("expected every response body drained to EOF before Close, got %d unread closes", got)
		}
		if got := newConns.Load(); got != 1 {
			t.Fatalf("expected 1 TCP+TLS connection reused across EnsureA/DeleteA, got %d", got)
		}
	})

	t.Run("http2_ensure_and_delete_reuse_one_conn", func(t *testing.T) {
		tw, newConns, proto, closedUnread := fakeTimewebTLS(t, true)
		ctx := context.Background()

		if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.5"); err != nil {
			t.Fatal(err)
		}
		if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
			t.Fatal(err)
		}

		if got := proto.Load(); got != 2 {
			t.Fatalf("expected HTTP/2 (ProtoMajor=2), got %d", got)
		}
		if got := closedUnread.Load(); got != 0 {
			t.Fatalf("expected every response body drained to EOF before Close, got %d unread closes", got)
		}
		if got := newConns.Load(); got != 1 {
			t.Fatalf("expected 1 TCP+TLS connection over HTTP/2, got %d", got)
		}
	})
}

func BenchmarkClientSequentialRequests(b *testing.B) {
	tw, newConns, _, _ := fakeTimewebTLS(b, false)
	ctx := context.Background()
	startConns := newConns.Load()
	b.ResetTimer()
	for range b.N {
		if err := tw.EnsureA(ctx, "dev1.kai.example.com", "100.87.0.5"); err != nil {
			b.Fatal(err)
		}
		if err := tw.DeleteA(ctx, "dev1.kai.example.com"); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(newConns.Load()-startConns)/float64(b.N), "conns/op")
}
