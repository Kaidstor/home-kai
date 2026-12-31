package apiclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func newPinnedTLSServer(tb testing.TB, enableHTTP2 bool, h http.Handler) (*httptest.Server, string, *atomic.Int64) {
	tb.Helper()
	var newConns atomic.Int64
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = enableHTTP2
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.StartTLS()
	tb.Cleanup(srv.Close)

	sum := sha256.Sum256(srv.Certificate().Raw)
	return srv, hex.EncodeToString(sum[:]), &newConns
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

type eofTrackingTransport struct {
	base         http.RoundTripper
	closedUnread atomic.Int64
}

func (t *eofTrackingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		resp.Body = &eofTrackingBody{ReadCloser: resp.Body, closedUnread: &t.closedUnread}
	}
	return resp, nil
}

// A bearer token must never travel over plaintext or an unpinned TLS session:
// the constructor refuses anything but https + a full fingerprint.
func TestNewRejectsInsecureConfigs(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	for _, tc := range []struct{ url, fp string }{
		{"http://coord:8443", fp},                                                  // plaintext
		{"coord:8443", fp},                                                         // no scheme
		{"https://coord:8443", ""},                                                 // no pin
		{"https://coord:8443", "zz"} /* not hex */, {"https://coord:8443", "abcd"}, // short
	} {
		if _, err := New(tc.url, tc.fp, "tok"); err == nil {
			t.Errorf("New(%q, %q) must fail", tc.url, tc.fp)
		}
	}
	if _, err := New("https://coord:8443", fp, "tok"); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestClientIgnoresHTTPSProxy(t *testing.T) {
	var proxyHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	srv, fp, _ := newPinnedTLSServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	}))

	// Use a non-loopback host: Go's http.ProxyFromEnvironment always bypasses
	// 127.0.0.1, so a non-loopback authority guarantees proxy routing if Proxy
	// is accidentally enabled.
	const coordHost = "coordinator.invalid:8443"
	c, err := New("https://"+coordHost, fp, "tok")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)

	srvAddr := srv.Listener.Addr().String()
	dialer := &net.Dialer{}
	tr := c.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == coordHost {
			return dialer.DialContext(ctx, network, srvAddr)
		}
		return dialer.DialContext(ctx, network, addr)
	}

	code, err := c.Do(context.Background(), http.MethodGet, "/ok", nil, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("Do failed: code=%d err=%v", code, err)
	}
	if got := proxyHits.Load(); got != 0 {
		t.Fatalf("apiclient used HTTPS_PROXY (%d hits)", got)
	}
}

func TestClientReusesConnAndPinningOverHTTP2(t *testing.T) {
	newHandler := func(seenProto *atomic.Int32) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
			seenProto.Store(int32(r.ProtoMajor))
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			_, _ = w.Write([]byte("\n"))
		})
		mux.HandleFunc("/discard", func(w http.ResponseWriter, r *http.Request) {
			seenProto.Store(int32(r.ProtoMajor))
			_, _ = w.Write([]byte(`{"ignored":true}` + "\n"))
		})
		mux.HandleFunc("/err", func(w http.ResponseWriter, r *http.Request) {
			seenProto.Store(int32(r.ProtoMajor))
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad input"}`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			_, _ = w.Write([]byte("\n"))
		})
		return mux
	}

	t.Run("http2_reuse_and_pinning", func(t *testing.T) {
		var proto atomic.Int32
		srv, fp, newConns := newPinnedTLSServer(t, true, newHandler(&proto))
		ctx := context.Background()

		bad, err := New(srv.URL, strings.Repeat("00", 32), "tok")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bad.http.CloseIdleConnections)
		if _, err := bad.Do(ctx, http.MethodGet, "/json", nil, nil); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("wrong fingerprint must fail over HTTP/2, got err=%v", err)
		}

		// Reset counter after the intentionally rejected handshake.
		newConns.Store(0)

		c, err := New(srv.URL, fp, "tok")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.http.CloseIdleConnections)

		for range 3 {
			var out map[string]string
			if code, err := c.Do(ctx, http.MethodGet, "/json", nil, &out); err != nil || code != http.StatusOK || out["status"] != "ok" {
				t.Fatalf("GET /json: code=%d out=%v err=%v", code, out, err)
			}
			if code, err := c.Do(ctx, http.MethodPost, "/discard", map[string]string{"k": "v"}, nil); err != nil || code != http.StatusOK {
				t.Fatalf("POST /discard: code=%d err=%v", code, err)
			}
			if code, err := c.Do(ctx, http.MethodGet, "/err", nil, nil); err == nil || code != http.StatusBadRequest {
				t.Fatalf("GET /err: code=%d err=%v", code, err)
			}
		}

		if got := proto.Load(); got != 2 {
			t.Fatalf("expected HTTP/2 (ProtoMajor=2), got %d", got)
		}
		if got := newConns.Load(); got != 1 {
			t.Fatalf("expected 1 TCP+TLS connection reused across requests, got %d", got)
		}
	})

	t.Run("http1_fallback_reuses_conn", func(t *testing.T) {
		var proto atomic.Int32
		srv, fp, newConns := newPinnedTLSServer(t, false, newHandler(&proto))
		ctx := context.Background()

		c, err := New(srv.URL, fp, "tok")
		if err != nil {
			t.Fatal(err)
		}
		baseTr := c.http.Transport.(*http.Transport)
		t.Cleanup(baseTr.CloseIdleConnections)
		tracker := &eofTrackingTransport{base: baseTr}
		c.http.Transport = tracker

		for range 3 {
			var out map[string]string
			if code, err := c.Do(ctx, http.MethodGet, "/json", nil, &out); err != nil || code != http.StatusOK || out["status"] != "ok" {
				t.Fatalf("GET /json: code=%d out=%v err=%v", code, out, err)
			}
			if code, err := c.Do(ctx, http.MethodPost, "/discard", map[string]string{"k": "v"}, nil); err != nil || code != http.StatusOK {
				t.Fatalf("POST /discard: code=%d err=%v", code, err)
			}
			if code, err := c.Do(ctx, http.MethodGet, "/err", nil, nil); err == nil || code != http.StatusBadRequest {
				t.Fatalf("GET /err: code=%d err=%v", code, err)
			}
		}

		if got := proto.Load(); got != 1 {
			t.Fatalf("expected HTTP/1.1 (ProtoMajor=1), got %d", got)
		}
		if got := tracker.closedUnread.Load(); got != 0 {
			t.Fatalf("expected every response body drained to EOF before Close, got %d unread closes", got)
		}
		if got := newConns.Load(); got != 1 {
			t.Fatalf("expected 1 TCP+TLS connection reused across HTTP/1.1 requests, got %d", got)
		}
	})
}

func BenchmarkClientSequentialRequests(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("/json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/discard", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ignored":true}` + "\n"))
	})

	srv, fp, newConns := newPinnedTLSServer(b, true, mux)
	c, err := New(srv.URL, fp, "tok")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(c.http.CloseIdleConnections)

	ctx := context.Background()
	var out map[string]string
	startConns := newConns.Load()
	b.ResetTimer()
	for i := range b.N {
		if i%2 == 0 {
			if _, err := c.Do(ctx, http.MethodGet, "/json", nil, &out); err != nil {
				b.Fatal(err)
			}
		} else {
			if _, err := c.Do(ctx, http.MethodPost, "/discard", nil, nil); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(newConns.Load()-startConns)/float64(b.N), "conns/op")
}
