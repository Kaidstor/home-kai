package apiclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/kaidstor/home-kai/internal/kktun"
	"golang.org/x/net/http2"
)

// ConnectIP keeps the pinned coordinator as the dial target. CONNECT's
// authority selects the IP service and must never be resolved locally.
func (c *Client) ConnectIP(ctx context.Context, cert tls.Certificate, body io.ReadCloser) (io.ReadCloser, error) {
	cfg := c.tlsConfig.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.Certificates = []tls.Certificate{cert}
	tr := &http2.Transport{TLSClientConfig: cfg, ReadIdleTimeout: 20 * time.Second, PingTimeout: 10 * time.Second, WriteByteTimeout: 20 * time.Second, DisableCompression: true}
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, c.baseURL, body)
	if err != nil {
		return nil, err
	}
	req.Host = kktun.Authority
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set(kktun.Header, "1")
	req.Close = true
	resp, err := tr.RoundTrip(req)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	if resp.StatusCode != 200 || resp.Header.Get(kktun.Header) != "1" {
		resp.Body.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("KKTun IP not confirmed: %s", resp.Status)
	}
	return resp.Body, nil
}
