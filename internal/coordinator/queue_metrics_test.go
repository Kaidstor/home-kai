package coordinator

import (
	"bytes"
	"io"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestQueueBurstBetweenCollections(t *testing.T) {
	_, s := newTestServerSrv(t)
	ip := netip.MustParseAddr("100.87.0.130")
	p := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 100, 87, 0, 2, 100, 87, 0, 130}
	q := make(chan []byte, 1)
	g := &ipGateway{
		tun: struct {
			io.Reader
			io.Writer
		}{io.MultiReader(bytes.NewReader(p), bytes.NewReader(p)), io.Discard},
		peers: map[netip.Addr]*ipSession{ip: {queue: q, traffic: &ipTraffic{}}},
	}
	s.gateway = g
	if err := g.route(1420); err != io.EOF {
		t.Fatal(err)
	}
	close(q)
	for range q {
	}
	req := httptest.NewRequest("GET", "/metrics", nil)
	s.handleMetrics(httptest.NewRecorder(), req)
	for _, peak := range []string{"1", "0"} {
		out := httptest.NewRecorder()
		s.LocalMetrics().ServeHTTP(out, req)
		for _, line := range []string{"kai_kktun_queue_depth 0", "kai_kktun_queue_peak " + peak, "kai_kktun_queue_drops_total 1"} {
			if !strings.Contains(out.Body.String(), "\n"+line+"\n") {
				t.Fatalf("missing %q in %s", line, out.Body)
			}
		}
	}
}
