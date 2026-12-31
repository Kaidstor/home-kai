package coordinator

import (
	"net/netip"
	"testing"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
)

func TestMixedTransportNetmap(t *testing.T) {
	hub := store.Node{ID: "hub", Role: "hub", OverlayIP: "100.87.0.1"}
	wg := store.Node{ID: "wg", Role: "node", OverlayIP: "100.87.0.2"}
	ip := store.Node{ID: "ip", Role: "node", OverlayIP: "100.87.0.130", WGPubKey: "kktun:device"}
	nodes := []store.Node{hub, wg, ip}
	for _, self := range nodes {
		nm, err := BuildNetmap(self, nodes, nil, nil, nil, "", netip.MustParsePrefix("100.87.0.0/16"), "test:51820", 1420, 1)
		if err != nil || len(nm.Hosts) != 3 {
			t.Fatalf("hosts for %s: %v %v", self.ID, nm.Hosts, err)
		}
		if self.ID == ip.ID {
			if len(nm.Peers) != 0 {
				t.Fatal("KKTun agent received WG peers")
			}
		} else if len(nm.Peers) != 1 || nm.Peers[0].NodeID == ip.ID || self.ID == wg.ID && (nm.Peers[0].Role != api.RoleHub || nm.Peers[0].AllowedIPs[0] != "100.87.0.0/16") {
			t.Fatalf("bad WG route for %s: %+v", self.ID, nm.Peers)
		}
	}
}

func TestAllowedIPBoundaries(t *testing.T) {
	overlay := netip.MustParsePrefix("100.87.0.0/16")
	pool := netip.MustParsePrefix("100.87.0.128/25")

	for _, tc := range []struct {
		name string
		gw   *ipGateway
	}{
		{"precomputed", newIPGateway(overlay, pool, "", nil)},
		{"fallback", &ipGateway{pool: pool}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{cfg: Config{OverlayCIDR: overlay, MTU: 1420}, gateway: tc.gw}
			for _, deny := range []string{"100.87.0.0", "100.87.255.255", "100.87.0.128", "100.87.0.255", "100.88.0.1"} {
				if s.allowedIP(netip.MustParseAddr(deny)) {
					t.Fatalf("allowedIP(%s) = true, want false", deny)
				}
			}
			for _, allow := range []string{"100.87.0.1", "100.87.0.2", "100.87.0.129", "100.87.0.254"} {
				if !s.allowedIP(netip.MustParseAddr(allow)) {
					t.Fatalf("allowedIP(%s) = false, want true", allow)
				}
			}
		})
	}
}

func BenchmarkAllowedIP(b *testing.B) {
	overlay := netip.MustParsePrefix("100.87.0.0/16")
	pool := netip.MustParsePrefix("100.87.0.128/25")
	s := &Server{
		cfg:     Config{OverlayCIDR: overlay, MTU: 1420},
		gateway: newIPGateway(overlay, pool, "", nil),
	}
	addrs := [5]netip.Addr{
		netip.MustParseAddr("100.87.0.2"),
		netip.MustParseAddr("100.87.0.130"),
		netip.MustParseAddr("100.87.0.0"),
		netip.MustParseAddr("100.87.0.255"),
		netip.MustParseAddr("100.87.255.255"),
	}
	b.ReportAllocs()
	var sink bool
	for i := 0; b.Loop(); i++ {
		sink = s.allowedIP(addrs[i%len(addrs)])
	}
	_ = sink
}
