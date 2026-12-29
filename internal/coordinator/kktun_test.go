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
