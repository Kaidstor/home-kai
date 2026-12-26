package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/kaidstor/home-kai/internal/agent/wgdev"
	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

func TestRecoveryUsesWireGuardAddressForDNSHub(t *testing.T) {
	a, dev, nm, _ := testAgent(t)
	a.nm = nm
	nm.Peers[0].Endpoint = "hub.example.com:51820"
	nm.Peers[0].OverlayIP = "100.87.0.1"
	key, err := wgkeys.ParsePublic(nm.Peers[0].WGPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dev.statuses = []wgdev.PeerStatus{{PublicKey: key, Endpoint: "192.0.2.10:51820"}}
	hub, ok := a.recoveryHub()
	if !ok || hub.Endpoint != "192.0.2.10:51820" || hub.OverlayIP != "100.87.0.1" {
		t.Fatalf("unexpected hub: %+v", hub)
	}
}

func TestHubRouteAfterDHCP(t *testing.T) {
	hub := api.LocalPeer{Endpoint: "192.0.2.10:51820", OverlayIP: "100.87.0.1"}
	for _, tc := range []struct {
		name, route     string
		healthy, change bool
	}{
		{"same gateway, new lease", "destination: 192.0.2.10\ngateway: 192.168.1.1\ninterface: en0\nflags: <UP,HOST,STATIC>", false, true},
		{"VPN default", "destination: default\ninterface: utun7\nflags: <UP,STATIC>", false, false},
		{"VPN host", "destination: 192.0.2.10\ninterface: utun7\nflags: <UP,HOST,STATIC>", false, false},
		{"healthy", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := false
			err := repairRoute(context.Background(), hub, netip.Addr{}, func(_ context.Context, name string, args ...string) (string, error) {
				if name == "/sbin/ping" {
					if tc.healthy || changed {
						return "", nil
					}
					return "", errors.New("timeout")
				}
				if tc.healthy {
					t.Fatal("healthy tunnel should not touch routing")
				}
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "/sbin/route -n get 192.0.2.10":
					return tc.route, nil
				case "/sbin/route -n get -ifscope en0 default":
					return "interface: en0\ngateway: 192.168.1.1", nil
				case "/usr/sbin/ipconfig getifaddr en0":
					return "192.168.1.145", nil
				case "/sbin/route -n change -host 192.0.2.10 192.168.1.1 -ifa 192.168.1.145":
					changed = true
					return "", nil
				default:
					t.Fatalf("unexpected command %s", cmd)
					return "", nil
				}
			})
			if err != nil || changed != tc.change {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
		})
	}
}

func TestMissingRouteWithPinnedHub(t *testing.T) {
	hub := api.LocalPeer{Endpoint: "192.0.2.10:51820", OverlayIP: "100.87.0.1"}
	for _, pin := range []string{"192.0.2.10", "192.0.2.11"} {
		t.Run(pin, func(t *testing.T) {
			added := false
			run := func(_ context.Context, name string, args ...string) (string, error) {
				switch name + " " + strings.Join(args, " ") {
				case "/sbin/ping -n -c 2 -W 1000 100.87.0.1":
					if added {
						return "", nil
					}
					return "", errors.New("timeout")
				case "/sbin/route -n get 192.0.2.10":
					return "destination: default\ninterface: utun7\nflags: <UP,STATIC>", nil
				case "/usr/sbin/scutil --nwi":
					return "IPv4 network interface information\n utun7 : flags\n en1 : flags\n en0 : flags\nIPv6 network interface information\n en2 : flags", nil
				case "/sbin/route -n get -ifscope en1 default":
					return "", errors.New("offline")
				case "/sbin/route -n get -ifscope en0 default":
					return "interface: en0\ngateway: 192.168.1.1", nil
				case "/usr/sbin/ipconfig getifaddr en0":
					return "192.168.1.133", nil
				case "/sbin/route -n add -host 192.0.2.10 192.168.1.1 -ifa 192.168.1.133":
					added = true
					return "", nil
				default:
					t.Fatalf("unexpected %s %v", name, args)
					return "", nil
				}
			}
			if err := repairRoute(context.Background(), hub, netip.MustParseAddr(pin), run); err != nil || added != (pin == "192.0.2.10") {
				t.Fatalf("added=%v err=%v", added, err)
			}
		})
	}
}
