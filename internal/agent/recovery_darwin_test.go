package agent

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
	const vpn = "destination: default\ninterface: utun7\nflags: <UP,STATIC>"
	const clone = "destination: 192.0.2.10\ninterface: utun7\nflags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF>"
	const scoped = "destination: 192.0.2.10\ninterface: en0\nflags: <UP,GATEWAY,HOST,DONE,STATIC,IFSCOPE>"
	const physical = "destination: default\ninterface: en0\ngateway: 192.168.1.1\nflags: <UP,STATIC>"
	const foreign = "destination: 192.0.2.10\ninterface: utun7\nflags: <UP,HOST,STATIC>"
	path := func(iface, src string) string {
		return fmt.Sprintf("sockaddrs: <DST,IFP>\n 192.0.2.10 index: 0\ndestination: 192.0.2.10\ngateway: 192.168.1.1\ninterface: %s\nflags: <UP,GATEWAY,HOST,DONE,STATIC>\nsockaddrs: <DST,GATEWAY,IFP,IFA>\n 192.0.2.10 192.168.1.1 index: 14 %s:aa:bb %s", iface, iface, src)
	}
	good := path("en0", "192.168.1.145")
	stale := path("en0", "192.168.1.54")
	for _, tc := range []struct {
		name, initial, pin             string
		failure, concurrent, expectErr bool
		writes                         string
	}{
		{"same gateway new lease", stale, "192.0.2.10", false, false, false, "change:en0"},
		{"other endpoint", stale, "192.0.2.11", false, false, false, ""},
		{"system routing", stale, "", false, false, false, ""},
		{"hub offline but matching", good, "192.0.2.10", true, false, false, ""},
		{"physical default offline", physical, "192.0.2.10", true, false, false, ""},
		{"explicit VPN host", foreign, "192.0.2.10", true, false, true, ""},
		{"no IFA", strings.Split(stale, "sockaddrs")[0], "192.0.2.10", false, false, true, ""},
		{"working VPN", vpn, "192.0.2.10", false, false, false, ""},
		{"cloned VPN route", clone, "192.0.2.10", true, false, true, "add:en0 delete add:en5 delete"},
		{"scoped route", scoped, "192.0.2.10", true, false, true, ""},
		{"all interfaces failed", stale, "192.0.2.10", true, false, true, "change:en0 change:en5 change:en0"},
		{"temporary exception rollback", vpn, "192.0.2.10", true, false, true, "add:en0 delete add:en5 delete"},
		{"route replaced by VPN before rollback", vpn, "192.0.2.10", true, true, true, "add:en0"},
		{"second interface after dock failed", stale, "192.0.2.10", true, false, false, "change:en0 change:en5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := tc.initial
			var writes []string
			retry := false
			pin, _ := netip.ParseAddr(tc.pin)
			run := func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "/sbin/route -n -v get 192.0.2.10":
					return current, nil
				case "/usr/sbin/scutil --nwi":
					return "IPv4 network\n utun7 : flags\n en0 : flags\n en5 : flags\nIPv6 network\n en2 : flags", nil
				case "/sbin/route -n get -ifscope en0 default":
					return "interface: en0\ngateway: 192.168.1.1", nil
				case "/sbin/route -n get -ifscope en5 default":
					return "interface: en5\ngateway: 192.168.1.1", nil
				case "/usr/sbin/ipconfig getifaddr en0":
					return "192.168.1.145", nil
				case "/usr/sbin/ipconfig getifaddr en5":
					return "192.168.1.200", nil
				case "/sbin/route -n delete -host 192.0.2.10 192.168.1.1":
					current = tc.initial
					writes = append(writes, "delete")
					return "", nil
				}
				if name == "/sbin/ping" {
					if tc.concurrent && len(writes) > 0 {
						current = foreign
					}
					if tc.failure && !(tc.initial == stale && (!tc.expectErr || retry) && current == path("en5", "192.168.1.200")) {
						return "", errNoReply
					}
					return "", nil
				}
				if name == "/sbin/route" && len(args) == 9 && (args[1] == "add" || args[1] == "change") {
					if args[2] != "-host" || args[3] != "192.0.2.10" || args[4] != "192.168.1.1" || args[5] != "-ifp" || args[7] != "-ifa" {
						t.Fatal(cmd)
					}
					current = path(args[6], args[8])
					if current != good && current != path("en5", "192.168.1.200") {
						t.Fatal(cmd)
					}
					writes = append(writes, args[1]+":"+args[6])
					return "", nil
				}
				t.Fatalf("unexpected command %s", cmd)
				return "", nil
			}
			var monitor routeMonitor
			_, err := monitor.repairRoute(context.Background(), hub, pin, run)
			if (err != nil) != tc.expectErr || strings.Join(writes, " ") != tc.writes {
				t.Fatalf("writes=%v err=%v", writes, err)
			}
			if tc.initial == stale && tc.expectErr {
				if current != good {
					t.Fatal("left on secondary interface")
				}
				retry = true
				writes = nil
				_, err = monitor.repairRoute(context.Background(), hub, pin, run)
				if err != nil || strings.Join(writes, " ") != "change:en5" {
					t.Fatalf("retry writes=%v err=%v", writes, err)
				}
			}
		})
	}
}

func TestNetworkEventsDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		events := make(chan struct{}, 1)
		var calls int
		go scheduleRouteChecks(ctx, events, func() {
			calls++
			if calls == 1 {
				events <- struct{}{}
				time.Sleep(2 * time.Second)
			}
		})
		synctest.Wait()
		for range 4 {
			events <- struct{}{}
			time.Sleep(200 * time.Millisecond)
		}
		time.Sleep(3500 * time.Millisecond)
		synctest.Wait()
		if calls != 2 {
			t.Fatalf("expected burst and one buffered change, got %d checks", calls)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls != 3 {
			t.Fatalf("periodic fallback lost, got %d checks", calls)
		}
	})
}
