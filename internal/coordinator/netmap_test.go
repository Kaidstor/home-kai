package coordinator

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
)

var (
	testCIDR = netip.MustParsePrefix("100.87.0.0/16")
	hubNode  = store.Node{ID: "n_hub", Name: "vps", Role: "hub", WGPubKey: "HUBKEY", OverlayIP: "100.87.0.1"}
	spoke    = store.Node{ID: "n_1", Name: "srv", Role: "node", WGPubKey: "SRVKEY", OverlayIP: "100.87.0.2"}
	spoke2   = store.Node{ID: "n_2", Name: "mac", Role: "node", WGPubKey: "MACKEY", OverlayIP: "100.87.0.4"}
	static   = store.StaticPeer{ID: "sp_1", Name: "iphone", WGPubKey: "SPKEY", OverlayIP: "100.87.0.3"}
)

func TestBuildNetmapSpoke(t *testing.T) {
	cands := map[string][]string{"n_2": {"192.168.1.7:51820", "203.0.113.5:12345"}}
	nm, err := BuildNetmap(spoke, []store.Node{hubNode, spoke, spoke2}, []store.StaticPeer{static},
		cands, nil, "", testCIDR, "vps.example.com:51820", 1420, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(nm.Peers) != 2 {
		t.Fatalf("spoke must see hub + other spoke, got %d peers", len(nm.Peers))
	}
	p := nm.Peers[0]
	if p.WGPublicKey != "HUBKEY" || p.Endpoint != "vps.example.com:51820" {
		t.Fatalf("bad hub peer: %+v", p)
	}
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != "100.87.0.0/16" {
		t.Fatalf("spoke must route the whole overlay to the hub, got %v", p.AllowedIPs)
	}
	if p.KeepaliveSec != KeepaliveSec {
		t.Fatalf("keepalive missing: %+v", p)
	}
	// The other spoke: no endpoint, /32, candidates for the prober; static
	// peers never appear in a spoke netmap.
	d := nm.Peers[1]
	if d.WGPublicKey != "MACKEY" || d.Endpoint != "" ||
		len(d.AllowedIPs) != 1 || d.AllowedIPs[0] != "100.87.0.4/32" ||
		len(d.Candidates) != 2 || d.Candidates[0] != "192.168.1.7:51820" {
		t.Fatalf("bad direct peer: %+v", d)
	}
	if len(nm.Hosts) != 4 {
		t.Fatalf("hosts: %+v", nm.Hosts)
	}
}

func TestBuildNetmapHub(t *testing.T) {
	nm, err := BuildNetmap(hubNode, []store.Node{hubNode, spoke}, []store.StaticPeer{static},
		nil, nil, "", testCIDR, "vps.example.com:51820", 1420, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(nm.Peers) != 2 {
		t.Fatalf("hub must see spoke + static, got %d", len(nm.Peers))
	}
	for _, p := range nm.Peers {
		if p.Endpoint != "" {
			t.Fatalf("hub peers dial in, endpoint must be empty: %+v", p)
		}
		if len(p.AllowedIPs) != 1 || p.AllowedIPs[0][len(p.AllowedIPs[0])-3:] != "/32" {
			t.Fatalf("hub peer must be a /32: %+v", p)
		}
	}
}

func TestBuildNetmapNoHub(t *testing.T) {
	if _, err := BuildNetmap(spoke, []store.Node{spoke}, nil, nil, nil, "", testCIDR, "", 1420, 1); err == nil {
		t.Fatal("want error when no hub is enrolled")
	}
}

func TestNetmapSnapshotEndpointFreshnessNotFrozen(t *testing.T) {
	_, srv := newTestServerSrv(t)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	h := store.Node{ID: "n_hub", Name: "hub", OS: "linux", Role: string(api.RoleHub), WGPubKey: "HUBK", OverlayIP: "100.87.0.1", AuthSecretHash: "secret-hub", CreatedAt: t0, LastSeen: t0, Approved: true}
	s1 := store.Node{ID: "n_1", Name: "s1", OS: "linux", Role: string(api.RoleNode), WGPubKey: "S1K", OverlayIP: "100.87.0.2", AuthSecretHash: "secret-s1", CreatedAt: t0.Add(time.Second), LastSeen: t0, Approved: true}
	s2 := store.Node{ID: "n_2", Name: "s2", OS: "linux", Role: string(api.RoleNode), WGPubKey: "S2K", OverlayIP: "100.87.0.3", AuthSecretHash: "secret-s2", CreatedAt: t0.Add(2 * time.Second), LastSeen: t0, Approved: true}
	for _, n := range []store.Node{h, s1, s2} {
		if err := srv.store.CreateNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.store.CreateStaticPeer(store.StaticPeer{
		ID: "sp_1", Name: "phone", WGPubKey: "SPK", WGPrivKey: "SUPER_SECRET_PRIVKEY", OverlayIP: "100.87.0.9", CreatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.store.ReplaceEndpointsBatch([]store.EndpointUpdate{
		{NodeID: s2.ID, Kind: "local", Addrs: []string{"192.168.1.20:51820"}},
		{NodeID: s2.ID, Kind: "observed", Addrs: []string{"198.51.100.20:51820"}},
	}, t0, 0); err != nil {
		t.Fatal(err)
	}

	nmFresh, err := srv.buildNetmapForAt(s1, t0.Add(endpointFreshness-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	snapBefore := srv.snapPtr.Load()
	if snapBefore == nil {
		t.Fatal("expected cached netmapSnapshot after buildNetmapForAt")
	}
	// Verify snapshot never retains credentials or static peer private keys.
	for _, n := range snapBefore.approvedNodes {
		if n.AuthSecretHash != "" {
			t.Fatalf("node %s leaked AuthSecretHash into snapshot", n.ID)
		}
	}
	for _, sp := range snapBefore.staticPeers {
		if sp.WGPrivKey != "" {
			t.Fatalf("static peer %s leaked WGPrivKey into snapshot", sp.ID)
		}
	}
	if len(nmFresh.Peers) != 2 || len(nmFresh.Peers[1].Candidates) != 2 ||
		nmFresh.Peers[1].Candidates[0] != "192.168.1.20:51820" ||
		nmFresh.Peers[1].Candidates[1] != "198.51.100.20:51820" {
		t.Fatalf("expected fresh local+observed candidates, got %+v", nmFresh.Peers)
	}

	// Advance clock past endpointFreshness without bumping netmap version:
	// the cached snapshot must be reused while expired endpoints drop out.
	nmStale, err := srv.buildNetmapForAt(s1, t0.Add(endpointFreshness+time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if srv.snapPtr.Load() != snapBefore {
		t.Fatal("snapshot unexpectedly rebuilt without a netmap bump")
	}
	if nmStale.Version != nmFresh.Version {
		t.Fatalf("version changed: %d -> %d", nmFresh.Version, nmStale.Version)
	}
	if len(nmStale.Peers) != 2 || len(nmStale.Peers[1].Candidates) != 0 {
		t.Fatalf("expired endpoints must drop out on same snapshot version, got %+v", nmStale.Peers[1].Candidates)
	}
}

func TestNetmapSnapshotInvalidatedOnSilentEndpointRefresh(t *testing.T) {
	ts, srv := newTestServerSrv(t)
	now := time.Now().UTC()
	t0 := now.Add(-6 * time.Minute) // inside [freshness/3, freshness)

	h := store.Node{ID: "n_hub", Name: "hub", OS: "linux", Role: string(api.RoleHub), WGPubKey: "HUBK", OverlayIP: "100.87.0.1", AuthSecretHash: sha256hex("sec-hub"), CreatedAt: t0, LastSeen: now, Approved: true}
	s1 := store.Node{ID: "n_1", Name: "s1", OS: "linux", Role: string(api.RoleNode), WGPubKey: "S1K", OverlayIP: "100.87.0.2", AuthSecretHash: sha256hex("sec-s1"), CreatedAt: t0.Add(time.Second), LastSeen: now, Approved: true}
	s2 := store.Node{ID: "n_2", Name: "s2", OS: "linux", Role: string(api.RoleNode), WGPubKey: "S2K", OverlayIP: "100.87.0.3", AuthSecretHash: sha256hex("sec-s2"), CreatedAt: t0.Add(2 * time.Second), LastSeen: now, Approved: true}
	for _, n := range []store.Node{h, s1, s2} {
		if err := srv.store.CreateNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := srv.store.ReplaceEndpointsBatch([]store.EndpointUpdate{
		{NodeID: s2.ID, Kind: "local", Addrs: []string{"192.168.1.20:51820"}},
	}, t0, endpointFreshness); err != nil {
		t.Fatal(err)
	}

	nmBefore, err := srv.buildNetmapForAt(s1, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(nmBefore.Peers) != 2 || len(nmBefore.Peers[1].Candidates) != 1 {
		t.Fatalf("expected initial candidate, got %+v", nmBefore.Peers)
	}
	verBefore, err := srv.currentNetmapVersion()
	if err != nil {
		t.Fatal(err)
	}
	wake := srv.wakeChan()

	// Heartbeat with the same endpoint at age=6m refreshes updated_at silently
	// (no netmap bump, no wake), and must drop the cached snapshot.
	if code := call(t, ts, "POST", "/v1/status", "sec-s2", api.StatusReport{
		EndpointsLocal: []string{"192.168.1.20:51820"},
	}, nil); code != 204 {
		t.Fatalf("status refresh: %d", code)
	}
	select {
	case <-wake:
		t.Fatal("silent endpoint refresh must not wake long-polls")
	default:
	}
	if verAfter, err := srv.currentNetmapVersion(); err != nil || verAfter != verBefore {
		t.Fatalf("version changed on silent refresh: %d -> %d (err=%v)", verBefore, verAfter, err)
	}

	// Past t0+15m (but well within now+15m): refreshed endpoint must remain live.
	nmAfter, err := srv.buildNetmapForAt(s1, t0.Add(endpointFreshness+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(nmAfter.Peers) != 2 || len(nmAfter.Peers[1].Candidates) != 1 || nmAfter.Peers[1].Candidates[0] != "192.168.1.20:51820" {
		t.Fatalf("refreshed endpoint expired prematurely: %+v", nmAfter.Peers)
	}
}

func TestBuildNetmapConcurrentNoSharedSliceMutation(t *testing.T) {
	_, srv := newTestServerSrv(t)
	now := time.Now().UTC()

	nodes := []store.Node{
		{ID: "n_hub", Name: "hub", OS: "linux", Role: string(api.RoleHub), WGPubKey: "K_HUB", OverlayIP: "100.87.0.1", CreatedAt: now, LastSeen: now, Approved: true, Tags: []string{"ops"}},
		{ID: "n_lin1", Name: "lin1", OS: "linux", Role: string(api.RoleNode), WGPubKey: "K_L1", OverlayIP: "100.87.0.2", CreatedAt: now.Add(time.Second), LastSeen: now, Approved: true, Tags: []string{"dev", "web"}},
		{ID: "n_lin2", Name: "lin2", OS: "linux", Role: string(api.RoleNode), WGPubKey: "K_L2", OverlayIP: "100.87.0.3", CreatedAt: now.Add(2 * time.Second), LastSeen: now, Approved: true, Tags: []string{"dev"}},
		{ID: "n_mac", Name: "mac", OS: "darwin", Role: string(api.RoleNode), WGPubKey: "K_MAC", OverlayIP: "100.87.0.4", CreatedAt: now.Add(3 * time.Second), LastSeen: now, Approved: true, Tags: []string{"dev"}},
	}
	for _, n := range nodes {
		if err := srv.store.CreateNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := srv.store.SetAdvertisedRoutes("n_lin1", []string{"10.20.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetEnabledRoutes("n_lin1", []string{"10.20.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreateStaticPeer(store.StaticPeer{
		ID: "sp_1", Name: "iphone", WGPubKey: "K_SP", WGPrivKey: "PRIV_SP", OverlayIP: "100.87.0.9", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetStaticPeerTags("sp_1", []string{"dev"}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreatePublish(store.Publish{
		ID: "pub_1", Name: "web", ListenPort: 8443, Target: "100.87.0.2:443", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.store.ReplaceEndpointsBatch([]store.EndpointUpdate{
		{NodeID: "n_lin1", Kind: "local", Addrs: []string{"192.168.1.2:51820"}},
		{NodeID: "n_lin2", Kind: "local", Addrs: []string{"192.168.1.3:51820"}},
		{NodeID: "n_mac", Kind: "local", Addrs: []string{"192.168.1.4:51820"}},
	}, now, 0); err != nil {
		t.Fatal(err)
	}
	for _, pol := range []store.Policy{
		{ID: "p1", Name: "dev-dev", SrcTags: []string{"dev"}, DstTags: []string{"dev"}, Protocol: "any", Enabled: true, CreatedAt: now},
		{ID: "p2", Name: "ops-web", SrcTags: []string{"ops"}, DstTags: []string{"web"}, Protocol: "tcp", Ports: []string{"443"}, Enabled: true, CreatedAt: now.Add(time.Second)},
	} {
		if err := srv.store.CreatePolicy(pol); err != nil {
			t.Fatal(err)
		}
	}
	ver, err := srv.bumpNetmap()
	if err != nil {
		t.Fatal(err)
	}

	snap, err := srv.getNetmapSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	hostsBefore := append([]api.HostEntry(nil), snap.hosts...)
	pubsBefore := append([]api.Publish(nil), snap.publishes...)
	matchedBefore := make([][]string, len(snap.compiledPolicies))
	for i, cp := range snap.compiledPolicies {
		matchedBefore[i] = append([]string(nil), cp.matchedSources...)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				for _, n := range nodes {
					nm, err := srv.buildNetmapFor(n, ver)
					if err != nil {
						errCh <- err
						return
					}
					if len(nm.Hosts) != len(hostsBefore) || cap(nm.Hosts) != len(nm.Hosts) {
						errCh <- fmt.Errorf("unexpected hosts slice for %s: len=%d cap=%d", n.ID, len(nm.Hosts), cap(nm.Hosts))
						return
					}
					selfCIDR := n.OverlayIP + "/32"
					for _, fr := range nm.FilterRules {
						for _, src := range fr.SrcCIDRs {
							if src == selfCIDR {
								errCh <- fmt.Errorf("self CIDR %s leaked into FilterRules for %s", selfCIDR, n.ID)
								return
							}
						}
					}
					if n.OS == "darwin" {
						for _, p := range nm.Peers {
							if len(p.Candidates) != 0 {
								errCh <- fmt.Errorf("darwin spoke got candidates: %+v", p.Candidates)
								return
							}
						}
					}
					if n.ID == "n_lin1" {
						for _, p := range nm.Peers {
							if p.NodeID == "n_mac" && len(p.Candidates) != 0 {
								errCh <- fmt.Errorf("linux spoke got darwin candidates: %+v", p.Candidates)
								return
							}
							if p.NodeID == "n_lin2" && len(p.Candidates) != 1 {
								errCh <- fmt.Errorf("linux spoke missing linux peer candidates: %+v", p.Candidates)
								return
							}
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(snap.hosts, hostsBefore) {
		t.Fatalf("snapshot hosts mutated: got %+v want %+v", snap.hosts, hostsBefore)
	}
	if !reflect.DeepEqual(snap.publishes, pubsBefore) {
		t.Fatalf("snapshot publishes mutated: got %+v want %+v", snap.publishes, pubsBefore)
	}
	for i, cp := range snap.compiledPolicies {
		if !reflect.DeepEqual(cp.matchedSources, matchedBefore[i]) {
			t.Fatalf("snapshot matchedSources[%d] mutated: got %v want %v", i, cp.matchedSources, matchedBefore[i])
		}
	}
}

var benchNetmapSink api.Netmap

func BenchmarkBuildNetmapFanout(b *testing.B) {
	for _, nNodes := range []int{10, 100} {
		b.Run(fmt.Sprintf("%d_nodes", nNodes), func(b *testing.B) {
			st, err := store.Open(filepath.Join(b.TempDir(), "kai.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { st.Close() })
			srv := NewServer(Config{
				PublicURL:      "https://coord.test:8443",
				HubEndpoint:    "coord.test:51820",
				OverlayCIDR:    testCIDR,
				AdminTokenHash: sha256hex(adminToken),
				Fingerprint:    "ff00",
			}, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

			now := time.Now().UTC()
			tagsPool := [][]string{
				{"web", "prod"},
				{"db", "prod"},
				{"it", "office"},
				{"dev", "office"},
				{"ops", "prod"},
			}
			nodes := make([]store.Node, 0, nNodes)
			epUpdates := make([]store.EndpointUpdate, 0, nNodes*2)
			for i := range nNodes {
				role := string(api.RoleNode)
				if i == 0 {
					role = string(api.RoleHub)
				}
				ip := netip.AddrFrom4([4]byte{100, 87, byte((i + 1) / 256), byte((i + 1) % 256)}).String()
				n := store.Node{
					ID:             fmt.Sprintf("n_%03d", i),
					Name:           fmt.Sprintf("node-%03d", i),
					OS:             "linux",
					Role:           role,
					WGPubKey:       fmt.Sprintf("PUBKEY_%03d", i),
					OverlayIP:      ip,
					AuthSecretHash: sha256hex(fmt.Sprintf("sec_%03d", i)),
					CreatedAt:      now.Add(time.Duration(i) * time.Second),
					LastSeen:       now,
					Approved:       true,
					Tags:           tagsPool[i%len(tagsPool)],
				}
				if err := st.CreateNode(n); err != nil {
					b.Fatal(err)
				}
				if i > 0 && i%10 == 0 {
					rt := []string{fmt.Sprintf("10.%d.0.0/24", i)}
					if _, _, err := st.SetAdvertisedRoutes(n.ID, rt); err != nil {
						b.Fatal(err)
					}
					if err := st.SetEnabledRoutes(n.ID, rt); err != nil {
						b.Fatal(err)
					}
					n.RoutesAdvertised = rt
					n.RoutesEnabled = rt
				}
				nodes = append(nodes, n)
				if i > 0 {
					epUpdates = append(epUpdates,
						store.EndpointUpdate{NodeID: n.ID, Kind: "local", Addrs: []string{fmt.Sprintf("192.168.1.%d:51820", (i%250)+1)}},
						store.EndpointUpdate{NodeID: n.ID, Kind: "observed", Addrs: []string{fmt.Sprintf("198.51.100.%d:%d", (i%250)+1, 51820+i)}},
					)
				}
			}
			if _, _, err := st.ReplaceEndpointsBatch(epUpdates, now, 0); err != nil {
				b.Fatal(err)
			}
			for i := range 5 {
				ip := netip.AddrFrom4([4]byte{100, 87, 10, byte(i + 1)}).String()
				sp := store.StaticPeer{
					ID:        fmt.Sprintf("sp_%02d", i),
					Name:      fmt.Sprintf("phone-%02d", i),
					WGPubKey:  fmt.Sprintf("SPPUB_%02d", i),
					WGPrivKey: fmt.Sprintf("SPPRIV_%02d", i),
					OverlayIP: ip,
					CreatedAt: now.Add(time.Duration(i) * time.Second),
				}
				if err := st.CreateStaticPeer(sp); err != nil {
					b.Fatal(err)
				}
				if err := st.SetStaticPeerTags(sp.ID, tagsPool[i%len(tagsPool)]); err != nil {
					b.Fatal(err)
				}
			}
			if err := st.CreatePublish(store.Publish{
				ID: "pub_1", Name: "web", ListenPort: 8443, Target: "100.87.0.2:443", CreatedAt: now,
			}); err != nil {
				b.Fatal(err)
			}
			for i, pol := range []store.Policy{
				{ID: "p1", Name: "it-web", SrcTags: []string{"it"}, DstTags: []string{"web"}, Protocol: "tcp", Ports: []string{"443"}, Enabled: true, CreatedAt: now},
				{ID: "p2", Name: "ops-prod", SrcTags: []string{"ops"}, DstTags: []string{"prod"}, Protocol: "tcp", Ports: []string{"22", "443"}, Enabled: true, CreatedAt: now.Add(time.Second)},
				{ID: "p3", Name: "dev-dev", SrcTags: []string{"dev"}, DstTags: []string{"dev"}, Protocol: "any", Enabled: true, CreatedAt: now.Add(2 * time.Second)},
				{ID: "p4", Name: "office-db", SrcTags: []string{"office"}, DstTags: []string{"db"}, Protocol: "tcp", Ports: []string{"5432"}, Enabled: true, CreatedAt: now.Add(3 * time.Second)},
				{ID: "p5", Name: "icmp-all", Protocol: "icmp", Enabled: true, CreatedAt: now.Add(4 * time.Second)},
			} {
				_ = i
				if err := st.CreatePolicy(pol); err != nil {
					b.Fatal(err)
				}
			}

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				ver, err := srv.bumpNetmap()
				if err != nil {
					b.Fatal(err)
				}
				for _, n := range nodes {
					nm, err := srv.buildNetmapFor(n, ver)
					if err != nil {
						b.Fatal(err)
					}
					benchNetmapSink = nm
				}
			}
		})
	}
}
