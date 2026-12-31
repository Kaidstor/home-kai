//go:build darwin

package wgdev

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestApplyPeersPreservesLiveSession(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	var devs [2]*darwinDevice
	var tuns [2]*tuntest.ChannelTUN
	var keys [2]wgtypes.Key
	for i := range devs {
		keys[i], _ = wgtypes.GeneratePrivateKey()
		tuns[i] = tuntest.NewChannelTUN()
		devs[i] = &darwinDevice{dev: device.NewDevice(tuns[i].TUN(), binds[i], device.NewLogger(device.LogLevelError, ""))}
		t.Cleanup(devs[i].dev.Close)
		if err := devs[i].dev.IpcSet("private_key=" + hex.EncodeToString(keys[i][:]) + "\n"); err != nil {
			t.Fatal(err)
		}
		if err := devs[i].dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	serverPeer := PeerConfig{PublicKey: keys[1].PublicKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.87.0.8/32")}}
	if err := devs[0].ApplyPeers([]PeerConfig{serverPeer}); err != nil {
		t.Fatal(err)
	}
	if err := devs[1].ApplyPeers([]PeerConfig{{PublicKey: keys[0].PublicKey(), Endpoint: "127.0.0.1:2", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.87.0.1/32")}}}); err != nil {
		t.Fatal(err)
	}
	send := func() {
		t.Helper()
		packet := tuntest.Ping(netip.MustParseAddr("100.87.0.1"), netip.MustParseAddr("100.87.0.8"))
		select {
		case tuns[1].Outbound <- packet:
		case <-time.After(2 * time.Second):
			t.Fatal("client did not accept packet")
		}
		select {
		case got := <-tuns[0].Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatal("packet changed in transit")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("live tunnel stopped delivering packets")
		}
	}
	send()
	before, err := devs[0].Peers()
	if err != nil || len(before) != 1 || before[0].LastHandshake.IsZero() || before[0].Endpoint == "" {
		t.Fatalf("no established session: %+v, %v", before, err)
	}
	extra, _ := wgtypes.GeneratePrivateKey()
	if err := devs[0].ApplyPeers([]PeerConfig{serverPeer, {PublicKey: extra.PublicKey()}}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := devs[0].ApplyPeers([]PeerConfig{serverPeer}); err != nil {
			t.Fatal(err)
		}
		after, err := devs[0].Peers()
		if err != nil || len(after) != 1 || after[0].Endpoint != before[0].Endpoint || !after[0].LastHandshake.Equal(before[0].LastHandshake) || after[0].RxBytes < before[0].RxBytes {
			t.Fatalf("updating unchanged peer lost live session: before=%+v after=%+v err=%v", before, after, err)
		}
		send()
	}
	serverPeer.Keepalive = time.Second
	if err := devs[0].ApplyPeers([]PeerConfig{serverPeer}); err != nil {
		t.Fatal(err)
	}
	serverPeer.AllowedIPs, serverPeer.Keepalive = nil, 0
	if err := devs[0].ApplyPeers([]PeerConfig{serverPeer}); err != nil {
		t.Fatal(err)
	}
	raw, err := devs[0].dev.IpcGet()
	if err != nil || strings.Contains(raw, "allowed_ip=") || !strings.Contains(raw, "persistent_keepalive_interval=0\n") {
		t.Fatal("demotion must clear allowed IPs and keepalive", err)
	}
	if err := devs[0].ApplyPeers(nil); err != nil {
		t.Fatal(err)
	}
	left, err := devs[0].Peers()
	if err != nil || len(left) != 0 {
		t.Fatalf("removed peer still installed: %+v, %v", left, err)
	}
}

func TestParseUAPIPeers(t *testing.T) {
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	pub1, pub2 := k1.PublicKey(), k2.PublicKey()
	raw := "private_key=" + hex.EncodeToString(k1[:]) + "\n" +
		"listen_port=51820\n" +
		"public_key=" + hex.EncodeToString(pub1[:]) + "\n" +
		"endpoint=203.0.113.7:51820\n" +
		"last_handshake_time_sec=1700000000\n" +
		"last_handshake_time_nsec=500\n" +
		"rx_bytes=123\n" +
		"tx_bytes=456\n" +
		"public_key=" + hex.EncodeToString(pub2[:]) + "\n" +
		"rx_bytes=0\n"

	peers, err := parseUAPIPeers(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 {
		t.Fatalf("got %d peers, want 2", len(peers))
	}
	p := peers[0]
	if p.PublicKey != k1.PublicKey() || p.Endpoint != "203.0.113.7:51820" ||
		p.RxBytes != 123 || p.TxBytes != 456 || p.LastHandshake.Unix() != 1700000000 {
		t.Fatalf("peer 0: %+v", p)
	}
	if peers[1].PublicKey != k2.PublicKey() || peers[1].Endpoint != "" || !peers[1].LastHandshake.IsZero() {
		t.Fatalf("peer 1: %+v", peers[1])
	}
}

func newTestDarwinDevice(t *testing.T) *darwinDevice {
	t.Helper()
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	binds := bindtest.NewChannelBinds()
	tun := tuntest.NewChannelTUN()
	d := &darwinDevice{
		dev:     device.NewDevice(tun.TUN(), binds[0], device.NewLogger(device.LogLevelSilent, "")),
		applied: map[wgtypes.Key]appliedPeer{},
	}
	t.Cleanup(d.dev.Close)
	if err := d.dev.IpcSet("private_key=" + hex.EncodeToString(priv[:]) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := d.dev.Up(); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDarwinApplyPeersSkipsUnchangedAndPreservesRoamedEndpoint(t *testing.T) {
	d := newTestDarwinDevice(t)
	k, _ := wgtypes.GeneratePrivateKey()
	pub := k.PublicKey()
	peer := PeerConfig{
		PublicKey:  pub,
		Endpoint:   "127.0.0.1:51820",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.87.0.8/32")},
		Keepalive:  25 * time.Second,
	}
	if err := d.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}

	// Simulate WireGuard roaming to a new source port.
	if err := d.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:44444\n", hex.EncodeToString(pub[:]))); err != nil {
		t.Fatal(err)
	}

	ipcCalls := 0
	d.ipcSet = func(s string) error {
		ipcCalls++
		return d.dev.IpcSet(s)
	}

	// Unchanged peer must not invoke IpcSet and must keep the roamed endpoint.
	if err := d.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	if ipcCalls != 0 {
		t.Fatalf("unchanged ApplyPeers invoked IpcSet %d times, want 0", ipcCalls)
	}
	got, err := d.Peers()
	if err != nil || len(got) != 1 || got[0].Endpoint != "127.0.0.1:44444" {
		t.Fatalf("roamed endpoint lost after unchanged apply: %+v, %v", got, err)
	}

	// Updating only AllowedIPs must not overwrite the roamed endpoint.
	peer.AllowedIPs = []netip.Prefix{
		netip.MustParsePrefix("10.10.0.5/24"),
		netip.MustParsePrefix("100.87.0.8/32"),
	}
	if err := d.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	if ipcCalls != 1 {
		t.Fatalf("expected 1 IpcSet call after AllowedIPs change, got %d", ipcCalls)
	}
	got, err = d.Peers()
	if err != nil || len(got) != 1 || got[0].Endpoint != "127.0.0.1:44444" {
		t.Fatalf("roamed endpoint overwritten on AllowedIPs update: %+v, %v", got, err)
	}

	// Reordered/unmasked equivalent AllowedIPs must still be a no-op.
	peer.AllowedIPs = []netip.Prefix{
		netip.MustParsePrefix("100.87.0.8/32"),
		netip.MustParsePrefix("10.10.0.0/24"),
	}
	if err := d.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	if ipcCalls != 1 {
		t.Fatalf("equivalent AllowedIPs invoked IpcSet (%d calls)", ipcCalls)
	}

	// Demotion must immediately clear AllowedIPs and disable keepalive.
	peer.Endpoint = ""
	peer.AllowedIPs = nil
	peer.Keepalive = 0
	if err := d.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	raw, err := d.dev.IpcGet()
	if err != nil || strings.Contains(raw, "allowed_ip=") || !strings.Contains(raw, "persistent_keepalive_interval=0\n") {
		t.Fatalf("demotion did not clear allowed IPs and keepalive: err=%v raw=%q", err, raw)
	}
}

func TestDarwinApplyPeersErrorInvalidatesCache(t *testing.T) {
	d := newTestDarwinDevice(t)
	k, _ := wgtypes.GeneratePrivateKey()
	initial := PeerConfig{
		PublicKey:  k.PublicKey(),
		Endpoint:   "198.51.100.1:51820",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.87.0.8/32")},
		Keepalive:  25 * time.Second,
	}
	if err := d.ApplyPeers([]PeerConfig{initial}); err != nil {
		t.Fatal(err)
	}

	d.ipcSet = func(string) error { return errors.New("uapi write failed") }
	updated := initial
	updated.Keepalive = 10 * time.Second
	if err := d.ApplyPeers([]PeerConfig{updated}); err == nil {
		t.Fatal("expected IpcSet error")
	}

	ipcCalls := 0
	var lastUAPI string
	d.ipcSet = func(s string) error {
		ipcCalls++
		lastUAPI = s
		return d.dev.IpcSet(s)
	}
	// Even re-applying the pre-error config must reconcile in full because the
	// failed IpcSet may have left partial state on the device.
	if err := d.ApplyPeers([]PeerConfig{initial}); err != nil {
		t.Fatal(err)
	}
	if ipcCalls != 1 {
		t.Fatalf("expected full reconcile after error, got %d IpcSet calls", ipcCalls)
	}
	if !strings.Contains(lastUAPI, "replace_allowed_ips=true\n") || !strings.Contains(lastUAPI, "persistent_keepalive_interval=25\n") {
		t.Fatalf("expected full peer config after cache invalidation, got:\n%s", lastUAPI)
	}
}

func BenchmarkApplyPeersUnchanged(b *testing.B) {
	for _, n := range []int{10, 100} {
		b.Run(fmt.Sprintf("peers=%d", n), func(b *testing.B) {
			binds := bindtest.NewChannelBinds()
			priv, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				b.Fatal(err)
			}
			tun := tuntest.NewChannelTUN()
			dev := &darwinDevice{dev: device.NewDevice(tun.TUN(), binds[0], device.NewLogger(device.LogLevelSilent, ""))}
			if err := dev.dev.IpcSet("private_key=" + hex.EncodeToString(priv[:]) + "\n"); err != nil {
				dev.dev.Close()
				b.Fatal(err)
			}
			if err := dev.dev.Up(); err != nil {
				dev.dev.Close()
				b.Fatal(err)
			}
			peers := make([]PeerConfig, n)
			for i := range n {
				k, err := wgtypes.GeneratePrivateKey()
				if err != nil {
					dev.dev.Close()
					b.Fatal(err)
				}
				peers[i] = PeerConfig{
					PublicKey:  k.PublicKey(),
					Endpoint:   fmt.Sprintf("198.51.100.%d:51820", (i%250)+1),
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("100.87.%d.%d/32", i/250, (i%250)+1))},
					Keepalive:  25 * time.Second,
				}
			}
			if err := dev.ApplyPeers(peers); err != nil {
				dev.dev.Close()
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := dev.ApplyPeers(peers); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			dev.dev.Close()
		})
	}
}
