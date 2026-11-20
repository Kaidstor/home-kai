//go:build linux

package wgdev

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestLinuxApplyPeersPreservesLiveSession(t *testing.T) {
	if os.Getenv("KAI_WG_TEST_NETNS") != "1" {
		t.Skip("requires root in an isolated network namespace")
	}
	self, selfErr := os.Readlink("/proc/self/ns/net")
	initNS, initErr := os.Readlink("/proc/1/ns/net")
	if os.Geteuid() != 0 || selfErr != nil || initErr != nil || self == initNS {
		t.Fatal("refusing to touch WireGuard outside an isolated root network namespace")
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	serverKey, _ := wgtypes.GeneratePrivateKey()
	server, err := platformUp(Config{PrivateKey: serverKey, Address: netip.MustParseAddr("100.87.240.1"), OverlayNet: netip.MustParsePrefix("100.87.240.0/24"), MTU: 1420})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	kernel := server.(*linuxDevice)
	info, err := kernel.wg.Device(linkName)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, _ := wgtypes.GeneratePrivateKey()
	tun := tuntest.NewChannelTUN()
	client := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))
	t.Cleanup(client.Close)
	pub := serverKey.PublicKey()
	if err := client.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=100.87.240.1/32\n", hex.EncodeToString(clientKey[:]), hex.EncodeToString(pub[:]), info.ListenPort)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{PublicKey: clientKey.PublicKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.87.240.2/32")}}
	if err := server.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	send := func() {
		t.Helper()
		packet := tuntest.Ping(netip.MustParseAddr("100.87.240.1"), netip.MustParseAddr("100.87.240.2"))
		// tuntest's in-memory packets have invalid checksums; a real kernel validates both headers.
		setChecksum(packet[:20], 10)
		setChecksum(packet[20:], 2)
		select {
		case tun.Outbound <- packet:
		case <-time.After(2 * time.Second):
			t.Fatal("client did not accept packet")
		}
		select {
		case got := <-tun.Inbound:
			if len(got) < 28 || got[20] != 0 {
				t.Fatal("expected kernel ICMP echo reply")
			}
		case <-time.After(2 * time.Second):
			peers, err := server.Peers()
			t.Fatalf("kernel tunnel stopped delivering packets: peers=%+v err=%v", peers, err)
		}
	}
	send()
	before, err := server.Peers()
	if err != nil || len(before) != 1 || before[0].LastHandshake.IsZero() {
		t.Fatalf("no established kernel session: %+v, %v", before, err)
	}
	extra, _ := wgtypes.GeneratePrivateKey()
	if err := server.ApplyPeers([]PeerConfig{peer, {PublicKey: extra.PublicKey()}}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := server.ApplyPeers([]PeerConfig{peer}); err != nil {
			t.Fatal(err)
		}
		after, err := server.Peers()
		if err != nil || len(after) != 1 || after[0].Endpoint != before[0].Endpoint || !after[0].LastHandshake.Equal(before[0].LastHandshake) || after[0].RxBytes < before[0].RxBytes {
			t.Fatalf("kernel session lost: before=%+v after=%+v err=%v", before, after, err)
		}
		send()
	}
	peer.Keepalive = time.Second
	if err := server.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	peer.AllowedIPs, peer.Keepalive = nil, 0
	if err := server.ApplyPeers([]PeerConfig{peer}); err != nil {
		t.Fatal(err)
	}
	info, err = kernel.wg.Device(linkName)
	if err != nil || len(info.Peers) != 1 || len(info.Peers[0].AllowedIPs) != 0 || info.Peers[0].PersistentKeepaliveInterval != 0 {
		t.Fatal("demotion must clear allowed IPs and keepalive", err)
	}
	if err := server.ApplyPeers(nil); err != nil {
		t.Fatal(err)
	}
	left, err := server.Peers()
	if err != nil || len(left) != 0 {
		t.Fatalf("removed kernel peer still installed: %+v, %v", left, err)
	}
}

func setChecksum(packet []byte, offset int) {
	packet[offset], packet[offset+1] = 0, 0
	var sum uint32
	for i := 0; i < len(packet); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	binary.BigEndian.PutUint16(packet[offset:], ^uint16(sum))
}
