package coordinator

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
	"github.com/kaidstor/home-kai/internal/kktun"
)

const (
	kktunBatchMaxBytes   = 32 * 1024
	kktunBatchMaxPackets = 32
)

type ipGateway struct {
	pool    netip.Prefix
	pin     string
	tun     io.ReadWriter
	mu      sync.Mutex
	peers   map[netip.Addr]*ipSession
	traffic map[netip.Addr]*ipTraffic
	peak    int
	drops   uint64
	failed  chan struct{}
}
type ipTraffic struct {
	nodeID           string
	rx, tx           atomic.Uint64
	offered, drops   atomic.Uint64
	packets, batches atomic.Uint64
	writeErrors      atomic.Uint64
}
type ipSession struct {
	queue   chan []byte
	stop    chan struct{}
	traffic *ipTraffic
}

func (s *Server) EnableKKTun(pool netip.Prefix, pin string) error {
	if !pool.IsValid() || !pool.Addr().Is4() || pool != pool.Masked() || pool.Bits() < 20 || pool.Bits() > 29 || !s.cfg.OverlayCIDR.Contains(pool.Addr()) || pool.Bits() <= s.cfg.OverlayCIDR.Bits() || pool.Contains(HubIP(s.cfg.OverlayCIDR)) || s.cfg.MTU < 576 || s.cfg.MTU > 9000 {
		return fmt.Errorf("invalid KKTun pool or MTU")
	}
	nodes, err := s.store.Nodes()
	if err != nil {
		return err
	}
	for _, n := range nodes {
		addr, err := netip.ParseAddr(n.OverlayIP)
		if err != nil || n.IsKKTun() != pool.Contains(addr) || addr == HubIP(pool) {
			return fmt.Errorf("KKTun pool conflicts with node %s", n.Name)
		}
	}
	statics, err := s.store.StaticPeers()
	if err != nil {
		return err
	}
	for _, p := range statics {
		addr, err := netip.ParseAddr(p.OverlayIP)
		if err != nil || pool.Contains(addr) {
			return fmt.Errorf("KKTun pool conflicts with peer %s", p.Name)
		}
	}
	dev, err := kktun.OpenGateway(pool, s.cfg.MTU)
	if err != nil {
		return err
	}
	s.gateway = &ipGateway{pool: pool, pin: pin, tun: dev, failed: make(chan struct{}), peers: make(map[netip.Addr]*ipSession)}
	go func() {
		defer dev.Close()
		defer close(s.gateway.failed)
		if err := s.gateway.route(s.cfg.MTU); err != nil {
			s.log.Error("KKTun interface stopped", "err", err)
		}
	}()
	return nil
}

// The Linux hub's existing ACL hooks cover kai0 only. Refuse forwarding
// while an enabled policy would require filtering on the second interface.
func (s *Server) ipModeAllowed() bool {
	select {
	case <-s.gateway.failed:
		return false
	default:
	}
	pub, active, err := s.lockState()
	if err != nil || active != (s.gateway.pin != "") || active && pub != s.gateway.pin {
		return false
	}
	policies, err := s.store.Policies()
	if err != nil {
		return false
	}
	for _, p := range policies {
		if p.Enabled {
			return false
		}
	}
	return true
}

func (s *Server) ipAccess(n store.Node) bool {
	if !n.Approved || !n.IsKKTun() || !s.ipModeAllowed() {
		return false
	}
	if s.gateway.pin == "" {
		return true
	}
	pub, err := base64.StdEncoding.DecodeString(s.gateway.pin)
	sig, e := base64.StdEncoding.DecodeString(n.LockSig)
	return err == nil && e == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, api.LockMessage(n.WGPubKey, n.OverlayIP), sig)
}

func (g *ipGateway) route(mtu int) error {
	buf := make([]byte, mtu+1)
	for {
		n, err := g.tun.Read(buf)
		if err != nil {
			return err
		}
		_, dst, ok := kktun.Addresses(buf[:n])
		if !ok || n > mtu {
			continue
		}
		g.mu.Lock()
		if peer := g.peers[dst]; peer != nil {
			peer.traffic.offered.Add(1)
			select {
			case peer.queue <- kktun.Frame(buf[:n]):
				g.peak = max(g.peak, len(peer.queue))
			default:
				g.peak = cap(peer.queue)
				g.drops++
				peer.traffic.drops.Add(1)
			}
		}
		g.mu.Unlock()
	}
}

func (s *Server) handleIP(w http.ResponseWriter, r *http.Request, node store.Node) {
	g := s.gateway
	if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 1 || r.Header.Get(kktun.Header) != "1" {
		writeErr(w, 403, "KKTun IP requires HTTP/2 and client TLS identity")
		return
	}
	key, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	ip, err := netip.ParseAddr(node.OverlayIP)
	wake := s.wakeChan()
	current, e := s.store.NodeByID(node.ID)
	if !ok || err != nil || e != nil || !g.pool.Contains(ip) || current.OverlayIP != node.OverlayIP || current.WGPubKey != "kktun:"+base64.StdEncoding.EncodeToString(key) || !s.ipAccess(current) {
		writeErr(w, 403, "KKTun IP not authorized")
		return
	}
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Time{}) != nil || rc.SetWriteDeadline(time.Time{}) != nil {
		writeErr(w, 500, "stream deadlines unsupported")
		return
	}
	session := &ipSession{queue: make(chan []byte, kktun.QueueCapacity), stop: make(chan struct{})}
	g.mu.Lock()
	if g.traffic == nil {
		g.traffic = make(map[netip.Addr]*ipTraffic)
	}
	traffic := g.traffic[ip]
	if traffic == nil || traffic.nodeID != node.ID {
		traffic = &ipTraffic{nodeID: node.ID}
		g.traffic[ip] = traffic
	}
	if old := g.peers[ip]; old != nil {
		close(old.stop)
	}
	session.traffic = traffic
	g.peers[ip] = session
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.peers[ip] == session {
			delete(g.peers, ip)
		}
		g.mu.Unlock()
	}()
	w.Header().Set(kktun.Header, "1")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	done := make(chan struct{})
	allowedIP := ipFilter(s.cfg.OverlayCIDR, g.pool)
	defer r.Body.Close()
	go func() {
		defer close(done)
		_ = kktun.Receive(r.Body, s.cfg.MTU, func(p []byte) error {
			src, dst, ok := kktun.Addresses(p)
			if !ok || src != ip {
				return fmt.Errorf("invalid KKTun IP packet")
			}
			if !allowedIP(dst) || ip == dst {
				return nil
			}
			select {
			case <-session.stop:
				return io.EOF
			case <-r.Context().Done():
				return io.EOF
			default:
			}
			n, err := g.tun.Write(p)
			traffic.rx.Add(uint64(n))
			return err
		})
	}()
	checkWake := func() bool {
		wake = s.wakeChan()
		fresh, err := s.store.NodeByID(node.ID)
		return err == nil && fresh.WGPubKey == current.WGPubKey && fresh.OverlayIP == node.OverlayIP && s.ipAccess(fresh)
	}
	batch := make([]byte, 0, kktunBatchMaxBytes)
	for {
		select {
		case <-done:
			return
		case <-g.failed:
			return
		case <-session.stop:
			return
		case <-r.Context().Done():
			return
		case <-wake:
			if !checkWake() {
				return
			}
		case pkt := <-session.queue:
			payload, count := session.batch(batch, pkt, s.cfg.MTU, allowedIP)
			if count == 0 {
				continue
			}
			// A full queue can win the outer select even after revocation.
			select {
			case <-done:
				return
			case <-g.failed:
				return
			case <-session.stop:
				return
			case <-r.Context().Done():
				return
			case <-wake:
				if !checkWake() {
					return
				}
			default:
			}
			if rc.SetWriteDeadline(time.Now().Add(20*time.Second)) != nil {
				return
			}
			if n, err := w.Write(payload); err != nil || n != len(payload) || rc.Flush() != nil {
				traffic.writeErrors.Add(1)
				return
			}
			traffic.tx.Add(uint64(len(payload) - 2*count))
			traffic.packets.Add(uint64(count))
			traffic.batches.Add(1)
			if rc.SetWriteDeadline(time.Time{}) != nil {
				return
			}
		}
	}
}

func (s *ipSession) batch(dst, pkt []byte, mtu int, allowed func(netip.Addr) bool) ([]byte, int) {
	dst = dst[:0]
	count := 0
	for seen := 1; ; seen++ {
		if src, _, ok := kktun.Addresses(pkt[2:]); ok && allowed(src) {
			dst = append(dst, pkt...)
			count++
		}
		if seen == kktunBatchMaxPackets || len(dst)+mtu+2 > kktunBatchMaxBytes {
			return dst, count
		}
		select {
		case pkt = <-s.queue:
		default:
			return dst, count
		}
	}
}

func ipv4Number(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

func ipFilter(overlay, pool netip.Prefix) func(netip.Addr) bool {
	first, last := ipv4Number(overlay.Masked().Addr()), ipv4Number(broadcastAddr(overlay))
	start, end := ipv4Number(pool.Masked().Addr()), ipv4Number(broadcastAddr(pool))
	return func(ip netip.Addr) bool {
		if !ip.Is4() {
			return false
		}
		n := ipv4Number(ip)
		return first < n && n < last && n != start && n != end
	}
}
