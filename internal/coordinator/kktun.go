package coordinator

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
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
	pool      netip.Prefix
	forbidden [4]netip.Addr
	pin       string
	tun       io.ReadWriter
	mu        sync.RWMutex
	peers     map[netip.Addr]*ipSession
	bufPool   sync.Pool
	failed    chan struct{}
}
type ipSession struct {
	queue chan *[]byte
	stop  chan struct{}
}

func newIPGateway(overlay, pool netip.Prefix, pin string, tun io.ReadWriter) *ipGateway {
	return &ipGateway{
		pool: pool,
		forbidden: [4]netip.Addr{
			overlay.Masked().Addr(),
			broadcastAddr(overlay),
			pool.Masked().Addr(),
			broadcastAddr(pool),
		},
		pin:    pin,
		tun:    tun,
		failed: make(chan struct{}),
		peers:  make(map[netip.Addr]*ipSession),
	}
}

func (g *ipGateway) getBuf(n int) *[]byte {
	if v := g.bufPool.Get(); v != nil {
		bp := v.(*[]byte)
		if cap(*bp) >= n {
			*bp = (*bp)[:n]
			return bp
		}
	}
	b := make([]byte, n, max(n, 2048))
	return &b
}

func (g *ipGateway) putBuf(bp *[]byte) {
	if bp != nil {
		g.bufPool.Put(bp)
	}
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
	s.gateway = newIPGateway(s.cfg.OverlayCIDR, pool, pin, dev)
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

func (s *Server) ipModeAllowedSnapshot(snap *netmapSnapshot) bool {
	select {
	case <-s.gateway.failed:
		return false
	default:
	}
	if snap.lockActive != (s.gateway.pin != "") || (snap.lockActive && snap.lockPub != s.gateway.pin) {
		return false
	}
	return !snap.anyPolicyEnabled
}

func (s *Server) ipAccessSnapshot(n store.Node, snap *netmapSnapshot) bool {
	if !n.Approved || !n.IsKKTun() || !s.ipModeAllowedSnapshot(snap) {
		return false
	}
	if s.gateway.pin == "" {
		return true
	}
	pub, err := base64.StdEncoding.DecodeString(s.gateway.pin)
	sig, e := base64.StdEncoding.DecodeString(n.LockSig)
	return err == nil && e == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, api.LockMessage(n.WGPubKey, n.OverlayIP), sig)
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
		g.mu.RLock()
		peer := g.peers[dst]
		g.mu.RUnlock()
		if peer == nil || len(peer.queue) == cap(peer.queue) {
			continue
		}
		bp := g.getBuf(n)
		copy(*bp, buf[:n])
		select {
		case peer.queue <- bp:
		default:
			g.putBuf(bp)
		}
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
	session := &ipSession{queue: make(chan *[]byte, 128), stop: make(chan struct{})}
	g.mu.Lock()
	if old := g.peers[ip]; old != nil {
		close(old.stop)
	}
	g.peers[ip] = session
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.peers[ip] == session {
			delete(g.peers, ip)
		}
		g.mu.Unlock()
		for {
			select {
			case bp := <-session.queue:
				g.putBuf(bp)
			default:
				return
			}
		}
	}()
	w.Header().Set(kktun.Header, "1")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	done := make(chan struct{})
	defer r.Body.Close()
	go func() {
		defer close(done)
		_ = kktun.Receive(r.Body, s.cfg.MTU, func(p []byte) error {
			src, dst, ok := kktun.Addresses(p)
			if !ok || src != ip {
				return fmt.Errorf("invalid KKTun IP packet")
			}
			if !s.allowedIP(dst) || ip == dst {
				return nil
			}
			select {
			case <-session.stop:
				return io.EOF
			case <-r.Context().Done():
				return io.EOF
			default:
			}
			_, err := g.tun.Write(p)
			return err
		})
	}()
	checkWake := func() bool {
		wake = s.wakeChan()
		snap, err := s.getNetmapSnapshot()
		if err != nil {
			return false
		}
		fresh, ok := snap.nodeByID[node.ID]
		return ok && fresh.WGPubKey == current.WGPubKey && fresh.OverlayIP == node.OverlayIP && s.ipAccessSnapshot(fresh, snap)
	}
	batchLimit := kktunBatchMaxBytes - (s.cfg.MTU + 2)
	batch := make([]byte, 0, max(kktunBatchMaxBytes, s.cfg.MTU+2))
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
		case bp := <-session.queue:
			batch = batch[:0]
			if src, _, ok := kktun.Addresses(*bp); ok && s.allowedIP(src) {
				batch = kktun.AppendFrame(batch, *bp)
			}
			g.putBuf(bp)
		drain:
			for count := 1; count < kktunBatchMaxPackets && len(batch) <= batchLimit; count++ {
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
				case next := <-session.queue:
					if src, _, ok := kktun.Addresses(*next); ok && s.allowedIP(src) {
						batch = kktun.AppendFrame(batch, *next)
					}
					g.putBuf(next)
				default:
					break drain
				}
			}
			if len(batch) == 0 {
				continue
			}
			// Re-check control signals before writing so a saturated queue cannot
			// delay session replacement or node revocation across select choices.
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
			if _, err := w.Write(batch); err != nil || rc.Flush() != nil {
				return
			}
			if rc.SetWriteDeadline(time.Time{}) != nil {
				return
			}
		}
	}
}

func (s *Server) allowedIP(ip netip.Addr) bool {
	if !s.cfg.OverlayCIDR.Contains(ip) {
		return false
	}
	g := s.gateway
	if !g.forbidden[0].IsValid() {
		// Fallback for tests that build ipGateway literals without EnableKKTun.
		for _, p := range [2]netip.Prefix{s.cfg.OverlayCIDR, g.pool} {
			if ip == p.Masked().Addr() || ip == broadcastAddr(p) {
				return false
			}
		}
		return true
	}
	return ip != g.forbidden[0] && ip != g.forbidden[1] && ip != g.forbidden[2] && ip != g.forbidden[3]
}
