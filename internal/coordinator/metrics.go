package coordinator

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/kaidstor/home-kai/internal/kktun"
)

// onlineWindow is the single definition of "online" (metrics and the `online`
// field in NodeInfo, which the web UI consumes): agents touch the coordinator
// at least every ~70s (long-poll cycle), so two missed cycles means the node
// is gone.
const onlineWindow = 150 * time.Second

// handleMetrics serves a hand-rolled Prometheus exposition (admin bearer
// auth) — a scrape target for the zabbix/prometheus already on the VPS
// without pulling in a client library.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	s.metrics(w, false)
}

func (s *Server) LocalMetrics() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		s.metrics(w, true)
	})
	return mux
}

func (s *Server) metrics(w http.ResponseWriter, collect bool) {
	nodes, err := s.store.Nodes()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	statics, err := s.store.StaticPeers()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	pubs, err := s.store.Publishes()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	policies, err := s.store.Policies()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	version, err := s.store.NetmapVersion()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	lockPub, lockActive, err := s.lockState()
	if err != nil {
		s.errInternal(w, err)
		return
	}

	online, pending := 0, 0
	now := time.Now()
	for _, n := range nodes {
		if now.Sub(n.LastSeen) < onlineWindow {
			online++
		}
		if !n.Approved {
			pending++
		}
	}
	s.sessMu.Lock()
	sessions := 0
	for _, exp := range s.sessions {
		if now.Before(exp) {
			sessions++
		}
	}
	s.sessMu.Unlock()

	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	var b strings.Builder
	metric := func(name, help string, value any) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, value)
	}
	metric("kai_nodes_total", "Enrolled agent nodes.", len(nodes))
	metric("kai_nodes_online", "Nodes seen within the last 150s.", online)
	metric("kai_nodes_pending_approval", "Nodes awaiting admin approval.", pending)
	metric("kai_policies_total", "ACL policies configured.", len(policies))
	metric("kai_static_peers_total", "Static peers (WireGuard-app devices).", len(statics))
	metric("kai_publishes_total", "Public TCP forwards on the hub.", len(pubs))
	metric("kai_netmap_version", "Current netmap version.", version)
	metric("kai_admin_sessions_active", "Live web UI sessions.", sessions)
	metric("kai_lock_enabled", "Network lock key uploaded.", b2i(lockPub != ""))
	metric("kai_lock_active", "Network lock enforced.", b2i(lockActive))
	if g := s.gateway; g != nil {
		g.mu.Lock()
		depth := 0
		for _, session := range g.peers {
			depth = max(depth, len(session.queue))
		}
		peak, drops, sessions := max(depth, g.peak), g.drops, len(g.peers)
		if collect {
			g.peak = depth
		}
		traffic := make(map[netip.Addr]*ipTraffic, len(g.traffic))
		for ip, counters := range g.traffic {
			traffic[ip] = counters
		}
		g.mu.Unlock()
		metric("kai_kktun_sessions", "Connected KKTun devices.", sessions)
		metric("kai_kktun_queue_capacity", "Packet slots per device.", kktun.QueueCapacity)
		metric("kai_kktun_queue_depth", "Longest outbound queue in packets.", depth)
		metric("kai_kktun_queue_peak", "Highest queue depth since the last local collection.", peak)
		fmt.Fprintf(&b, "# TYPE kai_kktun_queue_drops_total counter\nkai_kktun_queue_drops_total %d\n", drops)
		for _, name := range []string{"queue_offered", "queue_drops", "tx_packets", "tx_batches", "write_errors"} {
			fmt.Fprintf(&b, "# TYPE kai_kktun_peer_%s_total counter\n", name)
		}
		for _, n := range nodes {
			if !n.IsKKTun() {
				continue
			}
			ip, err := netip.ParseAddr(n.OverlayIP)
			if err != nil {
				continue
			}
			c := traffic[ip]
			if c == nil || c.nodeID != n.ID {
				c = &ipTraffic{}
			}
			labels := fmt.Sprintf("device=%q,ip=%q", n.Name, n.OverlayIP)
			fmt.Fprintf(&b, "kai_peer_rx_bytes_total{transport=\"kktun\",%s} %d\n", labels, c.rx.Load())
			fmt.Fprintf(&b, "kai_peer_tx_bytes_total{transport=\"kktun\",%s} %d\n", labels, c.tx.Load())
			fmt.Fprintf(&b, "kai_kktun_peer_queue_offered_total{%s} %d\n", labels, c.offered.Load())
			fmt.Fprintf(&b, "kai_kktun_peer_queue_drops_total{%s} %d\n", labels, c.drops.Load())
			fmt.Fprintf(&b, "kai_kktun_peer_tx_packets_total{%s} %d\n", labels, c.packets.Load())
			fmt.Fprintf(&b, "kai_kktun_peer_tx_batches_total{%s} %d\n", labels, c.batches.Load())
			fmt.Fprintf(&b, "kai_kktun_peer_write_errors_total{%s} %d\n", labels, c.writeErrors.Load())
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
