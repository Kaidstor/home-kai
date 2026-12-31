package agent

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/kaidstor/home-kai/internal/api"
)

const (
	dnsProxyMaxCacheEntries = 2048
	dnsProxyMaxCacheTTL     = time.Hour
)

var (
	errUpstreamFailed = errors.New("dns upstream failed")
	errOversizedUDP   = errors.New("cached dns response exceeds client udp size")
)

// dnsProxy is the hub's overlay DNS responder: it answers *.kai names from
// the netmap host list and forwards everything else to public resolvers.
// Static peers (phones, routers) get the hub's overlay IP as their DNS server
// in the generated WireGuard config — that is what makes `ssh nas.kai` work
// on a device that has no managed /etc/hosts block. It listens only on the
// overlay address, so nothing is exposed publicly.
type dnsProxy struct {
	log *slog.Logger

	mu      sync.RWMutex
	records map[string]netip.Addr // "nas.kai." → overlay IP

	upstreams []string
	now       func() time.Time
	cache     *dnsProxyCache
	sf        singleflight.Group
}

// dnsUpstreams answer everything outside .kai, tried in order.
var dnsUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}

func newDNSProxy(log *slog.Logger) *dnsProxy {
	return &dnsProxy{
		log:       log,
		records:   map[string]netip.Addr{},
		upstreams: dnsUpstreams,
		now:       time.Now,
		cache:     newDNSProxyCache(dnsProxyMaxCacheEntries),
	}
}

// setHosts replaces the *.kai record set (called on every netmap apply).
func (p *dnsProxy) setHosts(hosts []api.HostEntry) {
	recs := make(map[string]netip.Addr, len(hosts))
	for _, h := range hosts {
		ip, err := netip.ParseAddr(h.IP)
		if err != nil {
			continue
		}
		recs[strings.ToLower(h.Name)+"."] = ip
	}
	p.mu.Lock()
	p.records = recs
	p.mu.Unlock()
}

// serve runs UDP and TCP listeners on the hub's overlay address until ctx is
// done. Best-effort: a bind failure (port 53 taken) logs and gives up — names
// stop resolving for static peers, the overlay itself keeps working.
func (p *dnsProxy) serve(ctx context.Context, addr netip.Addr) {
	laddr := net.JoinHostPort(addr.String(), "53")
	mux := dns.NewServeMux()
	mux.HandleFunc(".", p.handle)
	servers := []*dns.Server{
		{Addr: laddr, Net: "udp", Handler: mux},
		{Addr: laddr, Net: "tcp", Handler: mux},
	}
	for _, srv := range servers {
		go func() {
			if err := srv.ListenAndServe(); err != nil && ctx.Err() == nil {
				p.log.Error("dns: listener failed — *.kai names unavailable for static peers",
					"addr", laddr, "net", srv.Net, "err", err)
			}
		}()
	}
	p.log.Info("overlay dns responder up", "addr", laddr)
	<-ctx.Done()
	for _, srv := range servers {
		_ = srv.Shutdown()
	}
}

func (p *dnsProxy) handle(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		return
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	if strings.HasSuffix(name, api.HostsSuffix+".") {
		p.answerKai(w, req, q, name)
		return
	}
	p.forward(w, req)
}

// answerKai serves the authoritative overlay zone.
func (p *dnsProxy) answerKai(w dns.ResponseWriter, req *dns.Msg, q dns.Question, name string) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	p.mu.RLock()
	ip, ok := p.records[name]
	p.mu.RUnlock()
	switch {
	case !ok:
		m.Rcode = dns.RcodeNameError
	case q.Qtype == dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   ip.AsSlice(),
		})
	default:
		// Known name, non-A query (AAAA, HTTPS, …): NOERROR with no answers —
		// the overlay is v4-only.
	}
	_ = w.WriteMsg(m)
}

// forward proxies everything outside .kai to the public resolvers.
func (p *dnsProxy) forward(w dns.ResponseWriter, req *dns.Msg) {
	proto := "udp"
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		proto = "tcp"
	}

	if !isCacheableRequest(req) {
		p.writeUpstreamOrServfail(w, req, p.exchangeUpstream(req, proto))
		return
	}

	q := req.Question[0]
	key := dnsProxyCacheKey{
		name:   strings.ToLower(q.Name),
		qtype:  q.Qtype,
		qclass: q.Qclass,
		proto:  proto,
	}
	maxWire := 0
	if proto == "udp" {
		maxWire = maxUDPSize(req)
	}

	if resp, oversized, ok := p.cache.get(key, p.now(), maxWire); ok {
		customizeResponse(resp, req)
		_ = w.WriteMsg(resp)
		return
	} else if oversized {
		p.writeUpstreamOrServfail(w, req, p.exchangeUpstream(req, proto))
		return
	}

	v, err, _ := p.sf.Do(key.sfKey(), func() (any, error) {
		if resp, oversized, ok := p.cache.get(key, p.now(), maxWire); ok {
			return resp, nil
		} else if oversized {
			return nil, errOversizedUDP
		}
		resp := p.exchangeUpstream(req, proto)
		if resp == nil {
			return nil, errUpstreamFailed
		}
		if ttl, ok := cacheableResponseTTL(resp); ok {
			p.cache.set(key, resp, ttl, p.now())
		}
		return resp, nil
	})
	if errors.Is(err, errOversizedUDP) {
		p.writeUpstreamOrServfail(w, req, p.exchangeUpstream(req, proto))
		return
	}
	if err != nil || v == nil {
		p.writeServfail(w, req)
		return
	}

	// Singleflight result is shared across coalesced callers; always copy before mutating.
	out := v.(*dns.Msg).Copy()
	if proto == "udp" && out.Len() > maxWire {
		p.writeUpstreamOrServfail(w, req, p.exchangeUpstream(req, proto))
		return
	}
	customizeResponse(out, req)
	_ = w.WriteMsg(out)
}

func (p *dnsProxy) exchangeUpstream(req *dns.Msg, proto string) *dns.Msg {
	c := &dns.Client{Net: proto, Timeout: 3 * time.Second}
	for _, up := range p.upstreams {
		resp, _, err := c.Exchange(req, up)
		if err != nil {
			continue
		}
		return resp
	}
	return nil
}

func (p *dnsProxy) writeUpstreamOrServfail(w dns.ResponseWriter, req, resp *dns.Msg) {
	if resp != nil {
		_ = w.WriteMsg(resp)
		return
	}
	p.writeServfail(w, req)
}

func (p *dnsProxy) writeServfail(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeServerFailure)
	_ = w.WriteMsg(m)
}

type dnsProxyCacheKey struct {
	name   string
	qtype  uint16
	qclass uint16
	proto  string
}

func (k dnsProxyCacheKey) sfKey() string {
	var b strings.Builder
	b.Grow(len(k.name) + 16)
	b.WriteString(k.proto)
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(k.qtype), 10))
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(k.qclass), 10))
	b.WriteByte('|')
	b.WriteString(k.name)
	return b.String()
}

type dnsProxyCacheEntry struct {
	key       dnsProxyCacheKey
	resp      *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
	wireLen   int
}

type dnsProxyCache struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[dnsProxyCacheKey]*list.Element
	order      *list.List
}

func newDNSProxyCache(maxEntries int) *dnsProxyCache {
	return &dnsProxyCache{
		maxEntries: maxEntries,
		entries:    make(map[dnsProxyCacheKey]*list.Element),
		order:      list.New(),
	}
}

func (c *dnsProxyCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *dnsProxyCache) get(key dnsProxyCacheKey, now time.Time, maxWireLen int) (resp *dns.Msg, oversized bool, ok bool) {
	c.mu.Lock()
	el, found := c.entries[key]
	if !found {
		c.mu.Unlock()
		return nil, false, false
	}
	ent := el.Value.(*dnsProxyCacheEntry)
	if !now.Before(ent.expiresAt) {
		c.order.Remove(el)
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, false, false
	}
	elapsed := now.Sub(ent.storedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	elapsedSec := uint32(elapsed / time.Second)
	if hasExpiredRR(ent.resp, elapsedSec) {
		c.order.Remove(el)
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, false, false
	}
	// Never serve a cached EDNS-sized UDP answer to a client with a smaller UDP buffer.
	if maxWireLen > 0 && ent.wireLen > maxWireLen {
		c.mu.Unlock()
		return nil, true, false
	}
	c.order.MoveToFront(el)
	stored := ent.resp
	c.mu.Unlock()

	out := stored.Copy()
	decrementTTLs(out, elapsedSec)
	return out, false, true
}

func (c *dnsProxyCache) set(key dnsProxyCacheKey, resp *dns.Msg, ttl time.Duration, now time.Time) {
	if c.maxEntries <= 0 || ttl <= 0 {
		return
	}
	stored := resp.Copy()
	ent := &dnsProxyCacheEntry{
		key:       key,
		resp:      stored,
		storedAt:  now,
		expiresAt: now.Add(ttl),
		wireLen:   stored.Len(),
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		el.Value = ent
		c.order.MoveToFront(el)
		return
	}
	if c.order.Len() >= c.maxEntries {
		for el := c.order.Back(); el != nil; {
			prev := el.Prev()
			cur := el.Value.(*dnsProxyCacheEntry)
			if !now.Before(cur.expiresAt) {
				c.order.Remove(el)
				delete(c.entries, cur.key)
			}
			el = prev
		}
		for c.order.Len() >= c.maxEntries {
			oldest := c.order.Back()
			if oldest == nil {
				break
			}
			cur := oldest.Value.(*dnsProxyCacheEntry)
			c.order.Remove(oldest)
			delete(c.entries, cur.key)
		}
	}
	c.entries[key] = c.order.PushFront(ent)
}

func isCacheableRequest(req *dns.Msg) bool {
	if len(req.Question) != 1 || req.Opcode != dns.OpcodeQuery {
		return false
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		return false
	}
	switch q.Qtype {
	case dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR:
		return false
	}
	if req.CheckingDisabled || req.AuthenticatedData {
		return false
	}
	for _, rr := range req.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			if opt.Do() || opt.Version() != 0 || len(opt.Option) > 0 {
				return false
			}
		}
	}
	return true
}

func cacheableResponseTTL(resp *dns.Msg) (time.Duration, bool) {
	if resp == nil || resp.Rcode != dns.RcodeSuccess || resp.Truncated || len(resp.Answer) == 0 {
		return 0, false
	}
	var minTTL uint32
	haveRR := false
	for _, rr := range resp.Answer {
		if _, isOpt := rr.(*dns.OPT); isOpt {
			continue
		}
		ttl := rr.Header().Ttl
		if ttl == 0 {
			return 0, false
		}
		if !haveRR || ttl < minTTL {
			minTTL = ttl
			haveRR = true
		}
	}
	if !haveRR {
		return 0, false
	}
	for _, sec := range [][]dns.RR{resp.Ns, resp.Extra} {
		for _, rr := range sec {
			if _, isOpt := rr.(*dns.OPT); isOpt {
				continue
			}
			if rr.Header().Ttl == 0 {
				return 0, false
			}
		}
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl > dnsProxyMaxCacheTTL {
		ttl = dnsProxyMaxCacheTTL
	}
	return ttl, true
}

func hasExpiredRR(m *dns.Msg, elapsedSec uint32) bool {
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			// OPT Hdr.Ttl encodes EDNS extended RCODE/version/DO flags, not a TTL.
			if _, isOpt := rr.(*dns.OPT); isOpt {
				continue
			}
			if elapsedSec >= rr.Header().Ttl {
				return true
			}
		}
	}
	return false
}

func decrementTTLs(m *dns.Msg, elapsedSec uint32) {
	if elapsedSec == 0 {
		return
	}
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if _, isOpt := rr.(*dns.OPT); isOpt {
				continue
			}
			rr.Header().Ttl -= elapsedSec
		}
	}
}

func customizeResponse(resp, req *dns.Msg) {
	resp.Id = req.Id
	if len(resp.Question) > 0 && len(req.Question) > 0 {
		resp.Question[0].Name = req.Question[0].Name
	}
}

func maxUDPSize(req *dns.Msg) int {
	if opt := req.IsEdns0(); opt != nil && opt.UDPSize() > 512 {
		return int(opt.UDPSize())
	}
	return 512
}
