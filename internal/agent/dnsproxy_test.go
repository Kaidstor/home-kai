package agent

import (
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/kaidstor/home-kai/internal/api"
)

// fakeDNSWriter captures the response instead of writing to a socket.
type fakeDNSWriter struct {
	dns.ResponseWriter
	msg  *dns.Msg
	addr net.Addr
}

func (w *fakeDNSWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *fakeDNSWriter) RemoteAddr() net.Addr {
	if w.addr != nil {
		return w.addr
	}
	return &net.UDPAddr{IP: net.IPv4(100, 87, 0, 9), Port: 53000}
}

func query(p *dnsProxy, name string, qtype uint16) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	w := &fakeDNSWriter{}
	p.handle(w, req)
	return w.msg
}

func startTestUpstream(tb testing.TB, proto string, handler dns.HandlerFunc) string {
	tb.Helper()
	ready := make(chan struct{})
	var srv *dns.Server
	var addr string
	switch proto {
	case "udp":
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			tb.Fatalf("listen udp: %v", err)
		}
		addr = pc.LocalAddr().String()
		srv = &dns.Server{
			PacketConn:        pc,
			Handler:           handler,
			NotifyStartedFunc: func() { close(ready) },
		}
	case "tcp":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tb.Fatalf("listen tcp: %v", err)
		}
		addr = ln.Addr().String()
		srv = &dns.Server{
			Listener:          ln,
			Handler:           handler,
			NotifyStartedFunc: func() { close(ready) },
		}
	default:
		tb.Fatalf("unsupported proto: %s", proto)
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	tb.Cleanup(func() { _ = srv.Shutdown() })
	return addr
}

type fakeClock struct {
	mu  sync.Mutex
	cur time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{cur: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.cur = c.cur.Add(d)
	c.mu.Unlock()
}

func newTestProxy(upstreams []string, clk *fakeClock) *dnsProxy {
	p := newDNSProxy(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.upstreams = upstreams
	if clk != nil {
		p.now = clk.Now
	}
	return p
}

func TestDNSProxyKaiZone(t *testing.T) {
	p := newDNSProxy(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.setHosts([]api.HostEntry{
		{Name: "nas.kai", IP: "100.87.0.3"},
		{Name: "bad-ip.kai", IP: "not-an-ip"},
	})

	// Known name, A query → authoritative answer (case-insensitive).
	resp := query(p, "NAS.kai", dns.TypeA)
	if resp == nil || !resp.Authoritative || len(resp.Answer) != 1 {
		t.Fatalf("nas.kai: %+v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "100.87.0.3" {
		t.Fatalf("nas.kai answer: %+v", resp.Answer[0])
	}

	// Known name, AAAA → NOERROR with no answers (v4-only overlay).
	resp = query(p, "nas.kai", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("AAAA: %+v", resp)
	}

	// Unknown *.kai name → NXDOMAIN, never forwarded upstream.
	resp = query(p, "ghost.kai", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("ghost.kai: %+v", resp)
	}

	// Unparseable IP entries are skipped, not served.
	resp = query(p, "bad-ip.kai", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("bad-ip.kai: %+v", resp)
	}
}

func TestDNSProxyCacheHitAndTTL(t *testing.T) {
	var hits atomic.Int32
	up := startTestUpstream(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "target.example.com.",
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: "target.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(93, 184, 216, 34),
			},
		}
		m.Ns = []dns.RR{
			&dns.NS{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 120},
				Ns:  "ns1.example.com.",
			},
		}
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		m.Extra = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: "ns1.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 90},
				A:   net.IPv4(198, 51, 100, 1),
			},
			opt,
		}
		_ = w.WriteMsg(m)
	})

	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	p := newTestProxy([]string{up}, clk)

	req1 := new(dns.Msg)
	req1.SetQuestion("Example.COM.", dns.TypeA)
	req1.Id = 101
	req1.SetEdns0(1232, false)
	w1 := &fakeDNSWriter{}
	p.handle(w1, req1)
	if w1.msg == nil || w1.msg.Id != 101 {
		t.Fatalf("first response: %+v", w1.msg)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// Advance clock by 25s: cache hit must restore caller's Id and case and decrement all non-OPT TTLs.
	clk.Advance(25 * time.Second)
	req2 := new(dns.Msg)
	req2.SetQuestion("ExAmPlE.cOm.", dns.TypeA)
	req2.Id = 202
	req2.SetEdns0(1232, false)
	w2 := &fakeDNSWriter{}
	p.handle(w2, req2)

	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (1 upstream call), got %d", hits.Load())
	}
	got := w2.msg
	if got == nil {
		t.Fatal("nil cached response")
	}
	if got.Id != 202 {
		t.Fatalf("Id = %d, want 202", got.Id)
	}
	if got.Question[0].Name != "ExAmPlE.cOm." {
		t.Fatalf("Question name = %q, want %q", got.Question[0].Name, "ExAmPlE.cOm.")
	}
	if got.Answer[0].Header().Ttl != 35 || got.Answer[1].Header().Ttl != 275 {
		t.Fatalf("Answer TTLs = [%d, %d], want [35, 275]", got.Answer[0].Header().Ttl, got.Answer[1].Header().Ttl)
	}
	if got.Ns[0].Header().Ttl != 95 {
		t.Fatalf("Ns TTL = %d, want 95", got.Ns[0].Header().Ttl)
	}
	if got.Extra[0].Header().Ttl != 65 {
		t.Fatalf("Extra A TTL = %d, want 65", got.Extra[0].Header().Ttl)
	}
	if opt, ok := got.Extra[1].(*dns.OPT); !ok || opt.Hdr.Ttl != 0 {
		t.Fatalf("Extra OPT mutated: %+v", got.Extra[1])
	}

	// Mutating the returned message must not corrupt the cached copy.
	got.Answer[0].Header().Ttl = 9999

	// At 59s elapsed, minimum remaining TTL is 1s and still served from cache.
	clk.Advance(34 * time.Second)
	req3 := new(dns.Msg)
	req3.SetQuestion("example.com.", dns.TypeA)
	req3.Id = 303
	req3.SetEdns0(1232, false)
	w3 := &fakeDNSWriter{}
	p.handle(w3, req3)
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit at 59s, got %d upstream calls", hits.Load())
	}
	if w3.msg.Answer[0].Header().Ttl != 1 {
		t.Fatalf("TTL at 59s = %d, want 1", w3.msg.Answer[0].Header().Ttl)
	}
}

func TestDNSProxyCacheExpiration(t *testing.T) {
	var hits atomic.Int32
	up := startTestUpstream(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		switch strings.ToLower(r.Question[0].Name) {
		case "short-extra.example.":
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.IPv4(198, 51, 100, 2),
				},
			}
			m.Extra = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: "glue.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 20},
					A:   net.IPv4(198, 51, 100, 3),
				},
			}
		case "huge-ttl.example.":
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 7200},
					A:   net.IPv4(198, 51, 100, 4),
				},
			}
		default:
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(198, 51, 100, 1),
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	p := newTestProxy([]string{up}, clk)

	// 1. Regular Answer TTL expiry at exact boundary (60s).
	_ = query(p, "ttl.example", dns.TypeA)
	clk.Advance(60 * time.Second)
	resp := query(p, "ttl.example", dns.TypeA)
	if hits.Load() != 2 || resp.Answer[0].Header().Ttl != 60 {
		t.Fatalf("after 60s expiry: hits=%d ttl=%d, want hits=2 ttl=60", hits.Load(), resp.Answer[0].Header().Ttl)
	}

	// 2. Extra RR expiring earlier than Answer turns into a cache miss.
	hits.Store(0)
	_ = query(p, "short-extra.example", dns.TypeA)
	clk.Advance(20 * time.Second)
	resp = query(p, "short-extra.example", dns.TypeA)
	if hits.Load() != 2 || resp.Extra[0].Header().Ttl != 20 {
		t.Fatalf("after Extra expiry: hits=%d extraTTL=%d, want hits=2 extraTTL=20", hits.Load(), resp.Extra[0].Header().Ttl)
	}

	// 3. Very large upstream TTL is capped at dnsProxyMaxCacheTTL (1h).
	hits.Store(0)
	_ = query(p, "huge-ttl.example", dns.TypeA)
	clk.Advance(dnsProxyMaxCacheTTL)
	_ = query(p, "huge-ttl.example", dns.TypeA)
	if hits.Load() != 2 {
		t.Fatalf("after dnsProxyMaxCacheTTL: hits=%d, want 2", hits.Load())
	}
}

func TestDNSProxySingleflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const waiters = 7
		var hits atomic.Int32
		firstEntered := make(chan struct{})
		release := make(chan struct{})

		clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
		p := newTestProxy(nil, clk)
		p.exchange = func(r *dns.Msg, _ string) *dns.Msg {
			if hits.Add(1) == 1 {
				close(firstEntered)
				<-release
			}
			m := new(dns.Msg)
			m.SetReply(r)
			// TTL=0 prevents caching so any uncoalesced caller would force hits > 1.
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: "coalesce.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
					A:   net.IPv4(203, 0, 113, 10),
				},
			}
			return m
		}

		type result struct {
			wantID   uint16
			wantName string
			msg      *dns.Msg
		}
		results := make([]result, waiters+1)
		var wg sync.WaitGroup

		send := func(idx int, id uint16, name string) {
			defer wg.Done()
			req := new(dns.Msg)
			req.SetQuestion(name, dns.TypeA)
			req.Id = id
			w := &fakeDNSWriter{}
			p.handle(w, req)
			results[idx] = result{wantID: id, wantName: name, msg: w.msg}
		}

		wg.Add(1)
		go send(0, 1000, "coalesce.example.")
		<-firstEntered

		for i := range waiters {
			wg.Add(1)
			name := "CoAlEsCe.example."
			if i%2 == 1 {
				name = "COALESCE.EXAMPLE."
			}
			go send(i+1, uint16(1001+i), name)
		}

		// Wait until every waiter is durably blocked inside singleflight.Group.Do.
		synctest.Wait()
		close(release)
		wg.Wait()

		if got := hits.Load(); got != 1 {
			t.Fatalf("upstream hits = %d, want 1", got)
		}
		for i, res := range results {
			if res.msg == nil {
				t.Fatalf("caller %d got nil response", i)
			}
			if res.msg.Id != res.wantID {
				t.Fatalf("caller %d Id = %d, want %d", i, res.msg.Id, res.wantID)
			}
			if res.msg.Question[0].Name != res.wantName {
				t.Fatalf("caller %d Question = %q, want %q", i, res.msg.Question[0].Name, res.wantName)
			}
			if len(res.msg.Answer) != 1 {
				t.Fatalf("caller %d answers = %d, want 1", i, len(res.msg.Answer))
			}
		}
	})
}

func TestDNSProxyCacheEDNSIsolation(t *testing.T) {
	var hits atomic.Int32
	up := startTestUpstream(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		name := strings.ToLower(r.Question[0].Name)
		switch name {
		case "formerr-no-opt.example.":
			m.Rcode = dns.RcodeFormatError
			_ = w.WriteMsg(m)
			return
		case "edge512.example.":
			if opt := r.IsEdns0(); opt != nil && opt.UDPSize() <= 512 {
				m.Truncated = true
			} else {
				// ~506 bytes uncompressed without OPT (<=512), ~517 bytes with 11-byte OPT (>512).
				m.Answer = []dns.RR{
					&dns.TXT{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
						Txt: []string{strings.Repeat("x", 220), strings.Repeat("y", 220)},
					},
				}
			}
		default:
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.IPv4(203, 0, 113, 20),
				},
			}
			m.Extra = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: "glue.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.IPv4(203, 0, 113, 21),
				},
			}
		}
		if r.IsEdns0() != nil {
			opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			opt.SetUDPSize(4096)
			opt.Option = append(opt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "757073747265616d"})
			m.Extra = append(m.Extra, opt)
		}
		_ = w.WriteMsg(m)
	})

	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	p := newTestProxy([]string{up}, clk)

	send := func(req *dns.Msg) *dns.Msg {
		w := &fakeDNSWriter{}
		p.handle(w, req)
		return w.msg
	}

	// 1. EDNS0 populates cache; plain-DNS hit must NOT receive upstream OPT, while EDNS0 gets clean OPT.
	edns1 := new(dns.Msg)
	edns1.SetQuestion("edns-first.example.", dns.TypeA)
	edns1.SetEdns0(4096, false)
	respEDNS1 := send(edns1)
	if opt := respEDNS1.IsEdns0(); opt == nil || opt.Version() != 0 || opt.Do() || len(opt.Option) != 0 || opt.UDPSize() != dnsProxyMaxEDNSUDPSize {
		t.Fatalf("EDNS0 response OPT = %+v, want clean OPT with UDPSize=%d", opt, dnsProxyMaxEDNSUDPSize)
	}

	plainHit := send(func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("edns-first.example.", dns.TypeA)
		return m
	}())
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit for plain client, hits=%d", hits.Load())
	}
	if plainHit.IsEdns0() != nil {
		t.Fatalf("plain-DNS client received OPT from EDNS0 cache entry: %+v", plainHit.Extra)
	}
	if len(plainHit.Extra) != 1 {
		t.Fatalf("expected glue record preserved in Extra, got %+v", plainHit.Extra)
	}

	// 2. Plain-DNS populates cache; EDNS0 hit MUST receive a clean OPT record.
	hits.Store(0)
	plainFirst := send(func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("plain-first.example.", dns.TypeA)
		return m
	}())
	if plainFirst.IsEdns0() != nil {
		t.Fatalf("plain-DNS first response had unexpected OPT: %+v", plainFirst.Extra)
	}
	ednsHit := send(func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("plain-first.example.", dns.TypeA)
		m.SetEdns0(1232, false)
		return m
	}())
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit for EDNS0 client, hits=%d", hits.Load())
	}
	if opt := ednsHit.IsEdns0(); opt == nil || opt.Version() != 0 || opt.Do() || len(opt.Option) != 0 || opt.UDPSize() != 1232 {
		t.Fatalf("EDNS0 hit OPT = %+v, want clean OPT with UDPSize=1232", opt)
	}

	// 3. Final size check must include OPT: fits 512B plain client, overflows 512B EDNS0 client (+11B OPT).
	hits.Store(0)
	edgeWarm := new(dns.Msg)
	edgeWarm.SetQuestion("edge512.example.", dns.TypeTXT)
	edgeWarm.SetEdns0(1232, false)
	warmResp := send(edgeWarm)
	if hits.Load() != 1 || len(warmResp.Answer) != 1 {
		t.Fatalf("edge512 warm failed: hits=%d resp=%+v", hits.Load(), warmResp)
	}
	// Plain client (no OPT): wire length <= 512 -> served from cache.
	edgePlain := new(dns.Msg)
	edgePlain.SetQuestion("edge512.example.", dns.TypeTXT)
	edgePlainResp := send(edgePlain)
	if hits.Load() != 1 || edgePlainResp.Len() > 512 || edgePlainResp.IsEdns0() != nil {
		t.Fatalf("edge512 plain hit: hits=%d len=%d opt=%v", hits.Load(), edgePlainResp.Len(), edgePlainResp.IsEdns0())
	}
	// EDNS0 client with UDPSize=512: cached payload + 11B OPT > 512 -> must bypass cache to upstream.
	edgeEDNS512 := new(dns.Msg)
	edgeEDNS512.SetQuestion("edge512.example.", dns.TypeTXT)
	edgeEDNS512.SetEdns0(512, false)
	edgeEDNS512Resp := send(edgeEDNS512)
	if hits.Load() != 2 || !edgeEDNS512Resp.Truncated || edgeEDNS512Resp.IsEdns0() == nil {
		t.Fatalf("edge512 EDNS(512): hits=%d tc=%v opt=%v, want hits=2 tc=true opt!=nil",
			hits.Load(), edgeEDNS512Resp.Truncated, edgeEDNS512Resp.IsEdns0())
	}

	// 4. Fresh upstream response without OPT (e.g. FORMERR) must NOT have OPT synthesized.
	formerrReq := new(dns.Msg)
	formerrReq.SetQuestion("formerr-no-opt.example.", dns.TypeA)
	formerrReq.SetEdns0(1232, false)
	formerrResp := send(formerrReq)
	if formerrResp == nil || formerrResp.Rcode != dns.RcodeFormatError || formerrResp.IsEdns0() != nil {
		t.Fatalf("FORMERR without OPT got rcode=%d opt=%v, want FORMERR with opt=nil",
			formerrResp.Rcode, formerrResp.IsEdns0())
	}
}

func TestDNSProxySingleflightUDPSizeIsolation(t *testing.T) {
	plainEntered := make(chan struct{})
	releasePlain := make(chan struct{})

	up := startTestUpstream(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.IsEdns0() == nil {
			close(plainEntered)
			<-releasePlain
			m.Truncated = true
		} else {
			m.Answer = []dns.RR{
				&dns.TXT{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
					Txt: []string{strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 100)},
				},
			}
			m.SetEdns0(4096, false)
		}
		_ = w.WriteMsg(m)
	})

	p := newTestProxy([]string{up}, newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)))

	var plainResp *dns.Msg
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := new(dns.Msg)
		req.SetQuestion("big-race.example.", dns.TypeTXT)
		req.Id = 512
		w := &fakeDNSWriter{}
		p.handle(w, req)
		plainResp = w.msg
	}()
	<-plainEntered

	// While plain 512B request is still blocked in upstream, EDNS0 4096B request must complete
	// independently with the full answer rather than coalescing and getting a false TC=1.
	ednsReq := new(dns.Msg)
	ednsReq.SetQuestion("big-race.example.", dns.TypeTXT)
	ednsReq.Id = 4096
	ednsReq.SetEdns0(4096, false)
	ednsW := &fakeDNSWriter{}
	p.handle(ednsW, ednsReq)

	if ednsW.msg == nil || ednsW.msg.Truncated || len(ednsW.msg.Answer) != 1 || ednsW.msg.IsEdns0() == nil {
		close(releasePlain)
		wg.Wait()
		t.Fatalf("EDNS0 4096B response while plain 512B in flight: %+v", ednsW.msg)
	}

	close(releasePlain)
	wg.Wait()

	if plainResp == nil || !plainResp.Truncated || plainResp.IsEdns0() != nil {
		t.Fatalf("plain 512B response = %+v, want Truncated=true without OPT", plainResp)
	}

	// TCP must also separate EDNS0 and plain-DNS in singleflight so extended RCODE (BADVERS)
	// on an EDNS0 flight never leaks to a concurrent plain-DNS TCP caller.
	tcpEDNSEntered := make(chan struct{})
	releaseTCPEDNS := make(chan struct{})
	tcpUp := startTestUpstream(t, "tcp", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.IsEdns0() != nil {
			close(tcpEDNSEntered)
			<-releaseTCPEDNS
			m.Rcode = dns.RcodeBadVers
			m.SetEdns0(1232, false)
		} else {
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.IPv4(203, 0, 113, 30),
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	pTCP := newTestProxy([]string{tcpUp}, newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)))
	tcpAddr := &net.TCPAddr{IP: net.IPv4(100, 87, 0, 9), Port: 53000}

	var tcpEDNSResp *dns.Msg
	var tcpWG sync.WaitGroup
	tcpWG.Add(1)
	go func() {
		defer tcpWG.Done()
		req := new(dns.Msg)
		req.SetQuestion("tcp-edns.example.", dns.TypeA)
		req.SetEdns0(1232, false)
		w := &fakeDNSWriter{addr: tcpAddr}
		pTCP.handle(w, req)
		tcpEDNSResp = w.msg
	}()
	<-tcpEDNSEntered

	// Plain TCP query completes independently while EDNS0 TCP query is blocked in upstream.
	plainTCPReq := new(dns.Msg)
	plainTCPReq.SetQuestion("tcp-edns.example.", dns.TypeA)
	plainTCPW := &fakeDNSWriter{addr: tcpAddr}
	pTCP.handle(plainTCPW, plainTCPReq)
	if plainTCPW.msg == nil || plainTCPW.msg.Rcode != dns.RcodeSuccess || plainTCPW.msg.IsEdns0() != nil {
		close(releaseTCPEDNS)
		tcpWG.Wait()
		t.Fatalf("plain TCP response while EDNS0 TCP in flight: %+v", plainTCPW.msg)
	}

	close(releaseTCPEDNS)
	tcpWG.Wait()
	if tcpEDNSResp == nil || tcpEDNSResp.Rcode != dns.RcodeBadVers || tcpEDNSResp.IsEdns0() == nil {
		t.Fatalf("EDNS0 TCP response = %+v, want BADVERS with OPT", tcpEDNSResp)
	}
}

func TestDNSProxyCacheBypass(t *testing.T) {
	var udpHits, tcpHits atomic.Int32
	handler := func(counter *atomic.Int32) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			counter.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			name := strings.ToLower(r.Question[0].Name)
			switch name {
			case "nx.example.":
				m.Rcode = dns.RcodeNameError
			case "tc.example.":
				m.Truncated = true
				m.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
						A:   net.IPv4(203, 0, 113, 2),
					},
				}
			case "zero.example.":
				m.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
						A:   net.IPv4(203, 0, 113, 3),
					},
				}
			case "big.example.":
				if r.IsEdns0() == nil {
					m.Truncated = true
				} else {
					// Exceeds 512-byte classic UDP payload, fits in 4096-byte EDNS UDP and TCP.
					m.Answer = []dns.RR{
						&dns.TXT{
							Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120},
							Txt: []string{strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 100)},
						},
					}
				}
			default:
				m.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
						A:   net.IPv4(203, 0, 113, 1),
					},
				}
			}
			_ = w.WriteMsg(m)
		}
	}

	udpUp := startTestUpstream(t, "udp", handler(&udpHits))
	tcpUp := startTestUpstream(t, "tcp", handler(&tcpHits))
	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	p := newTestProxy([]string{udpUp}, clk)
	p.setHosts([]api.HostEntry{{Name: "nas.kai", IP: "100.87.0.3"}})

	send := func(req *dns.Msg) *dns.Msg {
		w := &fakeDNSWriter{}
		p.handle(w, req)
		return w.msg
	}

	// *.kai never hits upstream and never enters cache.
	_ = query(p, "nas.kai", dns.TypeA)
	if udpHits.Load() != 0 || p.cache.len() != 0 {
		t.Fatalf("*.kai touched upstream/cache: hits=%d cache=%d", udpHits.Load(), p.cache.len())
	}

	// Each of these requests/responses must bypass the cache on both calls.
	bypassCases := []struct {
		name  string
		build func() *dns.Msg
	}{
		{
			name: "DO=1",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("do.example.", dns.TypeA)
				m.SetEdns0(1232, true)
				return m
			},
		},
		{
			name: "CD=1",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("cd.example.", dns.TypeA)
				m.CheckingDisabled = true
				return m
			},
		},
		{
			name: "AD=1",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("ad.example.", dns.TypeA)
				m.AuthenticatedData = true
				return m
			},
		},
		{
			name: "ECS option",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("ecs.example.", dns.TypeA)
				m.SetEdns0(1232, false)
				m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_SUBNET{
					Code:          dns.EDNS0SUBNET,
					Family:        1,
					SourceNetmask: 24,
					Address:       net.IPv4(192, 0, 2, 0),
				})
				return m
			},
		},
		{
			name: "TypeANY",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("any.example.", dns.TypeANY)
				return m
			},
		},
		{
			name: "NXDOMAIN",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("nx.example.", dns.TypeA)
				return m
			},
		},
		{
			name: "Truncated",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("tc.example.", dns.TypeA)
				return m
			},
		},
		{
			name: "TTL=0",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("zero.example.", dns.TypeA)
				return m
			},
		},
		{
			name: "RD=0",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("nord.example.", dns.TypeA)
				m.RecursionDesired = false
				return m
			},
		},
		{
			name: "non-OPT in Extra",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("extra.example.", dns.TypeA)
				m.Extra = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "extra.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.IPv4(192, 0, 2, 1),
					},
				}
				return m
			},
		},
		{
			name: "non-empty Ns",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("nsreq.example.", dns.TypeA)
				m.Ns = []dns.RR{
					&dns.NS{
						Hdr: dns.RR_Header{Name: "nsreq.example.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
						Ns:  "ns1.example.",
					},
				}
				return m
			},
		},
		{
			name: "duplicate OPT",
			build: func() *dns.Msg {
				m := new(dns.Msg)
				m.SetQuestion("dupopt.example.", dns.TypeA)
				m.SetEdns0(1232, false)
				m.Extra = append(m.Extra, &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}})
				return m
			},
		},
	}

	for _, tc := range bypassCases {
		udpHits.Store(0)
		_ = send(tc.build())
		_ = send(tc.build())
		if udpHits.Load() != 2 {
			t.Errorf("%s: upstream hits = %d, want 2", tc.name, udpHits.Load())
		}
	}

	respMsg := new(dns.Msg)
	respMsg.SetQuestion("respflag.example.", dns.TypeA)
	respMsg.Response = true
	if isCacheableRequest(respMsg) {
		t.Fatal("request with Response=true must not be cacheable")
	}
	ansReq := new(dns.Msg)
	ansReq.SetQuestion("ansreq.example.", dns.TypeA)
	ansReq.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "ansreq.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 2),
		},
	}
	if isCacheableRequest(ansReq) {
		t.Fatal("request with non-empty Answer must not be cacheable")
	}

	// Protocol separation: TCP-cached entry must not be served to a UDP query.
	pProto := newTestProxy([]string{tcpUp}, clk)
	tcpReq := new(dns.Msg)
	tcpReq.SetQuestion("proto.example.", dns.TypeA)
	tcpW := &fakeDNSWriter{addr: &net.TCPAddr{IP: net.IPv4(100, 87, 0, 9), Port: 53000}}
	pProto.handle(tcpW, tcpReq)
	if tcpHits.Load() != 1 {
		t.Fatalf("tcp hits = %d, want 1", tcpHits.Load())
	}
	// Same proxy, now queried over UDP against udpUp: must miss TCP entry and hit UDP upstream.
	udpHits.Store(0)
	pProto.upstreams = []string{udpUp}
	_ = query(pProto, "proto.example", dns.TypeA)
	if udpHits.Load() != 1 {
		t.Fatalf("udp query reused tcp cache entry: udpHits=%d, want 1", udpHits.Load())
	}

	// Oversized EDNS UDP cached response (>512B) must not be served to a plain 512B UDP client.
	udpHits.Store(0)
	ednsReq := new(dns.Msg)
	ednsReq.SetQuestion("big.example.", dns.TypeTXT)
	ednsReq.SetEdns0(4096, false)
	_ = send(ednsReq)
	if udpHits.Load() != 1 {
		t.Fatalf("big.example EDNS hits = %d, want 1", udpHits.Load())
	}
	plainReq := new(dns.Msg)
	plainReq.SetQuestion("big.example.", dns.TypeTXT)
	plainResp := send(plainReq)
	if udpHits.Load() != 2 || plainResp == nil || !plainResp.Truncated {
		t.Fatalf("plain 512B UDP client: hits=%d resp=%+v, want hits=2 truncated=true", udpHits.Load(), plainResp)
	}
	// Cached EDNS entry must remain intact for another EDNS client.
	ednsReq2 := new(dns.Msg)
	ednsReq2.SetQuestion("big.example.", dns.TypeTXT)
	ednsReq2.SetEdns0(4096, false)
	ednsResp2 := send(ednsReq2)
	if udpHits.Load() != 2 || ednsResp2 == nil || len(ednsResp2.Answer) != 1 {
		t.Fatalf("second EDNS client did not reuse cached entry: hits=%d resp=%+v", udpHits.Load(), ednsResp2)
	}
}

func TestDNSProxyCacheEviction(t *testing.T) {
	var hits atomic.Int32
	up := startTestUpstream(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		ttl := uint32(300)
		name := strings.ToLower(r.Question[0].Name)
		if name == "short.example." {
			ttl = 10
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IPv4(203, 0, 113, 50),
			},
		}
		if name == "short-extra.example." {
			m.Extra = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: "glue.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10},
					A:   net.IPv4(203, 0, 113, 51),
				},
			}
		}
		_ = w.WriteMsg(m)
	})

	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	p := newTestProxy([]string{up}, clk)
	p.cache = newDNSProxyCache(4)

	// Fill cache to capacity (4 entries).
	for _, name := range []string{"a.example", "b.example", "c.example", "d.example"} {
		_ = query(p, name, dns.TypeA)
	}
	if p.cache.len() != 4 {
		t.Fatalf("cache len = %d, want 4", p.cache.len())
	}

	// Touch a.example so b.example becomes LRU; inserting e.example must evict b.example.
	_ = query(p, "a.example", dns.TypeA)
	_ = query(p, "e.example", dns.TypeA)
	if p.cache.len() != 4 {
		t.Fatalf("cache len after overflow = %d, want 4", p.cache.len())
	}

	hits.Store(0)
	_ = query(p, "a.example", dns.TypeA)
	if hits.Load() != 0 {
		t.Fatalf("MRU entry a.example was evicted (hits=%d)", hits.Load())
	}
	_ = query(p, "b.example", dns.TypeA)
	if hits.Load() != 1 {
		t.Fatalf("LRU entry b.example was not evicted (hits=%d)", hits.Load())
	}

	// Expired entries are swept before evicting live entries on overflow.
	p.cache = newDNSProxyCache(3)
	_ = query(p, "short.example", dns.TypeA)
	_ = query(p, "live1.example", dns.TypeA)
	_ = query(p, "live2.example", dns.TypeA)
	// Make short.example MRU, then let it expire.
	_ = query(p, "short.example", dns.TypeA)
	clk.Advance(15 * time.Second)
	_ = query(p, "live3.example", dns.TypeA)
	if p.cache.len() != 3 {
		t.Fatalf("cache len after expired sweep = %d, want 3", p.cache.len())
	}
	hits.Store(0)
	for _, name := range []string{"live1.example", "live2.example", "live3.example"} {
		_ = query(p, name, dns.TypeA)
	}
	if hits.Load() != 0 {
		t.Fatalf("live entries evicted despite expired entry present (hits=%d)", hits.Load())
	}

	// Entry expired via shorter Extra RR TTL (despite long Answer TTL) must also be evicted before live LRU entries.
	p.cache = newDNSProxyCache(3)
	_ = query(p, "short-extra.example", dns.TypeA)
	_ = query(p, "live4.example", dns.TypeA)
	_ = query(p, "live5.example", dns.TypeA)
	_ = query(p, "short-extra.example", dns.TypeA) // make MRU
	clk.Advance(15 * time.Second)
	_ = query(p, "live6.example", dns.TypeA)
	if p.cache.len() != 3 {
		t.Fatalf("cache len after Extra-expired sweep = %d, want 3", p.cache.len())
	}
	hits.Store(0)
	for _, name := range []string{"live4.example", "live5.example", "live6.example"} {
		_ = query(p, name, dns.TypeA)
	}
	if hits.Load() != 0 {
		t.Fatalf("live entries evicted despite Extra-expired entry present (hits=%d)", hits.Load())
	}
}

func BenchmarkDNSProxyCacheHit(b *testing.B) {
	up := startTestUpstream(b, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		ttl := uint32(300)
		if strings.ToLower(r.Question[0].Name) == "miss.example." {
			ttl = 0
		}
		m.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IPv4(93, 184, 216, 34),
			},
		}
		_ = w.WriteMsg(m)
	})

	p := newTestProxy([]string{up}, nil)

	b.Run("cache_hit", func(b *testing.B) {
		req := new(dns.Msg)
		req.SetQuestion("hit.example.", dns.TypeA)
		w := &fakeDNSWriter{}
		p.handle(w, req) // warm up cache

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.Id = uint16(i)
			p.handle(w, req)
		}
	})

	b.Run("udp_upstream_miss", func(b *testing.B) {
		req := new(dns.Msg)
		req.SetQuestion("miss.example.", dns.TypeA)
		w := &fakeDNSWriter{}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.Id = uint16(i)
			p.handle(w, req)
		}
	})
}
