package certificates

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestWaitForEveryAuthoritativeServerBeforeRecursiveLookup(t *testing.T) {
	var laggingReady atomic.Bool
	var recursiveCalls atomic.Int32
	start := func(ready func() bool, count *atomic.Int32) string {
		t.Helper()
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			if count != nil {
				count.Add(1)
			}
			reply := new(dns.Msg)
			reply.SetReply(req)
			reply.Authoritative = true
			if ready() {
				reply.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"expected-value"}}}
			} else {
				reply.Rcode = dns.RcodeNameError
			}
			_ = w.WriteMsg(reply)
		})}
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
		return conn.LocalAddr().String()
	}
	fresh := start(func() bool { return true }, nil)
	lagging := start(laggingReady.Load, nil)
	recursive := start(func() bool { return true }, &recursiveCalls)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err := waitTXTServers(ctx, "_acme-challenge.node.example.com", "expected-value", []string{fresh, lagging}, []string{recursive})
	cancel()
	if err == nil {
		t.Fatal("lagging authoritative server was ignored")
	}
	if recursiveCalls.Load() != 0 {
		t.Fatal("recursive NXDOMAIN cache was primed before all authoritative servers were ready")
	}
	laggingReady.Store(true)
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := waitTXTServers(ctx, "_acme-challenge.node.example.com", "expected-value", []string{fresh, lagging}, []string{recursive}); err != nil {
		t.Fatal(err)
	}
	if recursiveCalls.Load() == 0 {
		t.Fatal("public propagation was not checked")
	}
}
