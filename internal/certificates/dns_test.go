package certificates

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func dnsTestServer(t *testing.T, ready *atomic.Bool, calls *atomic.Int32) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		calls.Add(1)
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.Authoritative = true
		if ready.Load() {
			reply.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 600}, Txt: []string{"challenge"}}}
		} else {
			reply.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = conn.Close() })
	return conn.LocalAddr().String()
}

func TestPropagationWaitsForEveryAuthoritativeServer(t *testing.T) {
	var ready, lagging, recursiveReady atomic.Bool
	ready.Store(true)
	recursiveReady.Store(true)
	var firstCalls, laggingCalls, recursiveCalls atomic.Int32
	first := dnsTestServer(t, &ready, &firstCalls)
	second := dnsTestServer(t, &lagging, &laggingCalls)
	recursive := dnsTestServer(t, &recursiveReady, &recursiveCalls)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := waitTXTServers(ctx, "node.example.com", "challenge", []string{first, second}, []string{recursive}); err == nil {
		t.Fatal("accepted challenge while one authoritative server returns NXDOMAIN")
	}
	if firstCalls.Load() == 0 || laggingCalls.Load() == 0 {
		t.Fatal("did not check every authoritative server")
	}
	if recursiveCalls.Load() != 0 {
		t.Fatal("primed recursive NXDOMAIN cache before authoritative propagation")
	}
	lagging.Store(true)
	success, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := waitTXTServers(success, "node.example.com", "challenge", []string{first, second}, []string{recursive}); err != nil {
		t.Fatal(err)
	}
	if recursiveCalls.Load() == 0 {
		t.Fatal("public resolvers were not checked after propagation")
	}
}
