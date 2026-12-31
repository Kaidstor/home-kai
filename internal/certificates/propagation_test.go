package certificates

import (
	"context"
	"errors"
	"net"
	"slices"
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

func startTestDNSServer(t *testing.T, handler func(req *dns.Msg) (string, bool)) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(req)
		reply.Authoritative = true
		if val, ok := handler(req); ok {
			reply.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{val}}}
		} else {
			reply.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func TestWaitTXTServersAuthoritativeOnceAndBackoff(t *testing.T) {
	var auth2Ready, rec2Ready atomic.Bool
	var auth1Calls, auth2Calls, rec1Calls, rec2Calls atomic.Int32

	auth1 := startTestDNSServer(t, func(*dns.Msg) (string, bool) {
		auth1Calls.Add(1)
		return "expected-value", true
	})
	auth2 := startTestDNSServer(t, func(*dns.Msg) (string, bool) {
		auth2Calls.Add(1)
		return "expected-value", auth2Ready.Load()
	})
	rec1 := startTestDNSServer(t, func(*dns.Msg) (string, bool) {
		rec1Calls.Add(1)
		return "expected-value", true
	})
	rec2 := startTestDNSServer(t, func(*dns.Msg) (string, bool) {
		rec2Calls.Add(1)
		return "expected-value", rec2Ready.Load()
	})

	var delays []time.Duration
	var auth1AfterReady, auth2AfterReady int32
	wait := func(_ context.Context, d time.Duration) error {
		delays = append(delays, d)
		switch len(delays) {
		case 1:
			if rec1Calls.Load() != 0 || rec2Calls.Load() != 0 {
				return errors.New("recursive resolvers queried while authoritative NS lagged")
			}
			auth2Ready.Store(true)
		case 2:
			auth1AfterReady = auth1Calls.Load()
			auth2AfterReady = auth2Calls.Load()
		case 5:
			rec2Ready.Store(true)
		}
		return nil
	}

	if err := waitTXTServersWithWait(context.Background(), "_acme-challenge.node.example.com", "expected-value", []string{auth1, auth2}, []string{rec1, rec2}, wait); err != nil {
		t.Fatal(err)
	}
	wantDelays := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 10 * time.Second, 10 * time.Second}
	if !slices.Equal(delays, wantDelays) {
		t.Fatalf("backoff delays = %v, want %v", delays, wantDelays)
	}
	if auth1Calls.Load() != auth1AfterReady || auth2Calls.Load() != auth2AfterReady {
		t.Fatalf("authoritative NS re-queried after confirmation: auth1 %d->%d, auth2 %d->%d", auth1AfterReady, auth1Calls.Load(), auth2AfterReady, auth2Calls.Load())
	}
	if rec1Calls.Load() < 4 || rec2Calls.Load() < 4 {
		t.Fatalf("expected recursive retries, got rec1=%d rec2=%d", rec1Calls.Load(), rec2Calls.Load())
	}
}

func TestTXTReadyQueriesServersInParallel(t *testing.T) {
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	var count atomic.Int32
	makeRendezvousServer := func() string {
		return startTestDNSServer(t, func(*dns.Msg) (string, bool) {
			arrived <- struct{}{}
			if count.Add(1) == 2 {
				close(release)
			}
			select {
			case <-release:
				return "expected-value", true
			case <-time.After(2 * time.Second):
				return "", false
			}
		})
	}
	s1 := makeRendezvousServer()
	s2 := makeRendezvousServer()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !txtReady(ctx, "_acme-challenge.node.example.com", "expected-value", []string{s1, s2}) {
		t.Fatal("txtReady did not query DNS servers in parallel")
	}
}

func TestResolveNSHostsPrefersIPv4AndFallsBack(t *testing.T) {
	lookupIP := func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "ns1.example.com":
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}, {IP: net.ParseIP("192.0.2.1")}}, nil
		case "ns2.example.com":
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
		case "ns3.example.com":
			return nil, errors.New("lookup failed")
		default:
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::4")}}, nil
		}
	}
	got := resolveNSHosts(context.Background(), lookupIP, []string{"ns1.example.com", "ns2.example.com", "ns3.example.com", "ns4.example.com"})
	want := []string{"192.0.2.1:53", "ns3.example.com:53", "[2001:db8::4]:53"}
	if !slices.Equal(got, want) {
		t.Fatalf("resolveNSHosts = %v, want %v", got, want)
	}
}
