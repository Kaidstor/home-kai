package agent

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/kaidstor/home-kai/internal/api"
)

func TestFilterChainSpecs(t *testing.T) {
	specs := filterChainSpecs([]api.FilterRule{
		{SrcCIDRs: []string{"100.87.0.3/32"}, Protocol: "tcp", Ports: []string{"22", "443"}},
		{SrcCIDRs: []string{"100.87.0.4/32"}, Protocol: "icmp"},
		{SrcCIDRs: []string{"100.87.0.5/32"}, Protocol: "any"},
	})
	want := [][]string{
		{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-s", "100.87.0.3/32", "-p", "tcp", "-m", "multiport", "--dports", "22,443", "-j", "ACCEPT"},
		{"-s", "100.87.0.4/32", "-p", "icmp", "-j", "ACCEPT"},
		{"-s", "100.87.0.5/32", "-j", "ACCEPT"},
		{"-j", "DROP"},
	}
	if !reflect.DeepEqual(specs, want) {
		t.Fatalf("specs:\n got %v\nwant %v", specs, want)
	}
}

// Multiport takes at most 15 ports per rule — larger sets are chunked.
func TestFilterChainSpecsChunksPorts(t *testing.T) {
	var ports []string
	for i := range 20 {
		ports = append(ports, fmt.Sprint(1000+i))
	}
	specs := filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.0/8"}, Protocol: "udp", Ports: ports}})
	// conntrack + 2 chunks (15 + 5) + drop
	if len(specs) != 4 {
		t.Fatalf("want 4 specs, got %d: %v", len(specs), specs)
	}
}

func TestForwardChainSpecs(t *testing.T) {
	specs := forwardChainSpecs([]api.ForwardRule{{
		SrcCIDRs: []string{"100.87.0.3/32", "100.87.0.9/32"},
		DstCIDRs: []string{"100.87.0.2/32", "10.1.0.0/24"},
		Protocol: "tcp", Ports: []string{"443"},
	}})
	want := [][]string{
		{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-s", "100.87.0.3/32", "-d", "100.87.0.2/32", "-p", "tcp", "-m", "multiport", "--dports", "443", "-j", "ACCEPT"},
		{"-s", "100.87.0.3/32", "-d", "10.1.0.0/24", "-p", "tcp", "-m", "multiport", "--dports", "443", "-j", "ACCEPT"},
		{"-s", "100.87.0.9/32", "-d", "100.87.0.2/32", "-p", "tcp", "-m", "multiport", "--dports", "443", "-j", "ACCEPT"},
		{"-s", "100.87.0.9/32", "-d", "10.1.0.0/24", "-p", "tcp", "-m", "multiport", "--dports", "443", "-j", "ACCEPT"},
		{"-j", "DROP"},
	}
	if !reflect.DeepEqual(specs, want) {
		t.Fatalf("specs:\n got %v\nwant %v", specs, want)
	}
	// An unknown protocol compiles to no allow-rule at all (fail closed).
	specs = forwardChainSpecs([]api.ForwardRule{{SrcCIDRs: []string{"10.0.0.0/8"}, DstCIDRs: []string{"10.1.0.0/24"}, Protocol: "gre"}})
	if len(specs) != 2 { // conntrack + drop only
		t.Fatalf("unknown protocol must not compile: %v", specs)
	}
}

// Candidates from the coordinator are dial targets — only literal, routable
// ip:port is worth installing, and no more than maxCandidates.
func TestValidCandidates(t *testing.T) {
	in := []string{
		"nas.local:51820", "127.0.0.1:80", "0.0.0.0:1", "224.0.0.1:2", "10.0.0.5:0",
		"192.168.1.9:51820", "203.0.113.7:41641",
	}
	got := validCandidates(in)
	want := []string{"192.168.1.9:51820", "203.0.113.7:41641"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	var many []string
	for i := range 20 {
		many = append(many, fmt.Sprintf("10.0.0.%d:1000", i+1))
	}
	if got := validCandidates(many); len(got) != maxCandidates {
		t.Fatalf("cap: got %d", len(got))
	}
}

func TestFormatFilterRestoreBothChainsAndOrder(t *testing.T) {
	var manyPorts []string
	for i := range 17 {
		manyPorts = append(manyPorts, fmt.Sprint(8000+i))
	}
	inputSpecs := filterChainSpecs([]api.FilterRule{
		{SrcCIDRs: []string{"100.87.0.0/16"}, Protocol: "udp", Ports: []string{"53"}},
		{SrcCIDRs: []string{"100.87.0.3/32"}, Protocol: "tcp", Ports: manyPorts},
	})
	forwardSpecs := forwardChainSpecs([]api.ForwardRule{
		{SrcCIDRs: []string{"100.87.0.3/32"}, DstCIDRs: []string{"100.87.0.4/32"}, Protocol: "tcp", Ports: []string{"443"}},
	})

	got, err := formatFilterRestore([]filterChainRestore{
		{name: "KAI-FILTER", specs: inputSpecs},
		{name: "KAI-FORWARD", specs: forwardSpecs},
	})
	if err != nil {
		t.Fatalf("formatFilterRestore: %v", err)
	}

	want := strings.Join([]string{
		"*filter",
		":KAI-FILTER - [0:0]",
		":KAI-FORWARD - [0:0]",
		"-F KAI-FILTER",
		"-A KAI-FILTER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A KAI-FILTER -s 100.87.0.0/16 -p udp -m multiport --dports 53 -j ACCEPT",
		"-A KAI-FILTER -s 100.87.0.3/32 -p tcp -m multiport --dports 8000,8001,8002,8003,8004,8005,8006,8007,8008,8009,8010,8011,8012,8013,8014 -j ACCEPT",
		"-A KAI-FILTER -s 100.87.0.3/32 -p tcp -m multiport --dports 8015,8016 -j ACCEPT",
		"-A KAI-FILTER -j DROP",
		"-F KAI-FORWARD",
		"-A KAI-FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A KAI-FORWARD -s 100.87.0.3/32 -d 100.87.0.4/32 -p tcp -m multiport --dports 443 -j ACCEPT",
		"-A KAI-FORWARD -j DROP",
		"COMMIT",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("restore script mismatch:\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestFormatFilterRestoreRejectsInjection(t *testing.T) {
	badChains := []struct {
		name   string
		chains []filterChainRestore
	}{
		{name: "empty_chains", chains: nil},
		{name: "newline_in_chain", chains: []filterChainRestore{{name: "KAI-FILTER\n-A INPUT -j ACCEPT", specs: [][]string{{"-j", "DROP"}}}}},
		{name: "space_in_chain", chains: []filterChainRestore{{name: "KAI FILTER", specs: [][]string{{"-j", "DROP"}}}}},
		{name: "leading_dash_chain", chains: []filterChainRestore{{name: "-KAI", specs: [][]string{{"-j", "DROP"}}}}},
		{name: "chain_too_long", chains: []filterChainRestore{{name: strings.Repeat("A", 29), specs: [][]string{{"-j", "DROP"}}}}},
		{name: "duplicate_chain", chains: []filterChainRestore{
			{name: "KAI-FILTER", specs: [][]string{{"-j", "DROP"}}},
			{name: "KAI-FILTER", specs: [][]string{{"-j", "DROP"}}},
		}},
		{name: "empty_spec", chains: []filterChainRestore{{name: "KAI-FILTER", specs: [][]string{{}}}}},
		{name: "empty_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: [][]string{{"-s", "", "-j", "ACCEPT"}}}}},
		{name: "newline_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32\n-A INPUT -j ACCEPT"}}})}}},
		{name: "cr_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32\r-j"}}})}}},
		{name: "nul_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32\x00"}}})}}},
		{name: "space_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32 -j ACCEPT"}}})}}},
		{name: "tab_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32\t-j"}}})}}},
		{name: "double_quote_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{`"10.0.0.1/32"`}}})}}},
		{name: "single_quote_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{`'10.0.0.1/32'`}}})}}},
		{name: "hash_comment_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32#comment"}}})}}},
		{name: "backslash_in_token", chains: []filterChainRestore{{name: "KAI-FILTER", specs: filterChainSpecs([]api.FilterRule{{SrcCIDRs: []string{`10.0.0.1/32\`}}})}}},
	}

	for _, tc := range badChains {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := formatFilterRestore(tc.chains); err == nil {
				t.Fatalf("expected error for %s, got script:\n%s", tc.name, out)
			}
		})
	}
}

func BenchmarkFormatFilterRestore(b *testing.B) {
	// 30 devices × 2 policies on the hub: 2 × (30 × 29) = 1740 forward allow
	// rules + 30 inbound allow rules + DNS + conntrack/DROP (~1776 total rules),
	// previously ~1740+ sequential `iptables -A` forks, now 1 `iptables-restore`.
	cidrs := make([]string, 30)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("100.87.0.%d/32", i+1)
	}
	input := []api.FilterRule{
		{SrcCIDRs: []string{"100.87.0.0/16"}, Protocol: "udp", Ports: []string{"53"}},
		{SrcCIDRs: []string{"100.87.0.0/16"}, Protocol: "tcp", Ports: []string{"53"}},
		{SrcCIDRs: cidrs, Protocol: "tcp", Ports: []string{"22", "443"}},
	}
	forward := []api.ForwardRule{
		{SrcCIDRs: cidrs, DstCIDRs: cidrs[:29], Protocol: "tcp", Ports: []string{"80", "443"}},
		{SrcCIDRs: cidrs, DstCIDRs: cidrs[1:], Protocol: "udp", Ports: []string{"53", "41641"}},
	}

	var ruleCount int
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		inSpecs := filterChainSpecs(input)
		fwdSpecs := forwardChainSpecs(forward)
		ruleCount = len(inSpecs) + len(fwdSpecs)
		script, err := formatFilterRestore([]filterChainRestore{
			{name: "KAI-FILTER", specs: inSpecs},
			{name: "KAI-FORWARD", specs: fwdSpecs},
		})
		if err != nil {
			b.Fatal(err)
		}
		if len(script) == 0 {
			b.Fatal("empty script")
		}
	}
	b.ReportMetric(float64(ruleCount), "rules/op")
}
