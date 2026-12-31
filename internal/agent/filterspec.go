package agent

// Pure builders of the iptables rule bodies for the ACL chains. Kept free of
// build tags so the compilation from netmap rules to iptables arguments is
// unit-testable on every platform, even though only the Linux agent applies
// the result.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kaidstor/home-kai/internal/api"
)

// protoPortArgs expands one protocol/ports pair into iptables matcher
// suffixes. Multiport takes a comma list of at most 15 ports — larger sets
// are chunked into several rules. An unknown protocol yields no matcher at
// all: the chain's DROP tail then applies.
func protoPortArgs(protocol string, ports []string) [][]string {
	switch protocol {
	case "", "any":
		return [][]string{nil}
	case "icmp":
		return [][]string{{"-p", "icmp"}}
	case "tcp", "udp":
		if len(ports) == 0 {
			return [][]string{{"-p", protocol}}
		}
		var out [][]string
		for chunk := range slices.Chunk(ports, 15) {
			out = append(out, []string{"-p", protocol, "-m", "multiport", "--dports", strings.Join(chunk, ",")})
		}
		return out
	default:
		return nil
	}
}

// filterChainSpecs are the rule bodies (`iptables -A <chain> ...` arguments)
// of the inbound ACL chain: established flows pass, then the compiled
// allow-rules, then everything else is dropped.
func filterChainSpecs(rules []api.FilterRule) [][]string {
	specs := [][]string{{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}}
	for _, rule := range rules {
		for _, src := range rule.SrcCIDRs {
			for _, pp := range protoPortArgs(rule.Protocol, rule.Ports) {
				spec := append([]string{"-s", src}, pp...)
				specs = append(specs, append(spec, "-j", "ACCEPT"))
			}
		}
	}
	return append(specs, []string{"-j", "DROP"})
}

// forwardChainSpecs are the rule bodies of the forward ACL chain — traffic
// this node forwards for other devices (hub relay, subnet router), matched on
// both source and destination.
func forwardChainSpecs(rules []api.ForwardRule) [][]string {
	specs := [][]string{{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}}
	for _, rule := range rules {
		for _, src := range rule.SrcCIDRs {
			for _, dst := range rule.DstCIDRs {
				for _, pp := range protoPortArgs(rule.Protocol, rule.Ports) {
					spec := append([]string{"-s", src, "-d", dst}, pp...)
					specs = append(specs, append(spec, "-j", "ACCEPT"))
				}
			}
		}
	}
	return append(specs, []string{"-j", "DROP"})
}

type filterChainRestore struct {
	name  string
	specs [][]string
}

func validChainName(name string) bool {
	if len(name) == 0 || len(name) > 28 || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Strict allowlist: iptables-restore parses stdin as line-oriented tokens with
// shell-like quoting and '#' comments, so whitespace, control bytes, quotes,
// backslashes or '#' in any token could split arguments or inject extra rules.
func validRestoreToken(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	for i := range len(tok) {
		c := tok[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ',' || c == ':' || c == '/') {
			return false
		}
	}
	return true
}

// All :CHAIN headers must precede -F/-A lines (iptables-save grammar required
// by iptables-restore). Explicit -F is mandatory under --noflush because :CHAIN
// creates missing chains without clearing existing rules on iptables-legacy.
func formatFilterRestore(chains []filterChainRestore) (string, error) {
	if len(chains) == 0 {
		return "", errors.New("no filter chains to restore")
	}
	seen := make(map[string]struct{}, len(chains))
	totalRules := 0
	for _, ch := range chains {
		if !validChainName(ch.name) {
			return "", fmt.Errorf("invalid iptables chain name %q", ch.name)
		}
		if _, dup := seen[ch.name]; dup {
			return "", fmt.Errorf("duplicate iptables chain name %q", ch.name)
		}
		seen[ch.name] = struct{}{}
		for _, spec := range ch.specs {
			if len(spec) == 0 {
				return "", fmt.Errorf("chain %s: empty rule spec", ch.name)
			}
			for _, tok := range spec {
				if !validRestoreToken(tok) {
					return "", fmt.Errorf("chain %s: invalid iptables token %q", ch.name, tok)
				}
			}
		}
		totalRules += len(ch.specs)
	}

	var b strings.Builder
	b.Grow(32 + len(chains)*48 + totalRules*96)
	b.WriteString("*filter\n")
	for _, ch := range chains {
		b.WriteByte(':')
		b.WriteString(ch.name)
		b.WriteString(" - [0:0]\n")
	}
	for _, ch := range chains {
		b.WriteString("-F ")
		b.WriteString(ch.name)
		b.WriteByte('\n')
		for _, spec := range ch.specs {
			b.WriteString("-A ")
			b.WriteString(ch.name)
			for _, tok := range spec {
				b.WriteByte(' ')
				b.WriteString(tok)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("COMMIT\n")
	return b.String(), nil
}
