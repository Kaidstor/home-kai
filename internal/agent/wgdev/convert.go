package wgdev

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const resolveEndpointTimeout = 5 * time.Second

type appliedPeer struct {
	endpoint   netip.AddrPort
	allowedIPs []netip.Prefix
	keepalive  time.Duration
}

// ResolveEndpoint parses a literal "ip:port" without DNS, or resolves a
// "host:port" using ctx (bounded to resolveEndpointTimeout if ctx has no deadline).
func ResolveEndpoint(ctx context.Context, endpoint string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(endpoint); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", endpoint, err)
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, resolveEndpointTimeout)
		defer cancel()
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		p, perr := net.DefaultResolver.LookupPort(ctx, "udp", portStr)
		if perr != nil || p < 0 || p > 65535 {
			if perr == nil {
				perr = fmt.Errorf("port out of range: %d", p)
			}
			return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", endpoint, perr)
		}
		port = uint64(p)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = fmt.Errorf("no addresses for %q", host)
		}
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", endpoint, err)
	}
	return netip.AddrPortFrom(pickEndpointAddr(addrs), uint16(port)), nil
}

func pickEndpointAddr(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if u := a.Unmap(); u.Is4() {
			return u
		}
	}
	return addrs[0].Unmap()
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

func normalizeAllowedIPs(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Prefix, len(in))
	for i, p := range in {
		out[i] = p.Masked()
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

func allowedIPsMatchNormalized(prev, raw []netip.Prefix) bool {
	if len(prev) != len(raw) {
		return false
	}
	for i, p := range raw {
		if prev[i] != p.Masked() {
			return false
		}
	}
	return true
}

func prefixesToIPNets(in []netip.Prefix) []net.IPNet {
	if len(in) == 0 {
		return nil
	}
	out := make([]net.IPNet, len(in))
	for i, pfx := range in {
		out[i] = net.IPNet{
			IP:   pfx.Addr().AsSlice(),
			Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen()),
		}
	}
	return out
}

// diffWGPeerConfigs computes minimal peer updates against live device state
// (current) and last applied intent (applied). Unchanged peers are omitted;
// changed peers carry only modified fields so roaming and live routes stay intact.
func diffWGPeerConfigs(peers []PeerConfig, current []PeerStatus, applied map[wgtypes.Key]appliedPeer) ([]wgtypes.PeerConfig, map[wgtypes.Key]appliedPeer, error) {
	present := make(map[wgtypes.Key]struct{}, len(current))
	for _, p := range current {
		present[p.PublicKey] = struct{}{}
	}

	var out []wgtypes.PeerConfig
	next := make(map[wgtypes.Key]appliedPeer, len(peers))
	for _, p := range peers {
		var ep netip.AddrPort
		if p.Endpoint != "" {
			var err error
			ep, err = ResolveEndpoint(context.Background(), p.Endpoint)
			if err != nil {
				return nil, nil, err
			}
		}
		ka := max(p.Keepalive.Truncate(time.Second), 0)

		_, inCurrent := present[p.PublicKey]
		prev, inApplied := applied[p.PublicKey]
		if !inCurrent || !inApplied {
			allowed := normalizeAllowedIPs(p.AllowedIPs)
			next[p.PublicKey] = appliedPeer{
				endpoint:   ep,
				allowedIPs: allowed,
				keepalive:  ka,
			}
			pc := wgtypes.PeerConfig{
				PublicKey:                   p.PublicKey,
				PersistentKeepaliveInterval: &ka,
				ReplaceAllowedIPs:           true,
				AllowedIPs:                  prefixesToIPNets(allowed),
			}
			if ep.IsValid() {
				pc.Endpoint = net.UDPAddrFromAddrPort(ep)
			}
			out = append(out, pc)
			continue
		}

		var allowed []netip.Prefix
		allowedChanged := false
		if allowedIPsMatchNormalized(prev.allowedIPs, p.AllowedIPs) {
			allowed = prev.allowedIPs
		} else {
			allowed = normalizeAllowedIPs(p.AllowedIPs)
			allowedChanged = !slices.Equal(allowed, prev.allowedIPs)
		}
		want := appliedPeer{
			endpoint:   ep,
			allowedIPs: allowed,
			keepalive:  ka,
		}
		next[p.PublicKey] = want

		epChanged := want.endpoint != prev.endpoint
		kaChanged := want.keepalive != prev.keepalive
		if !epChanged && !allowedChanged && !kaChanged {
			continue
		}

		pc := wgtypes.PeerConfig{PublicKey: p.PublicKey}
		if epChanged && ep.IsValid() {
			pc.Endpoint = net.UDPAddrFromAddrPort(ep)
		}
		if allowedChanged {
			pc.ReplaceAllowedIPs = true
			pc.AllowedIPs = prefixesToIPNets(allowed)
		}
		if kaChanged {
			pc.PersistentKeepaliveInterval = &ka
		}
		if pc.Endpoint != nil || pc.ReplaceAllowedIPs || pc.PersistentKeepaliveInterval != nil {
			out = append(out, pc)
		}
	}

	for _, p := range current {
		if _, ok := next[p.PublicKey]; !ok {
			out = append(out, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	return out, next, nil
}

func toPeerStatuses(peers []wgtypes.Peer) []PeerStatus {
	out := make([]PeerStatus, 0, len(peers))
	for _, p := range peers {
		st := PeerStatus{
			PublicKey:     p.PublicKey,
			LastHandshake: p.LastHandshakeTime,
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
		}
		if p.Endpoint != nil {
			st.Endpoint = p.Endpoint.String()
		}
		out = append(out, st)
	}
	return out
}
