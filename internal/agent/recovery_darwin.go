package agent

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
)

func (a *Agent) startRouteRecovery(ctx context.Context) {
	go func() {
		ticker := time.NewTimer(5 * time.Second)
		defer ticker.Stop()
		first := true
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if hub, ok := a.recoveryHub(); ok {
					check, cancel := context.WithTimeout(ctx, 12*time.Second)
					err := repairRoute(check, hub, a.DirectHub, routeCommand)
					cancel()
					if err != nil && ctx.Err() == nil {
						a.log.Warn("hub route recovery", "error", err)
					} else if err == nil && first {
						a.log.Info("hub route monitor active", "endpoint", hub.Endpoint, "directHub", a.DirectHub)
						first = false
					}
				}
				ticker.Reset(30 * time.Second)
			}
		}
	}()
}

func (a *Agent) recoveryHub() (api.LocalPeer, bool) {
	// Netmap endpoints can be DNS names. Use the actual IP WireGuard is sending to.
	status, err := a.localStatus()
	if err != nil {
		a.log.Warn("reading hub endpoint", "error", err)
		return api.LocalPeer{}, false
	}
	for _, p := range status.Peers {
		if p.Role == api.RoleHub && p.Endpoint != "" {
			return p, true
		}
	}
	return api.LocalPeer{}, false
}

func routeCommand(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var physicalInterface = regexp.MustCompile(`^en[0-9]+$`)
var activeInterfaces = regexp.MustCompile(`(?m)^\s*(en[0-9]+)\s*:`)

type commandRunner func(context.Context, string, ...string) (string, error)

func routeFields(out string) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	return fields
}

func repairRoute(ctx context.Context, hub api.LocalPeer, direct netip.Addr, run commandRunner) error {
	endpoint, err := netip.ParseAddrPort(hub.Endpoint)
	if err != nil || !endpoint.Addr().Is4() {
		return fmt.Errorf("expected IPv4 hub endpoint, got %q", hub.Endpoint)
	}
	overlay, err := netip.ParseAddr(hub.OverlayIP)
	if err != nil || !overlay.Is4() {
		return fmt.Errorf("expected IPv4 hub overlay address, got %q", hub.OverlayIP)
	}
	ping := func() error {
		_, err := run(ctx, "/sbin/ping", "-n", "-c", "2", "-W", "1000", overlay.String())
		return err
	}
	if ping() == nil || ctx.Err() != nil {
		return nil
	}
	ip := endpoint.Addr().String()
	out, err := run(ctx, "/sbin/route", "-n", "get", ip)
	if err != nil {
		return err
	}
	route := routeFields(out)
	iface := route["interface"]
	verb := "change"
	if route["destination"] == ip && strings.Contains(route["flags"], "STATIC") {
		if !physicalInterface.MatchString(iface) {
			return nil
		}
	} else if direct == endpoint.Addr() {
		verb = "add"
	} else {
		return nil
	}
	if direct == endpoint.Addr() {
		out, err = run(ctx, "/usr/sbin/scutil", "--nwi")
		if err != nil {
			return err
		}
		ipv4, _, _ := strings.Cut(out, "IPv6 network")
		for _, match := range activeInterfaces.FindAllStringSubmatch(ipv4, -1) {
			gw, src, ok := physicalGateway(ctx, match[1], run)
			if ok {
				return updateRoute(ctx, run, verb, ip, gw, src, ping)
			}
		}
		return fmt.Errorf("no active physical IPv4 gateway")
	}
	gw, src, ok := physicalGateway(ctx, iface, run)
	if !ok {
		return fmt.Errorf("no IPv4 gateway on %s", iface)
	}
	return updateRoute(ctx, run, verb, ip, gw, src, ping)
}

func physicalGateway(ctx context.Context, iface string, run commandRunner) (string, string, bool) {
	out, err := run(ctx, "/sbin/route", "-n", "get", "-ifscope", iface, "default")
	if err != nil {
		return "", "", false
	}
	def := routeFields(out)
	gateway, err := netip.ParseAddr(def["gateway"])
	if err != nil || !gateway.Is4() || def["interface"] != iface {
		return "", "", false
	}
	out, err = run(ctx, "/usr/sbin/ipconfig", "getifaddr", iface)
	if err != nil {
		return "", "", false
	}
	source, err := netip.ParseAddr(out)
	if err != nil || !source.Is4() {
		return "", "", false
	}
	return gateway.String(), source.String(), true
}

func updateRoute(ctx context.Context, run commandRunner, verb, ip, gateway, source string, ping func() error) error {
	// DHCP can change just the source, leaving both interface and gateway unchanged.
	out, err := run(ctx, "/sbin/route", "-n", verb, "-host", ip, gateway, "-ifa", source)
	if err != nil {
		return fmt.Errorf("refresh route: %w: %s", err, out)
	}
	if err := ping(); err != nil {
		return fmt.Errorf("hub still unavailable after route refresh: %w", err)
	}
	return nil
}
