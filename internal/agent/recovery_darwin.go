package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"golang.org/x/sys/unix"
)

func (a *Agent) startRouteRecovery(ctx context.Context) {
	if !a.DirectHub.IsValid() {
		a.log.Info("using system routes for hub")
		return
	}
	events := make(chan struct{}, 1)
	go func() {
		if err := watchNetwork(ctx, events); err != nil && ctx.Err() == nil {
			a.log.Warn("network notifications unavailable, using periodic checks", "error", err)
		}
	}()
	a.log.Info("hub route monitor active", "directHub", a.DirectHub)
	var monitor routeMonitor
	go scheduleRouteChecks(ctx, events, func() {
		hub, ok := a.recoveryHub()
		if !ok {
			return
		}
		check, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		action, err := monitor.repairRoute(check, hub, a.DirectHub, routeCommand)
		if err != nil && ctx.Err() == nil {
			a.log.Warn("hub route recovery", "error", err)
		} else if action != "" {
			a.log.Info("hub route recovered", "action", action, "endpoint", hub.Endpoint)
		}
	})
}

func scheduleRouteChecks(ctx context.Context, events <-chan struct{}, check func()) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	pending := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
			if !pending {
				timer.Reset(time.Second)
				pending = true
			}
		case <-timer.C:
			pending = false
			check()
			timer.Reset(time.Minute)
		}
	}
}

func watchNetwork(ctx context.Context, events chan<- struct{}) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "route notifications")
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	var buf [4096]byte
	for {
		n, err := f.Read(buf[:])
		if err != nil {
			return err
		}
		// All Darwin routing messages start with a uint16 length, version and type.
		if n < 4 || buf[2] != unix.RTM_VERSION {
			continue
		}
		switch buf[3] {
		case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_IFINFO2:
			select {
			case events <- struct{}{}:
			default:
			}
		}
	}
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
	out, err := exec.CommandContext(ctx, name, args...).Output()
	var exit *exec.ExitError
	if name == "/sbin/ping" && errors.As(err, &exit) && exit.ExitCode() == 2 {
		err = errNoReply
	}
	return strings.TrimSpace(string(out)), err
}

var errNoReply = errors.New("no ping reply")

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

type hubPath struct{ iface, gateway, source string }

func readPath(ctx context.Context, run commandRunner, ip string) (hubPath, bool, error) {
	out, err := run(ctx, "/sbin/route", "-n", "-v", "get", ip)
	if err != nil {
		return hubPath{}, false, err
	}
	fields := routeFields(out)
	p := hubPath{iface: fields["interface"], gateway: fields["gateway"]}
	if p.iface == "" || fields["destination"] == "" {
		return p, false, fmt.Errorf("incomplete route to %s", ip)
	}
	// Darwin may clone the default route into a transient, scoped host entry.
	if fields["destination"] != ip || !strings.Contains(fields["flags"], "HOST") || strings.Contains(fields["flags"], "WASCLONED") {
		return p, false, nil
	}
	if strings.Contains(fields["flags"], "IFSCOPE") || !physicalInterface.MatchString(p.iface) || !strings.Contains(fields["flags"], "STATIC") || !strings.Contains(fields["flags"], "GATEWAY") {
		return p, true, fmt.Errorf("preserving unmanaged host route on %s", p.iface)
	}
	// Only verbose RTM_GET includes the interface address retained across a DHCP change.
	if !strings.HasSuffix(fields["sockaddrs"], ",IFA>") {
		return p, true, fmt.Errorf("missing route IFA")
	}
	words := strings.Fields(out)
	src, err := netip.ParseAddr(words[len(words)-1])
	if err != nil || !src.Is4() {
		return p, true, fmt.Errorf("invalid route IFA")
	}
	p.source = src.String()
	return p, true, nil
}

type routeMonitor struct {
	// A locally valid path may still be unverified after every candidate timed out.
	unverified hubPath
}

func (m *routeMonitor) repairRoute(ctx context.Context, hub api.LocalPeer, direct netip.Addr, run commandRunner) (string, error) {
	endpoint, err := netip.ParseAddrPort(hub.Endpoint)
	if err != nil || !direct.Is4() || direct != endpoint.Addr() {
		return "", nil
	}
	overlay, err := netip.ParseAddr(hub.OverlayIP)
	if err != nil || !overlay.Is4() {
		return "", fmt.Errorf("invalid IPv4 overlay address")
	}
	ip := direct.String()
	before, host, err := readPath(ctx, run, ip)
	if err != nil {
		return "", err
	}
	if m.unverified != before {
		m.unverified = hubPath{}
	}
	if !host && !strings.HasPrefix(before.iface, "utun") {
		return "", nil
	}
	out, err := run(ctx, "/usr/sbin/scutil", "--nwi")
	if err != nil {
		return "", err
	}
	ipv4, _, _ := strings.Cut(out, "IPv6 network")
	var candidates []hubPath
	for _, match := range activeInterfaces.FindAllStringSubmatch(ipv4, -1) {
		gw, source, ok := physicalGateway(ctx, match[1], run)
		if !ok {
			continue
		}
		p := hubPath{match[1], gw, source}
		if p == before && m.unverified != p {
			return "", nil
		}
		if p.iface == before.iface {
			candidates = append([]hubPath{p}, candidates...)
		} else {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no active physical gateway")
	}
	if !host {
		_, err := run(ctx, "/sbin/ping", "-n", "-o", "-c", "2", "-W", "1000", "-t", "3", overlay.String())
		if !errors.Is(err, errNoReply) {
			return "", err
		}
	}
	verb := "add"
	if host {
		verb = "change"
	}
	for i, p := range candidates {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if now, exists, e := readPath(ctx, run, ip); e != nil || now != before || exists != host {
			return "", fmt.Errorf("hub route changed during diagnosis")
		}
		if p != before {
			if err := writeHubPath(ctx, run, verb, ip, p); err != nil {
				return "", err
			}
		}
		// A fresh WireGuard handshake may need a second attempt after five seconds.
		probe, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err = run(probe, "/sbin/ping", "-n", "-o", "-c", "8", "-W", "1000", "-t", "9", overlay.String())
		cancel()
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		current, exists, readErr := readPath(cleanup, run, ip)
		if readErr != nil || !exists || current != p {
			done()
			return "", fmt.Errorf("route after %s does not match expected path: %v", verb, readErr)
		}
		if err == nil {
			done()
			m.unverified = hubPath{}
			return verb, nil
		}
		if host {
			// A previous lease is invalid. Never reinstall its stale source address.
			m.unverified = current
			if i+1 < len(candidates) && ctx.Err() == nil {
				done()
				before = current
				continue
			}
			preferred := candidates[0]
			if preferred != current {
				gw, src, ok := physicalGateway(cleanup, preferred.iface, run)
				if ok && gw == preferred.gateway && src == preferred.source {
					now, exists, e := readPath(cleanup, run, ip)
					if e != nil || !exists || now != current {
						done()
						return "", fmt.Errorf("route changed before restoring primary path")
					}
					if e = writeHubPath(cleanup, run, "change", ip, preferred); e != nil {
						done()
						return "", e
					}
					m.unverified = preferred
				}
			}
			done()
			return "", fmt.Errorf("no candidate reached the hub: %w", err)
		}
		_, err = run(cleanup, "/sbin/route", "-n", "delete", "-host", ip, p.gateway)
		done()
		if err != nil {
			return "", fmt.Errorf("remove unverified route: %w", err)
		}
	}
	return "", fmt.Errorf("hub unreachable, temporary route removed")
}

func writeHubPath(ctx context.Context, run commandRunner, verb, ip string, p hubPath) error {
	_, err := run(ctx, "/sbin/route", "-n", verb, "-host", ip, p.gateway, "-ifp", p.iface, "-ifa", p.source)
	if err != nil {
		return fmt.Errorf("%s route: %w", verb, err)
	}
	return nil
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
