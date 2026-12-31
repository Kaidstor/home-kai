package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/kktun"
)

func (a *Agent) runKKTun(ctx context.Context, ip netip.Addr) error {
	if a.st.Role != api.RoleNode || !ip.Is4() || !a.overlay.Contains(ip) || a.st.MTU < 576 || a.st.MTU > 9000 || len(a.st.AdvertiseRoutes) > 0 || a.st.WGPrivateKey != "" {
		return fmt.Errorf("invalid KKTun state")
	}
	cert, err := kktun.Certificate(a.st.KKTunSeed)
	if err != nil {
		return err
	}
	tun, err := kktun.OpenClient(ip, a.overlay, a.st.MTU)
	if err != nil {
		return err
	}
	defer tun.Close()
	ctx, cancel := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	defer func() { cancel(); <-syncDone; a.syncHosts(nil) }()
	go a.serveLocalAPI(ctx)
	go func() { defer close(syncDone); a.syncLoop(ctx) }()
	go a.certificateLoop(ctx)
	packets := make(chan []byte, kktun.QueueCapacity)
	failed := make(chan error, 1)
	go func() {
		buf := make([]byte, a.st.MTU+1)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				failed <- err
				return
			}
			src, dst, ok := kktun.Addresses(buf[:n])
			if !ok || n > a.st.MTU || src != ip || !a.overlay.Contains(dst) || !a.connected.Load() {
				continue
			}
			select {
			case packets <- kktun.Frame(buf[:n]):
			default:
			}
		}
	}()
	go func() {
		delay := time.Second
		for ctx.Err() == nil {
			started := time.Now()
			err := a.streamIP(ctx, cert, packets, tun, ip)
			if ctx.Err() != nil {
				return
			}
			if time.Since(started) > time.Minute {
				delay = time.Second
			}
			a.log.Warn("KKTun disconnected", "err", err, "retry_in", delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(15*time.Second, 2*delay)
		}
	}()
	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-ticker.C:
			if err := a.client.ReportStatus(ctx, api.StatusReport{}); err != nil {
				a.log.Warn("KKTun heartbeat failed", "err", err)
			}
		}
	}
}

func (a *Agent) streamIP(ctx context.Context, cert tls.Certificate, packets <-chan []byte, tun io.Writer, ip netip.Addr) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	defer reader.Close()
	timer := time.AfterFunc(20*time.Second, cancel)
	body, err := a.client.ConnectIP(ctx, cert, reader)
	timer.Stop()
	if err != nil {
		return err
	}
	defer body.Close()
	for len(packets) > 0 {
		<-packets
	}
	a.connected.Store(true)
	sent := make(chan struct{})
	defer func() {
		a.connected.Store(false)
		cancel()
		reader.Close()
		<-sent
	}()
	a.log.Info("KKTun IP connected", "ip", ip)
	go func() {
		defer close(sent)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case packet := <-packets:
				if _, err := writer.Write(packet); err != nil {
					return
				}
			}
		}
	}()
	return kktun.Receive(body, a.st.MTU, func(p []byte) error {
		src, dst, ok := kktun.Addresses(p)
		if !ok || dst != ip || !a.overlay.Contains(src) {
			return fmt.Errorf("unexpected KKTun address")
		}
		_, err := tun.Write(p)
		return err
	})
}
