package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/kktun"
)

const (
	kktunQueueCapacity   = 256
	kktunBatchMaxBytes   = 32 * 1024
	kktunBatchMaxPackets = 32
)

var (
	openKKTunClient    = kktun.OpenClient
	syncKKTunHosts     = func(a *Agent, entries []api.HostEntry) { a.syncHosts(entries) }
	serveKKTunLocalAPI = func(a *Agent, ctx context.Context) { a.serveLocalAPI(ctx) }
)

func getKKTunBuf(pool *sync.Pool, n int) *[]byte {
	if v := pool.Get(); v != nil {
		bp := v.(*[]byte)
		if cap(*bp) >= n {
			*bp = (*bp)[:n]
			return bp
		}
	}
	b := make([]byte, n, max(n, 2048))
	return &b
}

func (a *Agent) runKKTun(ctx context.Context, ip netip.Addr) error {
	if a.st.Role != api.RoleNode || !ip.Is4() || !a.overlay.Contains(ip) || a.st.MTU < 576 || a.st.MTU > 9000 || len(a.st.AdvertiseRoutes) > 0 || a.st.WGPrivateKey != "" {
		return fmt.Errorf("invalid KKTun state")
	}
	cert, err := kktun.Certificate(a.st.KKTunSeed)
	if err != nil {
		return err
	}
	tun, err := openKKTunClient(ip, a.overlay, a.st.MTU)
	if err != nil {
		return err
	}
	defer tun.Close()
	ctx, cancel := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	defer func() { cancel(); <-syncDone; syncKKTunHosts(a, nil) }()
	// Restore cached hosts before syncLoop starts so a 304 Not Modified response
	// does not leave /etc/hosts missing *.kai entries until the next netmap bump.
	if a.st.Netmap != nil {
		syncKKTunHosts(a, a.st.Netmap.Hosts)
	}
	go serveKKTunLocalAPI(a, ctx)
	go func() { defer close(syncDone); a.syncLoop(ctx) }()
	go a.certificateLoop(ctx)
	pool := &sync.Pool{}
	packets := make(chan *[]byte, kktunQueueCapacity)
	failed := make(chan error, 1)
	go func() {
		buf := make([]byte, a.st.MTU+1)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				failed <- err
				return
			}
			if !a.connected.Load() {
				continue
			}
			src, dst, ok := kktun.Addresses(buf[:n])
			if !ok || n > a.st.MTU || src != ip || !a.overlay.Contains(dst) {
				continue
			}
			if len(packets) == cap(packets) {
				continue
			}
			bp := getKKTunBuf(pool, n)
			copy(*bp, buf[:n])
			select {
			case packets <- bp:
			default:
				pool.Put(bp)
			}
		}
	}()
	go func() {
		delay := time.Second
		for ctx.Err() == nil {
			started := time.Now()
			err := a.streamIP(ctx, cert, packets, pool, tun, ip)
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

func (a *Agent) streamIP(ctx context.Context, cert tls.Certificate, packets <-chan *[]byte, pool *sync.Pool, tun io.Writer, ip netip.Addr) error {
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
drainStale:
	for {
		select {
		case bp := <-packets:
			pool.Put(bp)
		default:
			break drainStale
		}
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
		// Close the pipe writer on ctx cancellation so the HTTP/2 request body
		// reaches EOF and the server closes the response stream unblocking Receive.
		defer writer.Close()
		writeKKTunBatches(ctx, packets, pool, a.st.MTU, writer)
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

func writeKKTunBatches(ctx context.Context, packets <-chan *[]byte, pool *sync.Pool, mtu int, writer io.Writer) {
	batchLimit := kktunBatchMaxBytes - (mtu + 2)
	batch := make([]byte, 0, max(kktunBatchMaxBytes, mtu+2))
	for {
		select {
		case <-ctx.Done():
			return
		case bp := <-packets:
			batch = kktun.AppendFrame(batch[:0], *bp)
			pool.Put(bp)
		drainBatch:
			for count := 1; count < kktunBatchMaxPackets && len(batch) <= batchLimit; count++ {
				select {
				case <-ctx.Done():
					return
				case next := <-packets:
					batch = kktun.AppendFrame(batch, *next)
					pool.Put(next)
				default:
					break drainBatch
				}
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			if _, err := writer.Write(batch); err != nil {
				return
			}
		}
	}
}
