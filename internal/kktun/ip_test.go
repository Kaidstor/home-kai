package kktun

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func makeBenchPacket(size int, srcLast, dstLast byte) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	p[8] = 64
	p[9] = 17
	p[12], p[13], p[14], p[15] = 100, 87, 0, srcLast
	p[16], p[17], p[18], p[19] = 100, 87, 0, dstLast
	return p
}

func TestAppendFrameAndReceive(t *testing.T) {
	p1 := makeBenchPacket(24, 2, 130)
	p1[20] = 0xaa
	p2 := makeBenchPacket(40, 2, 130)
	p2[20] = 0xbb

	buf := make([]byte, 0, 128)
	allocs := testing.AllocsPerRun(100, func() {
		buf = AppendFrame(buf[:0], p1)
		buf = AppendFrame(buf, p2)
	})
	if allocs != 0 {
		t.Fatalf("AppendFrame allocs = %v, want 0", allocs)
	}
	want := append(Frame(p1), Frame(p2)...)
	if !bytes.Equal(buf, want) {
		t.Fatalf("AppendFrame output differs from Frame")
	}

	// Passing an existing *bufio.Reader must reuse it without losing buffered bytes
	// when deliver stops after the first packet.
	br := bufio.NewReaderSize(bytes.NewReader(buf), 256)
	errStop := errors.New("stop")
	var got [][]byte
	if err := Receive(br, 1420, func(p []byte) error {
		got = append(got, bytes.Clone(p))
		return errStop
	}); !errors.Is(err, errStop) {
		t.Fatalf("first Receive: %v", err)
	}
	if err := Receive(br, 1420, func(p []byte) error {
		got = append(got, bytes.Clone(p))
		return nil
	}); !errors.Is(err, io.EOF) {
		t.Fatalf("second Receive: %v", err)
	}
	if len(got) != 2 || !bytes.Equal(got[0], p1) || !bytes.Equal(got[1], p2) {
		t.Fatalf("Receive round-trip mismatch: got %d packets", len(got))
	}

	// Reject frames shorter than IPv4 header or exceeding MTU.
	for _, badLen := range []uint16{19, 1421} {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], badLen)
		err := Receive(bytes.NewReader(hdr[:]), 1420, func([]byte) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "invalid KKTun IP length") {
			t.Fatalf("length %d: err = %v", badLen, err)
		}
	}
}

// lockedChunkReader mimics an HTTP/2 response body pipe: each Read acquires a
// mutex and returns at most chunkSize bytes, looping over data continuously.
type lockedChunkReader struct {
	mu        sync.Mutex
	data      []byte
	off       int
	chunkSize int
	reads     int64
}

func (r *lockedChunkReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if r.off >= len(r.data) {
		r.off = 0
	}
	rem := len(r.data) - r.off
	n := min(len(p), r.chunkSize, rem)
	copy(p[:n], r.data[r.off:r.off+n])
	r.off += n
	return n, nil
}

func BenchmarkFrame(b *testing.B) {
	pkt := makeBenchPacket(1400, 2, 130)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = Frame(pkt)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "pkt/s")
}

func BenchmarkAppendFrame(b *testing.B) {
	pkt := makeBenchPacket(1400, 2, 130)
	buf := make([]byte, 0, len(pkt)+2)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		buf = AppendFrame(buf[:0], pkt)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "pkt/s")
}

func BenchmarkReceive(b *testing.B) {
	const batchPkts = 64
	pkt := makeBenchPacket(1400, 2, 130)
	var wire bytes.Buffer
	framed := Frame(pkt)
	for range batchPkts {
		wire.Write(framed)
	}
	stream := wire.Bytes()

	r := &lockedChunkReader{data: stream, chunkSize: 16 * 1024}
	errDone := errors.New("done")

	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	count := 0
	err := Receive(r, 1420, func(p []byte) error {
		count++
		if count >= b.N {
			return errDone
		}
		return nil
	})
	b.StopTimer()
	if !errors.Is(err, errDone) {
		b.Fatalf("Receive: %v", err)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "pkt/s")
	b.ReportMetric(float64(r.reads)/float64(b.N), "reads/pkt")
}
