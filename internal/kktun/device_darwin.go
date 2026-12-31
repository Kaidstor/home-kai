package kktun

import (
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

type utun struct {
	tun.Device

	readMu    sync.Mutex
	readBuf   []byte
	readBufs  [1][]byte
	readSizes [1]int

	writeMu   sync.Mutex
	writeBuf  []byte
	writeBufs [1][]byte
}

func (d *utun) Read(p []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	need := len(p) + 4
	if cap(d.readBuf) < need {
		d.readBuf = make([]byte, need)
	}
	b := d.readBuf[:need]
	d.readBufs[0] = b
	d.readSizes[0] = 0
	n, err := d.Device.Read(d.readBufs[:], d.readSizes[:], 4)
	if n == 0 || d.readSizes[0] <= 0 {
		return 0, err
	}
	return copy(p, b[4:4+d.readSizes[0]]), err
}

func (d *utun) Write(p []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	need := len(p) + 4
	if cap(d.writeBuf) < need {
		d.writeBuf = make([]byte, need)
	}
	b := d.writeBuf[:need]
	clear(b[:4])
	copy(b[4:], p)
	d.writeBufs[0] = b
	_, err := d.Device.Write(d.writeBufs[:], 4)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func OpenClient(addr netip.Addr, overlay netip.Prefix, mtu int) (io.ReadWriteCloser, error) {
	d, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, err
	}
	name, err := d.Name()
	if err != nil {
		d.Close()
		return nil, err
	}
	for _, args := range [][]string{
		{"ifconfig", name, "inet", addr.String(), addr.String(), "netmask", "255.255.255.255", "up"},
		{"route", "-q", "-n", "add", "-inet", overlay.Masked().String(), "-interface", name},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			d.Close()
			return nil, fmt.Errorf("%s: %w: %s", args[0], err, out)
		}
	}
	return &utun{
		Device:   d,
		readBuf:  make([]byte, mtu+5),
		writeBuf: make([]byte, mtu+4),
	}, nil
}
