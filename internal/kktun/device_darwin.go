package kktun

import (
	"fmt"
	"io"
	"net/netip"
	"os/exec"

	"golang.zx2c4.com/wireguard/tun"
)

type utun struct{ tun.Device }

func (d utun) Read(p []byte) (int, error) {
	b := make([]byte, len(p)+4)
	sizes := []int{0}
	_, err := d.Device.Read([][]byte{b}, sizes, 4)
	return copy(p, b[4:4+sizes[0]]), err
}
func (d utun) Write(p []byte) (int, error) {
	_, err := d.Device.Write([][]byte{append(make([]byte, 4), p...)}, 4)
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
	return utun{d}, nil
}
