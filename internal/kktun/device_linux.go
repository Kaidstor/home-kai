package kktun

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func openTun(name string, flags uint16) (*os.File, error) {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | flags)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func OpenGateway(pool netip.Prefix, mtu int) (io.ReadWriteCloser, error) {
	iface, err := net.InterfaceByName("kaikt0")
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	want := netip.PrefixFrom(pool.Addr().Next(), pool.Bits())
	if len(addrs) == 0 || iface.MTU != mtu || iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("kaikt0 must be up with MTU %d and %s", mtu, want)
	}
	for _, a := range addrs {
		if a.String() == want.String() {
			return openTun("kaikt0", 0)
		}
	}
	return nil, fmt.Errorf("kaikt0 missing address %s", want)
}

func OpenClient(addr netip.Addr, overlay netip.Prefix, mtu int) (io.ReadWriteCloser, error) {
	const name = "kaikt0"
	f, err := openTun(name, unix.IFF_TUN_EXCL)
	if err != nil {
		return nil, err
	}
	link, err := netlink.LinkByName(name)
	if err == nil {
		err = netlink.LinkSetMTU(link, mtu)
	}
	if err == nil {
		err = netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(32, 32)}})
	}
	if err == nil {
		err = netlink.LinkSetUp(link)
	}
	if err == nil {
		err = netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: overlay.Masked().Addr().AsSlice(), Mask: net.CIDRMask(overlay.Bits(), 32)}, Scope: netlink.SCOPE_LINK})
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
