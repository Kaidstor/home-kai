//go:build !linux

package kktun

import (
	"fmt"
	"io"
	"net/netip"
)

func OpenGateway(netip.Prefix, int) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("KKTun hub requires Linux")
}
