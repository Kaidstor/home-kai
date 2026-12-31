// Package kktun implements the IP extension of KKTun inner H2 CONNECT.
// Each frame uses the datagram transport's big-endian uint16 length.
package kktun

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"slices"
	"time"
)

const Authority = "home-kai:0"
const Header = "X-KKTun-IP"

func Certificate(seed []byte) (tls.Certificate, error) {
	if len(seed) != ed25519.SeedSize {
		return tls.Certificate{}, fmt.Errorf("invalid KKTun seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func Addresses(p []byte) (src, dst netip.Addr, ok bool) {
	if len(p) < 20 || p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return
	}
	return netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), true
}

func AppendFrame(dst, p []byte) []byte {
	dst = slices.Grow(dst, len(p)+2)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(p)))
	return append(dst, p...)
}

func Frame(p []byte) []byte {
	return AppendFrame(make([]byte, 0, len(p)+2), p)
}

func Receive(r io.Reader, mtu int, deliver func([]byte) error) error {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32*1024)
	}
	var size [2]byte
	buf := make([]byte, mtu)
	for {
		if _, err := io.ReadFull(br, size[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 20 || n > mtu {
			return fmt.Errorf("invalid KKTun IP length %d", n)
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return err
		}
		if err := deliver(buf[:n]); err != nil {
			return err
		}
	}
}
