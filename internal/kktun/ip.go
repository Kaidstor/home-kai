// Package kktun implements the IP extension of KKTun inner H2 CONNECT.
// Each frame uses the datagram transport's big-endian uint16 length.
package kktun

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"time"
)

const Authority = "home-kai:0"
const Header = "X-KKTun-IP"
const QueueCapacity = 384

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

func Frame(p []byte) []byte {
	b := make([]byte, len(p)+2)
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	return b
}

func Receive(r io.Reader, mtu int, deliver func([]byte) error) error {
	var size [2]byte
	buf := make([]byte, mtu)
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 20 || n > mtu {
			return fmt.Errorf("invalid KKTun IP length %d", n)
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return err
		}
		if err := deliver(buf[:n]); err != nil {
			return err
		}
	}
}
