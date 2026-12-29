// Package proto holds Tidal wire formats.
package proto

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04
)

var ErrBadAddr = errors.New("proto: bad address")

// Addr is host:port in SOCKS5 encoding.
type Addr struct {
	Host string
	Port uint16
}

func (a Addr) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }

func ParseAddr(s string) (Addr, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return Addr{}, err
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 0 || n > 65535 {
		return Addr{}, ErrBadAddr
	}
	return Addr{h, uint16(n)}, nil
}

func AddrFromUDP(u *net.UDPAddr) Addr {
	ip := u.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return Addr{ip.String(), uint16(u.Port)}
}

func (a Addr) Append(b []byte) []byte {
	if ip, err := netip.ParseAddr(a.Host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v := ip.As4()
			b = append(b, AtypIPv4)
			b = append(b, v[:]...)
		} else {
			v := ip.As16()
			b = append(b, AtypIPv6)
			b = append(b, v[:]...)
		}
	} else {
		h := a.Host
		if len(h) > 255 {
			h = h[:255]
		}
		b = append(b, AtypDomain, byte(len(h)))
		b = append(b, h...)
	}
	return binary.BigEndian.AppendUint16(b, a.Port)
}

// DecodeAddr parses an address from the front of b, returning bytes consumed.
func DecodeAddr(b []byte) (Addr, int, error) {
	if len(b) < 1 {
		return Addr{}, 0, ErrBadAddr
	}
	var host string
	n := 1
	switch b[0] {
	case AtypIPv4:
		if len(b) < 1+4+2 {
			return Addr{}, 0, ErrBadAddr
		}
		host = netip.AddrFrom4([4]byte(b[1:5])).String()
		n += 4
	case AtypIPv6:
		if len(b) < 1+16+2 {
			return Addr{}, 0, ErrBadAddr
		}
		host = netip.AddrFrom16([16]byte(b[1:17])).String()
		n += 16
	case AtypDomain:
		if len(b) < 2 {
			return Addr{}, 0, ErrBadAddr
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return Addr{}, 0, ErrBadAddr
		}
		host = string(b[2 : 2+l])
		n += 1 + l
	default:
		return Addr{}, 0, ErrBadAddr
	}
	port := binary.BigEndian.Uint16(b[n:])
	return Addr{host, port}, n + 2, nil
}

func ReadAddr(r io.Reader) (Addr, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return Addr{}, err
	}
	var rest []byte
	switch t[0] {
	case AtypIPv4:
		rest = make([]byte, 6)
	case AtypIPv6:
		rest = make([]byte, 18)
	case AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Addr{}, err
		}
		rest = make([]byte, 1+int(l[0])+2)
		rest[0] = l[0]
		if _, err := io.ReadFull(r, rest[1:]); err != nil {
			return Addr{}, err
		}
		a, _, err := DecodeAddr(append(t[:], rest...))
		return a, err
	default:
		return Addr{}, ErrBadAddr
	}
	if _, err := io.ReadFull(r, rest); err != nil {
		return Addr{}, err
	}
	a, _, err := DecodeAddr(append(t[:], rest...))
	return a, err
}
