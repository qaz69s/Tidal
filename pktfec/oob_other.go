//go:build !linux

package pktfec

import "net"

// PacketConn returns what to give QUIC.
func (c *Conn) PacketConn() net.PacketConn { return c }
