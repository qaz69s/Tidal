package pktfec

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/net/ipv4"
)

// OOBConn is a Conn over a *net.UDPConn that also offers the batch and
// ancillary-data methods quic-go looks for, so QUIC keeps recvmmsg, GSO and
// ECN under packet FEC. Every GSO segment and every packet of a batch is
// accounted for FEC exactly as WriteTo/ReadFrom would.
type OOBConn struct {
	*Conn
	udp *net.UDPConn
	bc  *ipv4.PacketConn
}

// PacketConn returns what to give QUIC: an OOBConn when the socket is a
// *net.UDPConn, else c itself.
func (c *Conn) PacketConn() net.PacketConn {
	if uc, ok := c.pc.(*net.UDPConn); ok {
		return &OOBConn{Conn: c, udp: uc, bc: ipv4.NewPacketConn(uc)}
	}
	return c
}

func (o *OOBConn) SyscallConn() (syscall.RawConn, error) { return o.udp.SyscallConn() }

func (o *OOBConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		if d, ok := o.popPending(); ok {
			return copy(b, d.b), 0, 0, d.addr.(*net.UDPAddr), nil
		}
		n, oobn, flags, addr, err = o.udp.ReadMsgUDP(b, oob)
		if err != nil {
			return
		}
		if plain := o.open(b[:n]); plain != nil {
			o.handleCtrl(plain, addr)
			continue
		}
		o.mu.Lock()
		o.receivedLocked(b[:n], addr)
		o.mu.Unlock()
		return
	}
}

// ReadBatch reads like recvmmsg, drops control packets from the batch
// (moving later packets down into their buffers) and accounts the rest.
func (o *OOBConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		o.mu.Lock()
		w := 0
		for w < len(ms) && len(o.pending) > 0 {
			d := o.pending[0]
			o.pending = o.pending[1:]
			m := &ms[w]
			m.N = copy(m.Buffers[0], d.b)
			m.NN, m.Flags, m.Addr = 0, 0, d.addr
			w++
		}
		o.mu.Unlock()
		if w > 0 {
			return w, nil
		}
		n, err := o.bc.ReadBatch(ms, flags)
		if err != nil {
			return n, err
		}
		type ctrl struct {
			pl   []byte
			addr net.Addr
		}
		var ctrls []ctrl
		o.mu.Lock()
		for i := 0; i < n; i++ {
			m := &ms[i]
			pkt := m.Buffers[0][:m.N]
			if len(pkt) > 0 && pkt[0]&0xc0 == 0x40 {
				if pl := o.open(pkt); pl != nil {
					ctrls = append(ctrls, ctrl{pl, m.Addr})
					continue
				}
			}
			if w != i {
				d := &ms[w]
				d.N = copy(d.Buffers[0], pkt)
				d.NN = copy(d.OOB, m.OOB[:m.NN])
				d.Flags, d.Addr = m.Flags, m.Addr
				pkt = d.Buffers[0][:d.N]
			}
			o.receivedLocked(pkt, ms[w].Addr)
			w++
		}
		o.mu.Unlock()
		for _, x := range ctrls {
			o.handleCtrl(x.pl, x.addr)
		}
		if w > 0 {
			return w, nil
		}
	}
}

func (o *OOBConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	n, oobn, err = o.udp.WriteMsgUDP(b, oob, addr)
	if err != nil {
		return
	}
	seg := gsoSize(oob)
	o.mu.Lock()
	if seg <= 0 || seg >= len(b) {
		o.sentLocked(b, addr)
	} else {
		for off := 0; off < len(b); off += seg {
			o.sentLocked(b[off:min(off+seg, len(b))], addr)
		}
	}
	o.mu.Unlock()
	return
}

// gsoSize returns the UDP_SEGMENT size in oob, or 0.
func gsoSize(oob []byte) int {
	if len(oob) == 0 {
		return 0
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_UDP && m.Header.Type == 103 /* UDP_SEGMENT */ && len(m.Data) >= 2 {
			return int(binary.NativeEndian.Uint16(m.Data))
		}
	}
	return 0
}
