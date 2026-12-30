// Package tunnel implements the Tidal client and server.
// Primary transport: QUIC (TCP = streams, UDP = DATAGRAM + FEC).
// Fallback transport: TCP + TLS 1.3 + smux (UDP = length-prefixed packets in a stream, no FEC).
package tunnel

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/olicesx/quic-go"
	"github.com/xtaci/smux"

	"github.com/qaz69s/Tidal/proto"
)

const (
	CmdConnect  = 0x01
	CmdUDPAssoc = 0x02

	StatusOK   = 0x00
	StatusFail = 0x01

	ALPN           = "h3"
	ALPNTCP        = "h2" // fallback looks like HTTPS/2 at the TLS layer
	ErrCodeNoError = 0x100
	DefaultMaxDG   = 1100
	authTimeout    = 10 * time.Second
	headerPadMin   = 16
	headerPadMax   = 128
)

// quicConfig: with packet FEC, path MTU discovery stays off so a repair
// packet (a QUIC packet plus ~110 bytes) still fits in 1500.
func initialPacketSize(pktFEC bool) uint16 {
	if pktFEC {
		return 1280 // + repair header (<=172 bytes) + IP/UDP still under 1500
	}
	return 1350
}

func quicConfig(pktFEC bool) *quic.Config {
	return &quic.Config{
		DisablePathMTUDiscovery: pktFEC,
		EnableDatagrams:         true,
		InitialPacketSize:       initialPacketSize(pktFEC),
		MaxIdleTimeout:          60 * time.Second,
		KeepAlivePeriod:         15 * time.Second,
		MaxIncomingStreams:      1 << 12,
		HandshakeIdleTimeout:    10 * time.Second,
		// larger flow-control windows for high-BDP links
		InitialStreamReceiveWindow:     2 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 4 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
	}
}

func smuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 15 * time.Second
	c.KeepAliveTimeout = 60 * time.Second
	c.MaxReceiveBuffer = 32 << 20
	c.MaxStreamBuffer = 8 << 20
	c.MaxFrameSize = 32768
	return c
}

// stream abstracts a QUIC stream or a smux stream.
type stream interface {
	io.ReadWriter
	CloseWrite() error // half-close (QUIC native; smux: no-op, END frame carries it)
	Close() error      // full close
	Abort()            // reset both directions
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type quicStream struct{ quic.Stream }

func (q quicStream) CloseWrite() error { return q.Stream.Close() }
func (q quicStream) Close() error {
	q.Stream.CancelRead(0)
	return q.Stream.Close()
}
func (q quicStream) Abort() {
	q.Stream.CancelRead(0)
	q.Stream.CancelWrite(0)
}

type smuxStream struct{ *smux.Stream }

func (s smuxStream) CloseWrite() error { return nil }
func (s smuxStream) Abort()            { s.Stream.Close() }

// LossHook, when non-nil, randomly drops outgoing datagrams (tests only).
type LossHook struct {
	mu   sync.Mutex
	Rate float64
}

func (l *LossHook) drop() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.Rate > 0 && rand.Float64() < l.Rate
}

func sendDG(conn quic.Connection, loss *LossHook) func([]byte) error {
	return func(b []byte) error {
		if loss.drop() {
			return nil
		}
		return conn.SendDatagram(b)
	}
}

// pipe copies both directions between a TCP conn and a framed stream.
func pipe(tcp net.Conn, st stream, scheme *proto.PaddingScheme) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // tcp -> stream
		defer wg.Done()
		fw := &proto.FrameWriter{W: st, Scheme: scheme}
		_, err := io.CopyBuffer(fw, tcp, make([]byte, 60<<10))
		if err != nil {
			st.Abort()
			return
		}
		fw.WriteEnd()
		st.CloseWrite()
	}()
	go func() { // stream -> tcp
		defer wg.Done()
		_, err := io.CopyBuffer(tcp, &proto.FrameReader{R: st}, make([]byte, 60<<10))
		if tc, ok := tcp.(interface{ CloseWrite() error }); ok && err == nil {
			tc.CloseWrite()
		} else {
			tcp.Close()
			st.Abort()
		}
	}()
	wg.Wait()
	tcp.Close()
	st.Close()
}

const udpSockBuf = 8 << 20

func tuneUDP(pc *net.UDPConn) {
	pc.SetReadBuffer(udpSockBuf)
	pc.SetWriteBuffer(udpSockBuf)
}

// dgPump drains quic-go's small (128) datagram receive queue into a large
// buffered channel so that bursts are not dropped while handle() does syscalls.
func dgPump(conn quic.Connection, handle func([]byte)) {
	ch := make(chan []byte, 4096)
	go func() {
		defer close(ch)
		for {
			dg, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			select {
			case ch <- dg:
			default:
			}
		}
	}()
	for dg := range ch {
		handle(dg)
	}
}

var errAuthFailed = errors.New("tidal: authentication failed")
