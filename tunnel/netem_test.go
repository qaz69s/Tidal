package tunnel

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"tidal/proto"
)

// netemConn emulates a long lossy link on the client's UDP socket: each
// direction has its own rate limit (drop-tail queue), one-way delay and
// random loss.
type netemConn struct {
	uc    *net.UDPConn
	delay time.Duration
	loss  float64
	rate  float64 // bytes per second
	qmax  time.Duration

	mu            sync.Mutex
	nextUp, nextD time.Time
	in            chan pkt
	upQ, downQ    chan pkt // FIFO per direction: delivery order is kept
	closed        chan struct{}
	once          sync.Once
}

type pkt struct {
	b    []byte
	addr net.Addr
	at   time.Time
}

// pump delivers queued packets in order at their due time.
func pump(q chan pkt, deliver func(pkt)) {
	for p := range q {
		if d := time.Until(p.at); d > 0 {
			time.Sleep(d)
		}
		deliver(p)
	}
}

func newNetem(delay time.Duration, loss float64, mbps float64) *netemConn {
	uc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	uc.SetReadBuffer(8 << 20)
	n := &netemConn{uc: uc, delay: delay, loss: loss, rate: mbps * 125000, qmax: 60 * time.Millisecond, in: make(chan pkt, 1<<16),
		upQ: make(chan pkt, 1<<16), downQ: make(chan pkt, 1<<16), closed: make(chan struct{})}
	go pump(n.upQ, func(p pkt) { n.uc.WriteTo(p.b, p.addr) })
	go pump(n.downQ, func(p pkt) { n.in <- p })
	go n.readLoop()
	return n
}

// schedule returns when a packet of size bytes leaves the bottleneck, or false if dropped.
func (n *netemConn) schedule(next *time.Time, size int) (time.Duration, bool) {
	if rand.Float64() < n.loss {
		return 0, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if next.Before(now) {
		*next = now
	}
	if next.Sub(now) > n.qmax {
		return 0, false // queue full
	}
	*next = next.Add(time.Duration(float64(size) / n.rate * float64(time.Second)))
	return next.Sub(now) + n.delay, true
}

func (n *netemConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	d, ok := n.schedule(&n.nextUp, len(b))
	if ok {
		n.upQ <- pkt{append([]byte(nil), b...), addr, time.Now().Add(d)}
	}
	return len(b), nil
}

func (n *netemConn) readLoop() {
	buf := make([]byte, 65536)
	for {
		m, a, err := n.uc.ReadFrom(buf)
		if err != nil {
			return
		}
		d, ok := n.schedule(&n.nextD, m)
		if !ok {
			continue
		}
		n.downQ <- pkt{append([]byte(nil), buf[:m]...), a, time.Now().Add(d)}
	}
}

// Only net.PacketConn methods are exposed, so quic-go cannot bypass the emulation.
func (n *netemConn) Close() error {
	n.once.Do(func() { close(n.closed) })
	return n.uc.Close()
}
func (n *netemConn) LocalAddr() net.Addr                { return n.uc.LocalAddr() }
func (n *netemConn) SetDeadline(t time.Time) error      { return nil }
func (n *netemConn) SetReadDeadline(t time.Time) error  { return nil }
func (n *netemConn) SetWriteDeadline(t time.Time) error { return nil }

func (n *netemConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-n.in:
		return copy(b, p.b), p.addr, nil
	case <-n.closed:
		return 0, nil, net.ErrClosed
	}
}

// source sends size bytes to whoever connects.
func source(t testing.TB, size int) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for left := size; left > 0; left -= len(buf) {
					n := len(buf)
					if left < n {
						n = left
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// TestCCOverLossyLink compares download throughput with Cubic and BBR over an
// emulated 100 Mbit/s, 120 ms RTT link with random loss. TIDAL_PERF=1 to run.
func TestCCOverLossyLink(t *testing.T) {
	if os.Getenv("TIDAL_PERF") == "" {
		t.Skip("set TIDAL_PERF=1")
	}
	const size = 24 << 20
	src := source(t, size)
	for _, loss := range []float64{0, 0.01, 0.05, 0.10} {
		line := fmt.Sprintf("loss %4.1f%% each way:", loss*100)
		for _, cc := range []string{"cubic", "bbr"} {
			withOpts(t, func(c *ServerConfig) { c.CC = cc }, func(c *ClientConfig) {
				c.CC = cc
				c.testPacketConn = func() net.PacketConn { return newNetem(60*time.Millisecond, loss, 100) }
			})
			e := setupMode(t, "s", "s", proto.DefaultFEC, ModeQUIC, false)
			c := socksConnect(t, e.socks.Addr().String(), src, 1)
			proto.ReadAddr(c)
			start := time.Now()
			c.SetReadDeadline(time.Now().Add(40 * time.Second))
			n, _ := io.Copy(io.Discard, c)
			d := time.Since(start)
			c.Close()
			line += fmt.Sprintf("  %s %5.1f Mbit/s", cc, float64(n)*8/d.Seconds()/1e6)
			if n < size {
				line += fmt.Sprintf("(timeout after %d MB)", n>>20)
			}
			e.cli.Close()
			e.srv.Close()
		}
		t.Log(line)
	}
}
