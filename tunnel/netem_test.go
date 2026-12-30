package tunnel

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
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
	src64 := source(t, 64<<10)
	for _, loss := range perfLosses() {
		line := fmt.Sprintf("loss %4.1f%% each way:", loss*100)
		for _, v := range ccVariants() {
			cc, pf := strings.TrimSuffix(v, "+fec"), strings.HasSuffix(v, "+fec")
			withOpts(t, func(c *ServerConfig) { c.CC = cc }, func(c *ClientConfig) {
				c.CC = cc
				c.PktFEC = pf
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
			// 64 kB responses, one after another, each on a new stream
			var lat []time.Duration
			for i := 0; i < 15; i++ {
				t0 := time.Now()
				c := socksConnect(t, e.socks.Addr().String(), src64, 1)
				proto.ReadAddr(c)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				io.Copy(io.Discard, c)
				c.Close()
				lat = append(lat, time.Since(t0))
			}
			sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
			line += fmt.Sprintf("  %s %5.1f Mbit/s 64k p50 %v p90 %v", v, float64(n)*8/d.Seconds()/1e6,
				lat[len(lat)/2].Round(time.Millisecond), lat[len(lat)*9/10].Round(time.Millisecond))
			if st, ok := e.cli.PktFECStats(); ok {
				ss := e.srv.PktFECStats()
				line += fmt.Sprintf(" (down: missed %d rebuilt %d badcrc %d expired %d, srv %d%%; up: missed %d rebuilt %d)",
					st.Missed, st.Recovered, st.BadCRC, st.Expired, ss.Pct, ss.Missed, ss.Recovered)
			}
			if n < size {
				line += fmt.Sprintf("(timeout after %d MB)", n>>20)
			}
			e.cli.Close()
			e.srv.Close()
		}
		t.Log(line)
	}
}

// ccVariants: TIDAL_PERF_CC=cubic,bbr,bbr+fec picks what to compare.
func ccVariants() []string {
	if v := os.Getenv("TIDAL_PERF_CC"); v != "" {
		return strings.Split(v, ",")
	}
	return []string{"cubic", "bbr", "bbr+fec"}
}

func perfLosses() []float64 {
	if os.Getenv("TIDAL_PERF_LOSS") == "5" {
		return []float64{0.05}
	}
	return []float64{0, 0.01, 0.05, 0.10}
}
