package pktfec

import (
	"crypto/rand"
	"math/big"
	mrand "math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// lossy drops a fraction of the packets it writes.
type lossy struct {
	*net.UDPConn
	loss    float64
	dropped atomic.Int64
	sent    atomic.Int64
}

func (l *lossy) WriteTo(b []byte, a net.Addr) (int, error) {
	if mrand.Float64() < l.loss {
		l.dropped.Add(1)
		return len(b), nil
	}
	l.sent.Add(1)
	return l.UDPConn.WriteTo(b, a)
}

func pair(t *testing.T, loss float64, opt Options) (*Conn, *Conn, *lossy) {
	a, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	b, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	a.SetReadBuffer(8 << 20)
	b.SetReadBuffer(8 << 20)
	la := &lossy{UDPConn: a, loss: loss}
	opt.Initiator = true
	ca := New(la, "pw", opt)
	opt.Initiator = false
	cb := New(b, "pw", opt)
	t.Cleanup(func() { ca.Close(); cb.Close() })
	return ca, cb, la
}

func TestRecover(t *testing.T) {
	for _, loss := range []float64{0.01, 0.05, 0.10} {
		ca, cb, la := pair(t, loss, Options{Fixed: true, StartPct: 30})
		// handshake: initiator reports, receiver answers
		ca.WriteTo([]byte("hello"), cb.LocalAddr())
		go func() {
			buf := make([]byte, 2000)
			for {
				if _, _, err := ca.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
		got := map[string]bool{}
		done := make(chan struct{})
		go func() {
			buf := make([]byte, 2000)
			for {
				cb.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := cb.ReadFrom(buf)
				if err != nil {
					close(done)
					return
				}
				got[string(buf[:n])] = true
			}
		}()
		time.Sleep(600 * time.Millisecond) // reports exchanged
		la.dropped.Store(0)
		const N = 5000
		sentSet := make([]string, 0, N)
		for i := 0; i < N; i++ {
			sz, _ := rand.Int(rand.Reader, big.NewInt(1200))
			p := make([]byte, 20+sz.Int64())
			rand.Read(p)
			p[0] = 0x40 | p[0]&0x3f // even QUIC-short-header-looking ones must pass
			sentSet = append(sentSet, string(p))
			ca.WriteTo(p, cb.LocalAddr())
			if i%20 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
		<-done
		miss := 0
		for _, s := range sentSet {
			if !got[s] {
				miss++
			}
		}
		st := cb.Stats()
		t.Logf("loss %.0f%%: dropped %d (incl. repairs), recovered %d, still missing %d of %d", loss*100, la.dropped.Load(), st.Recovered, miss, N)
		if float64(miss) > float64(N)*loss*0.3 {
			t.Errorf("too many unrecovered: %d", miss)
		}
	}
}

func TestTargetPctFloor(t *testing.T) {
	o := Options{MinPct: 2, MaxPct: 50, LossFloor: 0.005}
	for _, c := range []struct {
		loss float64
		want int
	}{{0, 0}, {0.004, 0}, {0.005, 0}, {0.006, 2}, {0.01, 3}, {0.05, 9}, {0.9, 50}} {
		if got := targetPct(c.loss, o); got != c.want {
			t.Errorf("loss %v: %d, want %d", c.loss, got, c.want)
		}
	}
	// defaults keep the v0.8 behaviour
	d := Options{MaxPct: 50}
	for _, c := range []struct {
		loss float64
		want int
	}{{0, 0}, {0.001, 0}, {0.0011, 2}, {0.01, 3}, {0.1, 16}} {
		if got := targetPct(c.loss, d); got != c.want {
			t.Errorf("default loss %v: %d, want %d", c.loss, got, c.want)
		}
	}
}

func TestTune(t *testing.T) {
	a, _ := net.ListenPacket("udp", "127.0.0.1:0")
	c := New(a, "pw", Options{Initiator: true})
	defer c.Close()
	tu := NoTuning()
	tu.K, tu.Flush, tu.MinPct, tu.MaxPct, tu.LossFloor = 16, 5*time.Millisecond, 4, 30, 0.005
	c.Tune(tu)
	o := c.Options()
	if o.K != 16 || o.Flush != 5*time.Millisecond || o.MinPct != 4 || o.MaxPct != 30 || o.LossFloor != 0.005 {
		t.Fatalf("%+v", o)
	}
	c.Tune(NoTuning())
	if c.Options() != o {
		t.Fatal("NoTuning changed options")
	}
	tu = NoTuning()
	tu.K, tu.MinPct = 500, 90
	c.Tune(tu)
	if o := c.Options(); o.K != 64 || o.MinPct != o.MaxPct {
		t.Fatalf("clamp: %+v", o)
	}
}

// The repair ratio rising in the middle of a block must not index past the
// copies kept so far (v0.8.2–v0.9.1 server panic: index out of range).
func TestPctRisesMidBlock(t *testing.T) {
	a, _ := net.ListenPacket("udp", "127.0.0.1:0")
	b, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer b.Close()
	c := New(a, "pw", Options{})
	defer c.Close()
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	c.mu.Lock()
	p := c.peerLocked(b.LocalAddr(), true)
	p.remote = true
	for round := 0; round < 3; round++ {
		p.pct = 0
		for i := 0; i < 5; i++ {
			c.sentLocked(pkt, b.LocalAddr())
		}
		p.pct = 30
		for i := 0; i < 5; i++ {
			c.sentLocked(pkt, b.LocalAddr())
		}
		c.flushLocked(p)
		// a whole block at the new ratio gets repairs
		for i := 0; i < 8; i++ {
			c.sentLocked(pkt, b.LocalAddr())
		}
		if len(p.src) != len(p.crcs) {
			t.Fatalf("src %d crcs %d", len(p.src), len(p.crcs))
		}
		c.flushLocked(p)
	}
	c.mu.Unlock()
}
