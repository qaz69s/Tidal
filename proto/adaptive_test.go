package proto

import (
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// adPair connects two sessions with independent random loss per direction.
type adPair struct {
	a, b       *UDPSession
	mu         sync.Mutex
	lossAB     float64
	lossBA     float64
	gotA, gotB atomic.Int64
}

func newAdPair(cfg FECConfig) *adPair {
	p := &adPair{}
	maxDG := func() int { return 1100 }
	var a, b *UDPSession
	drop := func(rate *float64) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return rand.Float64() < *rate
	}
	a = NewUDPSession(1, cfg, maxDG, func(dg []byte) error {
		if !drop(&p.lossAB) {
			c := append([]byte(nil), dg...)
			go b.Receive(c)
		}
		return nil
	}, func([]byte) { p.gotB.Add(1) })
	b = NewUDPSession(1, cfg, maxDG, func(dg []byte) error {
		if !drop(&p.lossBA) {
			c := append([]byte(nil), dg...)
			go a.Receive(c)
		}
		return nil
	}, func([]byte) { p.gotA.Add(1) })
	p.a, p.b = a, b
	return p
}

func (p *adPair) setLoss(ab, ba float64) {
	p.mu.Lock()
	p.lossAB, p.lossBA = ab, ba
	p.mu.Unlock()
}

// run sends n packets each way at ~ one per gap and returns delivery ratios.
func (p *adPair) run(n int, gap time.Duration) (float64, float64) {
	a0, b0 := p.gotA.Load(), p.gotB.Load()
	pkt := make([]byte, 300)
	for i := 0; i < n; i++ {
		p.a.Send(pkt)
		p.b.Send(pkt)
		time.Sleep(gap)
	}
	p.a.Flush()
	p.b.Flush()
	time.Sleep(100 * time.Millisecond)
	return float64(p.gotB.Load()-b0) / float64(n), float64(p.gotA.Load()-a0) / float64(n)
}

func TestAdaptivePctFormula(t *testing.T) {
	for _, c := range []struct {
		p      float64
		lo, hi int
	}{{0, 10, 10}, {0.01, 15, 20}, {0.05, 25, 35}, {0.10, 35, 45}, {0.30, 60, 100}} {
		got := AdaptivePct(c.p, 10, 10, 100)
		if got < c.lo || got > c.hi {
			t.Errorf("p=%.2f pct=%d want %d..%d", c.p, got, c.lo, c.hi)
		}
	}
}

func TestFECConfigAdaptiveWire(t *testing.T) {
	c := FECConfig{KMax: 10, RepairPct: 30, Flush: 10 * time.Millisecond, Adaptive: true}
	b := c.Bytes()
	got := FECConfigFrom([3]byte(b))
	if !got.Adaptive || got.RepairPct != 30 || got.KMax != 10 {
		t.Fatalf("roundtrip: %+v", got)
	}
	// an old (v0.3) peer just sees pct>100 and clamps to 100: still works, no adaptation
	if int(b[1]) <= 100 {
		t.Fatal("flag not set")
	}
}

func TestAdaptiveFEC(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	p := newAdPair(FECConfig{KMax: 10, RepairPct: 30, Flush: 5 * time.Millisecond, Adaptive: true})
	defer p.a.Close()
	defer p.b.Close()

	// phase 1: clean link -> pct should fall to the floor
	p.setLoss(0, 0)
	p.run(1500, time.Millisecond)
	if pct := p.a.Stats.CurPct.Load(); pct > 15 {
		t.Fatalf("clean link: pct %d, want <=15", pct)
	}
	cleanPct := p.a.Stats.CurPct.Load()

	// phase 2: 15% loss on a->b only -> a raises pct, b stays low
	p.setLoss(0.15, 0)
	p.run(1500, time.Millisecond)
	ra, _ := p.run(1500, time.Millisecond)
	pa, pb := p.a.Stats.CurPct.Load(), p.b.Stats.CurPct.Load()
	t.Logf("clean pct %d; 15%% loss a->b: a pct %d (loss est %d‰), b pct %d, delivery a->b %.3f",
		cleanPct, pa, p.a.Stats.LossPermille.Load(), pb, ra)
	if pa < 40 || pb > 15 {
		t.Fatalf("pct did not adapt per direction: a %d b %d", pa, pb)
	}
	if ra < 0.97 {
		t.Fatalf("delivery under 15%% loss too low: %.3f", ra)
	}

	// phase 3: loss goes away -> pct comes back down
	p.setLoss(0, 0)
	for i := 0; i < 8 && p.a.Stats.CurPct.Load() > 15; i++ {
		p.run(1000, time.Millisecond)
	}
	if pct := p.a.Stats.CurPct.Load(); pct > 15 {
		t.Fatalf("pct did not recover: %d", pct)
	}
}

// Fixed 30% vs adaptive under 20% loss.
func TestAdaptiveBeatsFixedUnderHeavyLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	res := map[bool]float64{}
	for _, ad := range []bool{false, true} {
		p := newAdPair(FECConfig{KMax: 10, RepairPct: 30, Flush: 5 * time.Millisecond, Adaptive: ad})
		p.setLoss(0.20, 0.20)
		p.run(1000, time.Millisecond) // warm-up
		r, _ := p.run(2000, time.Millisecond)
		res[ad] = r
		p.a.Close()
		p.b.Close()
	}
	t.Logf("20%% loss: fixed 30%% -> %.3f, adaptive -> %.3f", res[false], res[true])
	if res[true] < res[false]+0.03 || res[true] < 0.95 {
		t.Fatalf("adaptive not better: fixed %.3f adaptive %.3f", res[false], res[true])
	}
}
