package proto

import (
	"bytes"
	"io"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func TestAddr(t *testing.T) {
	for _, s := range []string{"1.2.3.4:80", "[2001:db8::1]:443", "example.com:53"} {
		a, err := ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		b := a.Append(nil)
		got, n, err := DecodeAddr(append(b, 9, 9))
		if err != nil || n != len(b) || got != a {
			t.Fatalf("%s: %v %v %d", s, got, err, n)
		}
		got2, err := ReadAddr(bytes.NewReader(b))
		if err != nil || got2 != a {
			t.Fatalf("read %s: %v", s, err)
		}
	}
}

func TestAuth(t *testing.T) {
	now := time.Now()
	rc := NewReplayCache()
	req := BuildAuth("pw", now, 0, 100)
	if err := VerifyAuth(bytes.NewReader(req), "pw", now, rc); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuth(bytes.NewReader(req), "pw", now, rc); err != ErrAuthReplay {
		t.Fatalf("replay: %v", err)
	}
	if err := VerifyAuth(bytes.NewReader(BuildAuth("x", now, 0, 0)), "pw", now, rc); err != ErrAuthBad {
		t.Fatalf("bad: %v", err)
	}
	if err := VerifyAuth(bytes.NewReader(BuildAuth("pw", now.Add(-5*time.Minute), 0, 0)), "pw", now, rc); err != ErrAuthExpired {
		t.Fatalf("expired: %v", err)
	}
}

func TestFramePadding(t *testing.T) {
	ps, err := ParsePaddingScheme(DefaultPaddingScheme)
	if err != nil || ps.Stop != 8 {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	var wire bytes.Buffer
	fw := &FrameWriter{W: &wire, Scheme: ps}
	var want []byte
	var sizes []int
	for i := 0; i < 20; i++ {
		p := make([]byte, rng.Intn(3000))
		rng.Read(p)
		want = append(want, p...)
		before := wire.Len()
		fw.Write(p)
		sizes = append(sizes, wire.Len()-before)
	}
	if sizes[0] < 30 {
		t.Fatalf("first write not padded: %d", sizes[0])
	}
	got, err := io.ReadAll(&FrameReader{R: &wire})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("roundtrip err=%v len %d/%d", err, len(got), len(want))
	}
	t.Logf("wire sizes of first writes: %v", sizes[:8])
}

// pipe two sessions with a lossy link
func lossyPair(cfg FECConfig, loss float64, seed int64) (*UDPSession, *[][]byte, *sync.Mutex) {
	var mu sync.Mutex
	var got [][]byte
	rng := rand.New(rand.NewSource(seed))
	var rx *UDPSession
	rx = NewUDPSession(7, cfg, func() int { return 1200 }, func([]byte) error { return nil }, func(b []byte) {
		mu.Lock()
		got = append(got, b)
		mu.Unlock()
	})
	var lmu sync.Mutex
	tx := NewUDPSession(7, cfg, func() int { return 1200 }, func(dg []byte) error {
		lmu.Lock()
		drop := rng.Float64() < loss
		lmu.Unlock()
		if !drop {
			c := append([]byte(nil), dg...)
			rx.Receive(c)
		}
		return nil
	}, nil)
	return tx, &got, &mu
}

func TestUDPSessionFragment(t *testing.T) {
	tx, got, mu := lossyPair(DefaultFEC, 0, 1)
	big := make([]byte, 5000)
	rand.Read(big)
	if err := tx.Send(big); err != nil {
		t.Fatal(err)
	}
	tx.Flush()
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 1 || !bytes.Equal((*got)[0], big) {
		t.Fatalf("fragment reassembly failed: %d", len(*got))
	}
	if err := tx.Send(make([]byte, 20000)); err != ErrTooBig {
		t.Fatalf("expected too big, got %v", err)
	}
}

func deliveryRate(t *testing.T, cfg FECConfig, loss float64) float64 {
	tx, got, mu := lossyPair(cfg, loss, 42)
	const N = 5000
	for i := 0; i < N; i++ {
		p := make([]byte, 50+i%900)
		p[0] = byte(i)
		tx.Send(p)
	}
	tx.Flush()
	mu.Lock()
	defer mu.Unlock()
	return float64(len(*got)) / N
}

func TestFECImprovesDelivery(t *testing.T) {
	off := deliveryRate(t, FECConfig{KMax: 10, RepairPct: 0, Flush: time.Millisecond}, 0.1)
	on := deliveryRate(t, FECConfig{KMax: 10, RepairPct: 30, Flush: 50 * time.Millisecond}, 0.1)
	t.Logf("10%% loss: no FEC %.4f, FEC 10+3 %.4f", off, on)
	if on < 0.98 || on <= off {
		t.Fatalf("FEC not effective: off=%.4f on=%.4f", off, on)
	}
}

func TestSchemePush(t *testing.T) {
	custom := "stop=2\n0=50-60\n1=200-300"
	ps, err := ParsePaddingScheme(custom)
	if err != nil {
		t.Fatal(err)
	}
	b := AppendSchemePush(nil, ps, 16, 128)
	got, err := ReadPadScheme(bytes.NewReader(b))
	if err != nil || got == nil || got.Text() != custom || got.Stop != 2 {
		t.Fatalf("push roundtrip: %v %v", got, err)
	}
	// an old client just skips it
	if err := SkipPad(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	// plain random padding carries no scheme
	plain := AppendPad(nil, 16, 128)
	if got, err := ReadPadScheme(bytes.NewReader(plain)); err != nil || got != nil {
		t.Fatalf("plain pad: %v %v", got, err)
	}
	if _, err := ParsePaddingScheme("stop=100000"); err == nil {
		t.Fatal("huge stop accepted")
	}
}
