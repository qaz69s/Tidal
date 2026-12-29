package fec

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestGF(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inv %d", a)
		}
	}
}

func mkSources(rng *rand.Rand, k int) [][]byte {
	s := make([][]byte, k)
	for i := range s {
		s[i] = make([]byte, 1+rng.Intn(1200))
		rng.Read(s[i])
	}
	return s
}

func TestRecoverAllPatterns(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 2000; trial++ {
		k := 1 + rng.Intn(16)
		r := 1 + rng.Intn(6)
		src := mkSources(rng, k)
		bid := rng.Uint32()
		rep := Encode(bid, src, r)
		d := NewDecoder(bid)
		lost := map[int]bool{}
		nLost := rng.Intn(r + 1)
		for len(lost) < nLost && len(lost) < k {
			lost[rng.Intn(k)] = true
		}
		for i, s := range src {
			if !lost[i] {
				d.AddSource(i, s)
			}
		}
		for j, s := range rep {
			d.AddRepair(k+j, k, s)
		}
		got, err := d.TryRecover()
		if err != nil {
			t.Fatalf("trial %d k=%d r=%d lost=%d: %v", trial, k, r, nLost, err)
		}
		for i := range lost {
			if !bytes.Equal(got[i][:len(src[i])], src[i]) {
				t.Fatalf("mismatch trial %d idx %d", trial, i)
			}
		}
	}
}

func TestRepairLossToo(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	ok, total := 0, 0
	for trial := 0; trial < 20000; trial++ {
		k, r := 10, 3
		src := mkSources(rng, k)
		bid := uint32(trial)
		rep := Encode(bid, src, r)
		d := NewDecoder(bid)
		recvd, srcRecvd := 0, 0
		for i, s := range src {
			if rng.Float64() > 0.1 {
				d.AddSource(i, s)
				recvd++
				srcRecvd++
			}
		}
		for j, s := range rep {
			if rng.Float64() > 0.1 {
				d.AddRepair(k+j, k, s)
				recvd++
			}
		}
		if recvd < k {
			continue
		}
		total++
		if srcRecvd == k {
			ok++
			continue
		}
		if _, err := d.TryRecover(); err == nil {
			ok++
		}
	}
	// Cauchy construction is MDS: every decodable block must decode
	if ok != total {
		t.Fatalf("recover ratio %d/%d", ok, total)
	}
	t.Logf("recovered %d/%d decodable blocks", ok, total)
}

func BenchmarkEncode(b *testing.B) {
	b.ReportAllocs()
	rng := rand.New(rand.NewSource(1))
	src := mkSources(rng, 16)
	b.SetBytes(16 * 600)
	for i := 0; i < b.N; i++ {
		Encode(uint32(i), src, 4)
	}
}
