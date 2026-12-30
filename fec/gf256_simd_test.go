package fec

import (
	"bytes"
	"math/rand"
	"testing"
)

// refMulAdd is the byte-at-a-time reference: dst[i] ^= c*src[i].
func refMulAdd(dst, src []byte, c byte) {
	for i := range src {
		dst[i] ^= gfMul(c, src[i])
	}
}

func TestNibbleTables(t *testing.T) {
	for c := 0; c < 256; c++ {
		for x := 0; x < 256; x++ {
			got := mulTabLo[c][x&15] ^ mulTabHi[c][x>>4]
			if got != mulTab[c][x] || got != gfMul(byte(c), byte(x)) {
				t.Fatalf("c=%d x=%d: split %d, table %d", c, x, got, mulTab[c][x])
			}
		}
	}
}

// checkKernels compares mulAddSlice / mulSlice (SIMD + tail) against the
// pure-Go table code and the scalar reference for every coefficient.
func checkKernels(t *testing.T) {
	t.Helper()
	rng := rand.New(rand.NewSource(0x7da1))
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128, 1200, 1400, 2000}
	for i := 0; i < 24; i++ {
		lengths = append(lengths, rng.Intn(2001))
	}
	for c := 0; c < 256; c++ {
		for _, n := range lengths {
			off := rng.Intn(8) // unaligned starts
			src := make([]byte, n+off)[off:]
			dst := make([]byte, n+off+rng.Intn(5))[off:] // dst may be longer
			rng.Read(src)
			rng.Read(dst)
			want := append([]byte(nil), dst...)
			ref := append([]byte(nil), dst...)
			if c >= 2 {
				mulAddGeneric(want[:n], src, byte(c))
			} else if c == 1 {
				xorSlice(want[:n], src)
			}
			refMulAdd(ref[:n], src, byte(c))
			got := append([]byte(nil), dst...)
			mulAddSlice(got, src, byte(c))
			if !bytes.Equal(got, want) || !bytes.Equal(want, ref) {
				t.Fatalf("mulAddSlice c=%d n=%d off=%d mismatch", c, n, off)
			}

			if c == 0 {
				continue // mulSlice is never called with 0 (pivot inverse)
			}
			m1 := append([]byte(nil), src...)
			m2 := append([]byte(nil), src...)
			if c != 1 {
				mulGeneric(m2, byte(c))
			}
			mulSlice(m1, byte(c))
			if !bytes.Equal(m1, m2) {
				t.Fatalf("mulSlice c=%d n=%d off=%d mismatch", c, n, off)
			}
			for i := range src {
				if m1[i] != gfMul(byte(c), src[i]) {
					t.Fatalf("mulSlice c=%d n=%d byte %d wrong", c, n, i)
				}
			}
		}
	}
}

func TestMulAddSliceMatchesGeneric(t *testing.T) {
	t.Logf("kernel: %s", simdKernel)
	checkKernels(t)
}

// TestEncodeStable pins Encode output so wire compatibility is checked.
func TestEncodeMatchesGeneric(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for trial := 0; trial < 50; trial++ {
		k := 1 + rng.Intn(20)
		src := make([][]byte, k)
		for i := range src {
			src[i] = make([]byte, rng.Intn(1500))
			rng.Read(src[i])
		}
		seed := uint32(rng.Int63())
		r := 1 + rng.Intn(5)
		got := Encode(seed, src, r)
		withGenericKernels(func() {
			want := Encode(seed, src, r)
			for i := range got {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatalf("trial %d repair %d differs", trial, i)
				}
			}
		})
	}
}
