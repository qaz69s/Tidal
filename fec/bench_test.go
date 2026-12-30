package fec

import (
	"math/rand"
	"strconv"
	"testing"
)

func BenchmarkDecode3of10(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	src := make([][]byte, 10)
	for i := range src {
		src[i] = make([]byte, 1000)
		rng.Read(src[i])
	}
	rep := Encode(1, src, 3)
	b.SetBytes(10 * 1000)
	for i := 0; i < b.N; i++ {
		d := NewDecoder(1)
		for j := 3; j < 10; j++ {
			d.AddSource(j, src[j])
		}
		for j, r := range rep {
			d.AddRepair(10+j, 10, r)
		}
		if _, err := d.TryRecover(); err != nil {
			b.Fatal(err)
		}
	}
}

func benchMulAdd(b *testing.B, n int) {
	rng := rand.New(rand.NewSource(1))
	src := make([]byte, n)
	dst := make([]byte, n)
	rng.Read(src)
	rng.Read(dst)
	b.SetBytes(int64(n))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mulAddSlice(dst, src, byte(i%254)+2)
	}
}

func BenchmarkMulAddSlice(b *testing.B) {
	for _, n := range []int{64, 1200, 1400, 8192} {
		b.Run(strconv.Itoa(n), func(b *testing.B) { benchMulAdd(b, n) })
	}
}
