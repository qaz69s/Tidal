package fec

import (
	"math/rand"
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
