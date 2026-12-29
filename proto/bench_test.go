package proto

import (
	"io"
	"testing"
	"time"
)

func BenchmarkUDPSessionLoopback(b *testing.B) {
	for _, pct := range []int{0, 30} {
		b.Run(map[int]string{0: "noFEC", 30: "FEC30"}[pct], func(b *testing.B) {
			cfg := FECConfig{KMax: 10, RepairPct: pct, Flush: 10 * time.Millisecond}
			rx := NewUDPSession(1, cfg, func() int { return 1100 }, func([]byte) error { return nil }, func([]byte) {})
			tx := NewUDPSession(1, cfg, func() int { return 1100 }, func(dg []byte) error { rx.Receive(dg); return nil }, nil)
			p := make([]byte, 1000)
			b.SetBytes(1000)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				tx.Send(p)
			}
		})
	}
}

func BenchmarkFrameWriter(b *testing.B) {
	fw := &FrameWriter{W: io.Discard}
	p := make([]byte, 32*1024)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		fw.Write(p)
	}
}
