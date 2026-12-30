package tunnel

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

func BenchmarkTCPThroughput(b *testing.B) {
	for _, m := range []string{ModeQUIC, ModeTCP} {
		b.Run(m, func(b *testing.B) { benchTCP(b, setupMode(b, "s", "s", proto.DefaultFEC, m, false)) })
	}
}

func benchTCP(b *testing.B, e *env) {
	// sink server
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	done := make(chan int64, 1)
	go func() {
		c, _ := ln.Accept()
		n, _ := io.Copy(io.Discard, c)
		c.Close()
		done <- n
	}()
	c := socksConnectB(b, e.socks.Addr().String(), ln.Addr().String())
	buf := make([]byte, 64*1024)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Write(buf)
	}
	c.(*net.TCPConn).CloseWrite()
	<-done
	c.Close()
}

func BenchmarkUDPThroughput(b *testing.B) {
	for _, pct := range []int{0, 30} {
		b.Run(map[int]string{0: "noFEC", 30: "FEC30"}[pct], func(b *testing.B) {
			e := setupBFEC(b, proto.FECConfig{KMax: 10, RepairPct: pct, Flush: 10 * time.Millisecond})
			sink, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			sink.SetReadBuffer(8 << 20)
			defer sink.Close()
			var got int64
			go func() {
				buf := make([]byte, 65535)
				for {
					n, _, err := sink.ReadFromUDP(buf)
					if err != nil {
						return
					}
					got += int64(n)
				}
			}()
			c := socksConnectB(b, e.socks.Addr().String(), "0.0.0.0:0", 3)
			defer c.Close()
			bind, _ := proto.ReadAddr(c)
			ba, _ := net.ResolveUDPAddr("udp", bind.String())
			uc, _ := net.DialUDP("udp", nil, ba)
			uc.SetWriteBuffer(8 << 20)
			dst, _ := proto.ParseAddr(sink.LocalAddr().String())
			pkt := append(dst.Append([]byte{0, 0, 0}), make([]byte, 1000)...)
			b.SetBytes(1000)
			b.ResetTimer()
			start := time.Now()
			for i := 0; i < b.N; i++ {
				uc.Write(pkt)
				if i%64 == 63 {
					time.Sleep(50 * time.Microsecond) // avoid local socket overflow
				}
			}
			time.Sleep(300 * time.Millisecond)
			el := time.Since(start).Seconds()
			b.ReportMetric(float64(got)/float64(int64(b.N)*1000)*100, "%delivered")
			b.ReportMetric(float64(got)*8/el/1e6, "Mbps_delivered")
			uc.Close()
		})
	}
}

// BenchmarkPktFECThroughput is QUIC with packet FEC on both ends.
func BenchmarkPktFECThroughput(b *testing.B) {
	withOpts(b, nil, func(c *ClientConfig) { c.PktFEC = true })
	benchTCP(b, setupMode(b, "s", "s", proto.DefaultFEC, ModeQUIC, false))
}
