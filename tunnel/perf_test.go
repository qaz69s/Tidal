package tunnel

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

// TestPerfUDPRate: paced UDP through SOCKS5->Tidal->sink; reports delivery at several rates.
// Run: TIDAL_PERF=1 go test -run PerfUDP -v ./tunnel
func TestPerfUDPRate(t *testing.T) {
	if os.Getenv("TIDAL_PERF") == "" {
		t.Skip("set TIDAL_PERF=1")
	}
	for _, pct := range []int{0, 30} {
		for _, mbps := range []int{200, 400, 600, 800} {
			e := setup(t, "s", "s", proto.FECConfig{KMax: 10, RepairPct: pct, Flush: 10 * time.Millisecond})
			sink, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			sink.SetReadBuffer(16 << 20)
			var got atomic.Int64
			go func() {
				buf := make([]byte, 65535)
				for {
					_, _, err := sink.ReadFromUDP(buf)
					if err != nil {
						return
					}
					got.Add(1)
				}
			}()
			c := socksConnect(t, e.socks.Addr().String(), "0.0.0.0:0", 3)
			bind, _ := proto.ReadAddr(c)
			ba, _ := net.ResolveUDPAddr("udp", bind.String())
			uc, _ := net.DialUDP("udp", nil, ba)
			uc.SetWriteBuffer(16 << 20)
			dst, _ := proto.ParseAddr(sink.LocalAddr().String())
			const size = 1000
			const batch = 16
			pkt := append(dst.Append([]byte{0, 0, 0}), make([]byte, size)...)
			pps := mbps * 1e6 / 8 / size
			dur := 2 * time.Second
			n := int(float64(pps)*dur.Seconds()) / batch * batch
			start := time.Now()
			for i := 0; i < n; i += batch {
				for j := 0; j < batch; j++ {
					uc.Write(pkt)
				}
				due := start.Add(time.Duration(float64(i+batch) / float64(pps) * float64(time.Second)))
				if d := time.Until(due); d > 0 {
					time.Sleep(d)
				}
			}
			time.Sleep(300 * time.Millisecond)
			rate := float64(got.Load()) / float64(n) * 100
			fmt.Printf("PERF udp fec=%d%% offered=%dMbps delivered=%.2f%%\n", pct, mbps, rate)
			uc.Close()
			c.Close()
			sink.Close()
			e.socks.Close()
			e.cli.Close()
			e.srv.Close()
		}
	}
}
