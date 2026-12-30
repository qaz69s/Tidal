package pktfec

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func gsoOOB(seg int) []byte {
	b := make([]byte, syscall.CmsgSpace(2))
	h := (*syscall.Cmsghdr)(unsafePointer(&b[0]))
	h.Level, h.Type = syscall.IPPROTO_UDP, 103
	h.SetLen(syscall.CmsgLen(2))
	binary.NativeEndian.PutUint16(b[syscall.CmsgLen(0):], uint16(seg))
	return b
}

// QUIC-style use of OOBConn: GSO writes and recvmmsg reads, with FEC control
// packets flowing both ways. Every data packet arrives once and no control
// packet leaks into the batch.
func TestOOBConnBatchGSO(t *testing.T) {
	su, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	cu, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	srv := New(su, "pw", Options{}).PacketConn().(*OOBConn)
	cli := New(cu, "pw", Options{Initiator: true}).PacketConn().(*OOBConn)
	defer srv.Close()
	defer cli.Close()
	if gsoSize(gsoOOB(1200)) != 1200 {
		t.Fatal("gsoSize")
	}
	const seg, total = 1200, 640
	got := make(chan int, total)
	go func() {
		ms := make([]ipv4.Message, 8)
		for i := range ms {
			ms[i].Buffers = [][]byte{make([]byte, 2048)}
			ms[i].OOB = make([]byte, 128)
		}
		for {
			n, err := srv.ReadBatch(ms, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				p := ms[i].Buffers[0][:ms[i].N]
				if p[0] != 0xc1 || len(p) != seg {
					t.Errorf("leaked or bad packet: len %d first %x", len(p), p[0])
				}
				got <- int(binary.BigEndian.Uint32(p[1:]))
			}
		}
	}()
	sa := su.LocalAddr().(*net.UDPAddr)
	buf := make([]byte, 4*seg)
	for i := 0; i < total; i += 4 {
		for j := 0; j < 4; j++ {
			p := buf[j*seg : (j+1)*seg]
			p[0] = 0xc1
			binary.BigEndian.PutUint32(p[1:], uint32(i+j))
		}
		if _, _, err := cli.WriteMsgUDP(buf, gsoOOB(seg), sa); err != nil {
			t.Skip("no GSO here:", err)
		}
		time.Sleep(200 * time.Microsecond)
	}
	seen := map[int]bool{}
	deadline := time.After(3 * time.Second)
	for len(seen) < total {
		select {
		case v := <-got:
			seen[v] = true
		case <-deadline:
			t.Fatalf("got %d of %d", len(seen), total)
		}
	}
	if st := cli.Stats(); st.Reports == 0 {
		t.Fatalf("client sent no reports: %+v", st)
	}
}
