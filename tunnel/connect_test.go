package tunnel

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

func closedPort(t *testing.T) proto.Addr {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().(*net.TCPAddr)
	ln.Close()
	return proto.Addr{Host: "127.0.0.1", Port: uint16(a.Port)}
}

func TestOptimisticConnect(t *testing.T) {
	for _, mode := range []string{ModeQUIC, ModeTCP} {
		t.Run(mode, func(t *testing.T) {
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, mode, false)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// data written right after DialTCP reaches the target
			echo := tcpEcho(t)
			h, p, _ := net.SplitHostPort(echo)
			port, _ := net.LookupPort("tcp", p)
			s, err := e.cli.DialTCP(ctx, proto.Addr{Host: h, Port: uint16(port)})
			if err != nil {
				t.Fatal(err)
			}
			s.Write([]byte("hello"))
			b := make([]byte, 5)
			s.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(s, b); err != nil || string(b) != "hello" {
				t.Fatalf("%q %v", b, err)
			}
			s.Close()

			// a refused target: DialTCP succeeds, the first Read reports it
			s, err = e.cli.DialTCP(ctx, closedPort(t))
			if err != nil {
				t.Fatalf("lazy dial failed early: %v", err)
			}
			s.Write([]byte("x"))
			s.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := s.Read(b); err == nil || !strings.Contains(err.Error(), "refused") {
				t.Fatalf("want refused, got %v", err)
			}
			s.Close()

			// the client stays usable afterwards
			s, err = e.cli.DialTCP(ctx, proto.Addr{Host: h, Port: uint16(port)})
			if err != nil {
				t.Fatal(err)
			}
			s.Write([]byte("again"))
			s.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(s, b); err != nil || string(b) != "again" {
				t.Fatalf("%q %v", b, err)
			}
			s.Close()
		})
	}
}

func TestWaitConnect(t *testing.T) {
	withOpts(t, nil, func(c *ClientConfig) { c.WaitConnect = true })
	e := setupMode(t, "secret", "secret", proto.DefaultFEC, ModeQUIC, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := e.cli.DialTCP(ctx, closedPort(t)); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("want refused at dial, got %v", err)
	}
}
