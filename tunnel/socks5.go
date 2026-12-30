package tunnel

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

// SOCKS5 is a no-auth SOCKS5 inbound (CONNECT + UDP ASSOCIATE) feeding a Client.
type SOCKS5 struct {
	Client *Client
	ln     net.Listener
	Logf   func(string, ...any)
}

func (s *SOCKS5) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	if s.Logf == nil {
		s.Logf = log.Printf
	}
	return nil
}

func (s *SOCKS5) Addr() net.Addr { return s.ln.Addr() }
func (s *SOCKS5) Close() error   { return s.ln.Close() }

func (s *SOCKS5) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func socksReply(c net.Conn, rep byte, bind proto.Addr) {
	b := bind.Append([]byte{5, rep, 0})
	c.Write(b)
}

func (s *SOCKS5) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	var req [3]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	dst, err := proto.ReadAddr(c)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch req[1] {
	case 1: // CONNECT
		rs, err := s.Client.DialTCP(ctx, dst)
		if err != nil {
			s.Logf("tidal: connect %s: %v", dst, err)
			socksReply(c, 5, proto.Addr{Host: "0.0.0.0"})
			return
		}
		socksReply(c, 0, proto.Addr{Host: "0.0.0.0"})
		c.SetDeadline(time.Time{})
		var wg sync.WaitGroup
		wg.Add(2)
		ts := rs
		go func() {
			defer wg.Done()
			if _, err := io.Copy(ts, c); err == nil {
				ts.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			io.Copy(c, ts)
			if tc, ok := c.(*net.TCPConn); ok {
				tc.CloseWrite()
			}
		}()
		wg.Wait()
		ts.Close()
	case 3: // UDP ASSOCIATE
		s.handleUDP(ctx, c)
	default:
		socksReply(c, 7, proto.Addr{Host: "0.0.0.0"})
	}
}

func (s *SOCKS5) handleUDP(ctx context.Context, c net.Conn) {
	lip := c.LocalAddr().(*net.TCPAddr).IP
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: lip})
	if err != nil {
		socksReply(c, 1, proto.Addr{Host: "0.0.0.0"})
		return
	}
	defer pc.Close()
	tuneUDP(pc)
	var cmu sync.Mutex
	var peer *net.UDPAddr
	assoc, err := s.Client.OpenUDP(ctx, func(src proto.Addr, p []byte) {
		cmu.Lock()
		to := peer
		cmu.Unlock()
		if to == nil {
			return
		}
		b := src.Append([]byte{0, 0, 0})
		pc.WriteToUDP(append(b, p...), to)
	})
	if err != nil {
		s.Logf("tidal: udp assoc: %v", err)
		socksReply(c, 1, proto.Addr{Host: "0.0.0.0"})
		return
	}
	defer assoc.Close()
	socksReply(c, 0, proto.AddrFromUDP(pc.LocalAddr().(*net.UDPAddr)))
	c.SetDeadline(time.Time{})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 4 || buf[2] != 0 { // fragmentation unsupported
				continue
			}
			dst, an, err := proto.DecodeAddr(buf[3:n])
			if err != nil {
				continue
			}
			cmu.Lock()
			peer = from
			cmu.Unlock()
			assoc.WriteTo(append([]byte(nil), buf[3+an:n]...), dst)
		}
	}()
	done := assoc.Done()
	tcpDone := make(chan struct{})
	go func() {
		io.Copy(io.Discard, c)
		close(tcpDone)
	}()
	select {
	case <-done:
	case <-tcpDone:
	}
}
