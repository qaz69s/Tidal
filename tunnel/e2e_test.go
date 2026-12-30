package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

func quiet(string, ...any) {}

var (
	testServerOpt func(*ServerConfig)
	testClientOpt func(*ClientConfig)
)

func withOpts(t testing.TB, so func(*ServerConfig), co func(*ClientConfig)) {
	testServerOpt, testClientOpt = so, co
	t.Cleanup(func() { testServerOpt, testClientOpt = nil, nil })
}

type env struct {
	srv   *Server
	cli   *Client
	socks *SOCKS5
	sLoss *LossHook
	cLoss *LossHook
}

func setup(t testing.TB, password, cliPassword string, fec proto.FECConfig) *env {
	return setupMode(t, password, cliPassword, fec, ModeAuto, false)
}

// setupMode: blockUDP points the client's QUIC address at a dead UDP port, simulating UDP being blocked.
func setupMode(t testing.TB, password, cliPassword string, fec proto.FECConfig, mode string, blockUDP bool) *env {
	t.Helper()
	cert, pemb, err := SelfSigned("tidal.test")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{sLoss: &LossHook{}, cLoss: &LossHook{}}
	scfg := ServerConfig{Listen: "127.0.0.1:0", Password: password,
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Loss: e.sLoss, Logf: quiet}
	if testServerOpt != nil {
		testServerOpt(&scfg)
	}
	e.srv, err = NewServer(scfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go e.srv.Serve()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemb)
	qaddr := e.srv.Addr().String()
	if blockUDP {
		dead, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) // bound but silent
		t.Cleanup(func() { dead.Close() })
		qaddr = dead.LocalAddr().String()
	}
	ccfg := ClientConfig{Server: qaddr, ServerTCP: e.srv.TCPAddr().String(), SNI: "tidal.test", Password: cliPassword,
		TLS: &tls.Config{RootCAs: pool}, FEC: fec, Loss: e.cLoss, Mode: mode, QUICTimeout: time.Second, Logf: quiet}
	if testClientOpt != nil {
		testClientOpt(&ccfg)
	}
	e.cli, err = NewClient(ccfg)
	if err != nil {
		t.Fatal(err)
	}
	e.socks = &SOCKS5{Client: e.cli, Logf: quiet}
	if err := e.socks.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go e.socks.Serve()
	t.Cleanup(func() { e.socks.Close(); e.cli.Close(); e.srv.Close() })
	return e
}

func tcpEcho(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func udpEcho(t *testing.T) string {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	pc.SetReadBuffer(4 << 20)
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pc.WriteToUDP(buf[:n], a)
		}
	}()
	return pc.LocalAddr().String()
}

// minimal socks5 client
func socksConnect(t testing.TB, socks, dst string, cmd byte) net.Conn {
	c, err := net.Dial("tcp", socks)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{5, 1, 0})
	var r [2]byte
	io.ReadFull(c, r[:])
	a, _ := proto.ParseAddr(dst)
	c.Write(a.Append([]byte{5, cmd, 0}))
	var h [3]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[1] != 0 {
		t.Fatalf("socks reply %v %v", h, err)
	}
	return c
}

func TestE2ETCP(t *testing.T) {
	e := setup(t, "secret", "secret", proto.DefaultFEC)
	echo := tcpEcho(t)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := socksConnect(t, e.socks.Addr().String(), echo, 1)
			defer c.Close()
			proto.ReadAddr(c)
			data := make([]byte, 1<<20)
			rand.Read(data)
			go func() { c.Write(data); c.(*net.TCPConn).CloseWrite() }()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("tcp echo mismatch: %d bytes, err %v", len(got), err)
			}
		}()
	}
	wg.Wait()
}

func TestE2EBadPassword(t *testing.T) {
	e := setup(t, "secret", "wrong", proto.DefaultFEC)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := e.cli.DialTCP(ctx, proto.Addr{Host: "127.0.0.1", Port: 1}); err == nil {
		t.Fatal("expected auth failure")
	}
}

type udpRun struct{ sent, got int }

func runUDP(t *testing.T, e *env, echo string, n, size int, gap time.Duration) udpRun {
	c := socksConnect(t, e.socks.Addr().String(), "0.0.0.0:0", 3)
	defer c.Close()
	bind, err := proto.ReadAddr(c)
	if err != nil {
		t.Fatal(err)
	}
	bindAddr, _ := net.ResolveUDPAddr("udp", bind.String())
	uc, err := net.DialUDP("udp", nil, bindAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetReadBuffer(4 << 20)
	dst, _ := proto.ParseAddr(echo)
	hdr := dst.Append([]byte{0, 0, 0})
	var got atomic.Int64
	seen := make([]atomic.Bool, n)
	go func() {
		buf := make([]byte, 65535)
		for {
			m, err := uc.Read(buf)
			if err != nil {
				return
			}
			_, an, err := proto.DecodeAddr(buf[3:m])
			if err != nil {
				continue
			}
			p := buf[3+an : m]
			if len(p) != size {
				t.Errorf("size %d != %d", len(p), size)
				continue
			}
			idx := int(p[0])<<8 | int(p[1])
			if idx < n && !seen[idx].Swap(true) {
				got.Add(1)
			}
		}
	}()
	for i := 0; i < n; i++ {
		p := make([]byte, size)
		rand.Read(p)
		p[0], p[1] = byte(i>>8), byte(i)
		uc.Write(append(append([]byte(nil), hdr...), p...))
		time.Sleep(gap)
	}
	time.Sleep(1500 * time.Millisecond)
	return udpRun{n, int(got.Load())}
}

func TestE2EUDP(t *testing.T) {
	e := setup(t, "secret", "secret", proto.DefaultFEC)
	echo := udpEcho(t)
	r := runUDP(t, e, echo, 200, 300, time.Millisecond)
	if r.got < r.sent*99/100 {
		t.Fatalf("udp small: %d/%d", r.got, r.sent)
	}
	r = runUDP(t, e, echo, 50, 4000, 2*time.Millisecond) // fragmented
	if r.got < r.sent*98/100 {
		t.Fatalf("udp large: %d/%d", r.got, r.sent)
	}
}

func TestE2EUDPLossFEC(t *testing.T) {
	echo := udpEcho(t)
	rate := func(fec proto.FECConfig) float64 {
		e := setup(t, "secret", "secret", fec)
		e.sLoss.Rate, e.cLoss.Rate = 0.10, 0.10 // 10% each way
		r := runUDP(t, e, echo, 1000, 200, 500*time.Microsecond)
		return float64(r.got) / float64(r.sent)
	}
	ad := rate(proto.FECConfig{KMax: 10, RepairPct: 30, Flush: 20 * time.Millisecond, Adaptive: true})
	off := rate(proto.FECConfig{KMax: 10, RepairPct: 0, Flush: time.Millisecond})
	on := rate(proto.FECConfig{KMax: 10, RepairPct: 40, Flush: 20 * time.Millisecond})
	t.Logf("round trip with 10%% loss each way: no FEC %.3f, FEC 10+4 %.3f, adaptive %.3f", off, on, ad)
	if ad < 0.95 {
		t.Fatalf("adaptive FEC too low: %.3f", ad)
	}
	if on < 0.95 || on < off+0.1 {
		t.Fatalf("FEC ineffective: off %.3f on %.3f", off, on)
	}
}

func setupB(b *testing.B) *env                       { return setup(b, "s", "s", proto.DefaultFEC) }
func setupBFEC(b *testing.B, f proto.FECConfig) *env { return setup(b, "s", "s", f) }
func socksConnectB(b *testing.B, socks, dst string, cmd ...byte) net.Conn {
	c := byte(1)
	if len(cmd) > 0 {
		c = cmd[0]
	}
	conn := socksConnect(b, socks, dst, c)
	if c == 1 {
		proto.ReadAddr(conn)
	}
	return conn
}

func TestE2ETCPTransport(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		blockUDP bool
	}{{"forced-tcp", ModeTCP, false}, {"auto-fallback", ModeAuto, true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, tc.mode, tc.blockUDP)
			echo := tcpEcho(t)
			var wg sync.WaitGroup
			for i := 0; i < 5; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c := socksConnect(t, e.socks.Addr().String(), echo, 1)
					defer c.Close()
					proto.ReadAddr(c)
					data := make([]byte, 1<<20)
					rand.Read(data)
					go func() { c.Write(data); c.(*net.TCPConn).CloseWrite() }()
					got, err := io.ReadAll(c)
					if err != nil || !bytes.Equal(got, data) {
						t.Errorf("tcp echo mismatch: %d bytes, err %v", len(got), err)
					}
				}()
			}
			wg.Wait()
			if tr := e.cli.Transport(); tr != ModeTCP {
				t.Fatalf("transport = %q, want tcp", tr)
			}
			r := runUDP(t, e, udpEcho(t), 200, 300, time.Millisecond)
			if r.got < r.sent*99/100 {
				t.Fatalf("udp over tcp: %d/%d", r.got, r.sent)
			}
			r = runUDP(t, e, udpEcho(t), 30, 4000, 2*time.Millisecond)
			if r.got != r.sent {
				t.Fatalf("large udp over tcp: %d/%d", r.got, r.sent)
			}
		})
	}
}

func TestE2ETCPTransportBadPassword(t *testing.T) {
	e := setupMode(t, "secret", "wrong", proto.DefaultFEC, ModeTCP, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := e.cli.DialTCP(ctx, proto.Addr{Host: "127.0.0.1", Port: 1}); err == nil {
		t.Fatal("expected auth failure")
	}
}

func TestE2EQUICPreferred(t *testing.T) {
	e := setup(t, "secret", "secret", proto.DefaultFEC)
	c := socksConnect(t, e.socks.Addr().String(), tcpEcho(t), 1)
	c.Close()
	if tr := e.cli.Transport(); tr != ModeQUIC {
		t.Fatalf("transport = %q, want quic", tr)
	}
}
