package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

// An unauthenticated TLS client (browser / active prober) must be served by the fallback site.
func TestFallbackSite(t *testing.T) {
	site := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from fallback")
	})}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go site.Serve(ln)
	defer site.Close()
	withOpts(t, func(c *ServerConfig) { c.Fallback = ln.Addr().String() }, nil)
	e := setupMode(t, "secret", "secret", proto.DefaultFEC, ModeTCP, false)

	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	for i := 0; i < 3; i++ {
		resp, err := hc.Get("https://" + e.srv.TCPAddr().String() + "/index.html?probe=" + fmt.Sprint(i))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(b) != "hello from fallback" || resp.Proto != "HTTP/1.1" {
			t.Fatalf("fallback: %d %q %s", resp.StatusCode, b, resp.Proto)
		}
	}
	// a short raw HTTP/1.0 request (< 56 bytes) must be answered at once, not after the auth timeout
	start := time.Now()
	tc, err := tls.Dial("tcp", e.srv.TCPAddr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	tc.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	raw, _ := io.ReadAll(tc)
	tc.Close()
	if d := time.Since(start); d > time.Second || !bytes.Contains(raw, []byte("hello from fallback")) {
		t.Fatalf("short probe: %v %q", d, raw)
	}
	// the real client still works alongside
	c := socksConnect(t, e.socks.Addr().String(), tcpEcho(t), 1)
	c.Close()
	// wrong password with fallback configured: no proxying, gets the site instead
	withOpts(t, func(c *ServerConfig) { c.Fallback = ln.Addr().String() }, nil)
	bad := setupMode(t, "secret", "nope", proto.DefaultFEC, ModeTCP, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := bad.cli.DialTCP(ctx, proto.Addr{Host: "127.0.0.1", Port: 1}); err == nil {
		t.Fatal("bad password must not proxy")
	}
}

func TestFingerprints(t *testing.T) {
	for _, fp := range []string{"chrome", "firefox", "safari", "go"} {
		t.Run(fp, func(t *testing.T) {
			withOpts(t, nil, func(c *ClientConfig) { c.Fingerprint = fp })
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, ModeTCP, false)
			echo := tcpEcho(t)
			c := socksConnect(t, e.socks.Addr().String(), echo, 1)
			defer c.Close()
			proto.ReadAddr(c)
			c.Write([]byte("ping"))
			buf := make([]byte, 4)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("%s: %q %v", fp, buf, err)
			}
		})
	}
	if _, err := NewClient(ClientConfig{Server: "x:1", Fingerprint: "ie6"}); err == nil {
		t.Fatal("unknown fingerprint accepted")
	}
}

func TestUDPIdleAndLimit(t *testing.T) {
	for _, mode := range []string{ModeQUIC, ModeTCP} {
		t.Run(mode, func(t *testing.T) {
			withOpts(t, func(c *ServerConfig) { c.UDPIdle = 400 * time.Millisecond; c.MaxAssoc = 2 }, nil)
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, mode, false)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			nop := func(proto.Addr, []byte) {}
			a1, err := e.cli.OpenUDP(ctx, nop)
			if err != nil {
				t.Fatal(err)
			}
			a2, err := e.cli.OpenUDP(ctx, nop)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.cli.OpenUDP(ctx, nop); err == nil {
				t.Fatal("third association accepted, limit is 2")
			}
			a2.Close()
			// a1 idles out
			select {
			case <-a1.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("idle association not closed")
			}
			time.Sleep(100 * time.Millisecond)
			a3, err := e.cli.OpenUDP(ctx, nop)
			if err != nil {
				t.Fatalf("slot not released: %v", err)
			}
			a3.Close()
		})
	}
}

// udpGate forwards UDP to dst only while open (simulates UDP being blocked, then unblocked).
type udpGate struct {
	pc   *net.UDPConn
	open atomic.Bool
}

func newUDPGate(t *testing.T, dst string) *udpGate {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	g := &udpGate{pc: pc}
	t.Cleanup(func() { pc.Close() })
	dstAddr, _ := net.ResolveUDPAddr("udp", dst)
	var mu sync.Mutex
	ups := map[string]*net.UDPConn{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !g.open.Load() {
				continue
			}
			mu.Lock()
			up := ups[src.String()]
			if up == nil {
				up, _ = net.DialUDP("udp", nil, dstAddr)
				ups[src.String()] = up
				go func(src *net.UDPAddr) {
					b := make([]byte, 65535)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						if g.open.Load() {
							pc.WriteToUDP(b[:n], src)
						}
					}
				}(src)
			}
			mu.Unlock()
			up.Write(buf[:n])
		}
	}()
	return g
}

func TestSwitchBackToQUIC(t *testing.T) {
	var gate *udpGate
	withOpts(t, nil, func(c *ClientConfig) {
		c.RetryQUIC = 500 * time.Millisecond
		c.QUICTimeout = 400 * time.Millisecond
	})
	e := setupMode(t, "secret", "secret", proto.DefaultFEC, ModeAuto, false)
	// rebuild the client so its QUIC address goes through the gate (closed)
	gate = newUDPGate(t, e.srv.Addr().String())
	e.cli.Close()
	cfg := e.cli.cfg
	cfg.Server = gate.pc.LocalAddr().String()
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	echo := tcpEcho(t)
	ea, _ := proto.ParseAddr(echo)
	s1, err := cli.DialTCP(ctx, ea)
	if err != nil {
		t.Fatal(err)
	}
	if cli.Transport() != ModeTCP {
		t.Fatalf("want tcp first, got %q", cli.Transport())
	}
	gate.open.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for cli.Transport() != ModeQUIC && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if cli.Transport() != ModeQUIC {
		t.Fatal("did not switch back to quic")
	}
	// the stream opened on TCP still works after the switch
	s1.Write([]byte("old"))
	b := make([]byte, 3)
	if _, err := io.ReadFull(s1, b); err != nil || string(b) != "old" {
		t.Fatalf("old tcp stream broken: %q %v", b, err)
	}
	s1.Close()
	s2, err := cli.DialTCP(ctx, ea)
	if err != nil {
		t.Fatal(err)
	}
	s2.Write([]byte("new"))
	if _, err := io.ReadFull(s2, b); err != nil || string(b) != "new" {
		t.Fatalf("new stream: %q %v", b, err)
	}
	s2.Close()
}

// The server's padding scheme replaces the client's after the first connect,
// on both transports.
func TestPaddingSchemePush(t *testing.T) {
	custom := "stop=3\n0=40-40\n1=300-300\n2=500-600"
	for _, mode := range []string{ModeQUIC, ModeTCP} {
		t.Run(mode, func(t *testing.T) {
			withOpts(t, func(c *ServerConfig) { c.Padding = custom }, nil)
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, mode, false)
			if e.cli.PaddingScheme().Text() == custom {
				t.Fatal("client already has the custom scheme")
			}
			c := socksConnect(t, e.socks.Addr().String(), tcpEcho(t), 1)
			proto.ReadAddr(c)
			c.Write([]byte("x"))
			b := make([]byte, 1)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, b); err != nil {
				t.Fatal(err)
			}
			c.Close()
			if got := e.cli.PaddingScheme().Text(); got != custom {
				t.Fatalf("scheme not pushed, got %q", got)
			}
		})
	}
}
