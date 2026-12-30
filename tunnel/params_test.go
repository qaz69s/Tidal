package tunnel

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/qaz69s/Tidal/proto"
)

func TestClientParamsPush(t *testing.T) {
	for _, mode := range []string{ModeQUIC, ModeTCP} {
		t.Run(mode, func(t *testing.T) {
			withOpts(t, func(c *ServerConfig) {
				c.ClientParams = "fec.floor=0.5; fec.min=3 ;fec.k=16;cc=cubic"
			}, func(c *ClientConfig) { c.PktFEC = true })
			e := setupMode(t, "secret", "secret", proto.DefaultFEC, mode, false)
			c := socksConnect(t, e.socks.Addr().String(), tcpEcho(t), 1)
			proto.ReadAddr(c)
			c.Write([]byte("x"))
			b := make([]byte, 1)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, b); err != nil {
				t.Fatal(err)
			}
			c.Close()
			if got := e.cli.PushedParams(); got != "cc=cubic;fec.floor=0.5;fec.k=16;fec.min=3" {
				t.Fatalf("pushed %q", got)
			}
			if v := e.srv.ClientVersions(); v[Version] != 1 {
				t.Fatalf("versions %v", v)
			}
			if mode == ModeQUIC {
				pf := e.cli.pfec.Load()
				if pf == nil {
					t.Fatal("no pktfec")
				}
				o := pf.Options()
				if o.K != 16 || o.MinPct != 3 || o.LossFloor != 0.005 {
					t.Fatalf("not tuned: %+v", o)
				}
			}
		})
	}
}

func TestClientParamsValidate(t *testing.T) {
	for _, bad := range []string{"fec.k=0", "fec.k=65", "fec.floor=60", "cc=reno", "fec.mni=3", "x"} {
		if _, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Password: "p", ClientParams: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// a client keeps what it understands and ignores the rest
	cp, err := parseClientParams("future.knob=1;fec.max=20;fec.k=999", false)
	if err != nil || cp.tune.MaxPct != 20 || cp.tune.K != -1 {
		t.Fatalf("%+v %v", cp, err)
	}
	if h := clientHello(); !strings.Contains(h, "v="+Version) {
		t.Fatal(h)
	}
}
