package tunnel

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/olicesx/quic-go"

	"github.com/qaz69s/Tidal/pktfec"
	"github.com/qaz69s/Tidal/proto"
)

// Version is the Tidal version a client announces in its hello. Binaries set
// it from their build version.
var Version = "0.9.1"

// clientCaps lists what this client understands, announced in the hello so a
// server can enable newer behaviour only for clients that support it.
const clientCaps = "params"

// Server-pushed client params (ServerConfig.ClientParams), "key=value;...":
//
//	cc=bbr|cubic|brutal:MBPS  upload congestion control, unless the client set one
//	fec.k=1..64               packets per packet-FEC block
//	fec.flush=1..100          close a partial block after this many ms
//	fec.min=0..100            lowest repair percentage once loss is above the floor
//	fec.max=1..100            highest repair percentage
//	fec.floor=0..50           loss percentage at or below which no repairs are sent
//
// Clients before v0.9 ignore the push. Unknown keys are ignored by clients and
// rejected by the server (typos).
type clientParams struct {
	cc   string
	tune pktfec.Tuning
}

func parseClientParams(text string, strict bool) (*clientParams, error) {
	p, err := proto.ParseParams(text)
	if err != nil {
		return nil, err
	}
	cp := &clientParams{tune: pktfec.NoTuning()}
	num := func(k, v string, lo, hi float64) (float64, error) {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < lo || f > hi {
			return 0, fmt.Errorf("tidal: client param %s=%s: want %g..%g", k, v, lo, hi)
		}
		return f, nil
	}
	for k, v := range p {
		var f float64
		switch k {
		case "cc":
			if v == "" || checkCC(v) != nil {
				err = errors.New("tidal: client param cc: want bbr, cubic or brutal:MBPS")
			}
			cp.cc = v
		case "fec.k":
			if f, err = num(k, v, 1, 64); err == nil {
				cp.tune.K = int(f)
			}
		case "fec.flush":
			if f, err = num(k, v, 1, 100); err == nil {
				cp.tune.Flush = time.Duration(f * float64(time.Millisecond))
			}
		case "fec.min":
			if f, err = num(k, v, 0, 100); err == nil {
				cp.tune.MinPct = int(f)
			}
		case "fec.max":
			if f, err = num(k, v, 1, 100); err == nil {
				cp.tune.MaxPct = int(f)
			}
		case "fec.floor":
			if f, err = num(k, v, 0, 50); err == nil {
				cp.tune.LossFloor = f / 100
			}
		default:
			if strict {
				err = fmt.Errorf("tidal: unknown client param %q", k)
			}
		}
		if err != nil {
			if strict {
				return nil, err
			}
			err = nil // a client keeps the keys it can use
		}
	}
	return cp, nil
}

func clientHello() string {
	return proto.Params{"v": Version, "caps": clientCaps}.String()
}

// applyPushed applies the server's params to a fresh QUIC connection.
func (c *Client) applyPushed(qc quic.Connection, pf *pktfec.Conn) {
	cp := c.pushed.Load()
	if cp == nil {
		return
	}
	if c.cfg.CC == "" && cp.cc != "" {
		applyCC(qc, cp.cc)
	}
	if pf != nil {
		pf.Tune(cp.tune)
	}
}

// PushedParams returns the params text the server last pushed ("" if none).
func (c *Client) PushedParams() string {
	if t := c.pushedText.Load(); t != nil {
		return *t
	}
	return ""
}

// ClientVersions counts authenticated connections by announced client
// version since start ("<0.9" for clients without a hello).
func (s *Server) ClientVersions() map[string]int {
	s.verMu.Lock()
	defer s.verMu.Unlock()
	m := make(map[string]int, len(s.versions))
	for k, v := range s.versions {
		m[k] = v
	}
	return m
}

func (s *Server) noteHello(hello string) {
	v := "<0.9"
	if p, err := proto.ParseParams(hello); err == nil && p["v"] != "" {
		v = p["v"]
	}
	s.verMu.Lock()
	if s.versions == nil {
		s.versions = map[string]int{}
	}
	if _, seen := s.versions[v]; !seen && len(s.versions) >= 64 {
		v = "other"
	}
	s.versions[v]++
	s.verMu.Unlock()
}
