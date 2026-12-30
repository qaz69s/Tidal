package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"github.com/qaz69s/Tidal/pktfec"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olicesx/quic-go"
	"github.com/xtaci/smux"

	"github.com/qaz69s/Tidal/proto"
)

type ServerConfig struct {
	Listen    string // QUIC (UDP) listen address
	ListenTCP string // TCP+TLS fallback listen address; "" = same as Listen, "-" = disabled
	Password  string
	TLS       *tls.Config // must contain certificates
	Padding   string      // padding scheme text; empty = default
	MaxDG     int
	Fallback  string        // TCP channel: on auth failure, splice the connection to this host:port (e.g. a local web server)
	MaxAssoc  int           // max concurrent UDP associations per connection (default 64)
	UDPIdle   time.Duration // close a UDP association after this long without traffic (default 2m)
	Loss      *LossHook     // tests
	// CC is the congestion control for what the server sends (downloads):
	// bbr (default), cubic, or brutal:MBPS (fixed send rate in Mbit/s).
	CC string
	// NoPktFEC turns off packet-level FEC under QUIC (on by default; used
	// only with clients that ask for it).
	NoPktFEC bool
	// FECLossFloor is the loss percentage at or below which the server sends
	// no packet-FEC repairs (default 0.1).
	FECLossFloor float64
	// ClientParams is pushed to v0.9+ clients in every auth reply, so tuning
	// can change without updating them; see params.go for the keys.
	ClientParams string
	Logf         func(string, ...any)
}

type Server struct {
	cfg    ServerConfig
	scheme *proto.PaddingScheme
	rc     *proto.ReplayCache
	ln     *quic.Listener
	udp    io.Closer // the UDP socket (or its packet-FEC wrapper)
	pfec   *pktfec.Conn
	tln    net.Listener
	nextID atomic.Uint32
	params string // validated ClientParams pushed in every auth reply

	verMu    sync.Mutex
	versions map[string]int
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Padding == "" {
		cfg.Padding = proto.DefaultPaddingScheme
	}
	if cfg.MaxDG == 0 {
		cfg.MaxDG = DefaultMaxDG
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if err := checkCC(cfg.CC); err != nil {
		return nil, err
	}
	var params string
	if cfg.ClientParams != "" {
		if _, err := parseClientParams(cfg.ClientParams, true); err != nil {
			return nil, err
		}
		pp, _ := proto.ParseParams(cfg.ClientParams)
		params = pp.String()
	}
	if cfg.FECLossFloor < 0 || cfg.FECLossFloor > 50 {
		return nil, errors.New("tidal: fec loss floor must be 0..50 (percent)")
	}

	if cfg.MaxAssoc == 0 {
		cfg.MaxAssoc = 64
	}
	if cfg.UDPIdle == 0 {
		cfg.UDPIdle = 2 * time.Minute
	}
	if cfg.ListenTCP == "" {
		cfg.ListenTCP = cfg.Listen
	}
	ps, err := proto.ParsePaddingScheme(cfg.Padding)
	if err != nil {
		return nil, err
	}
	t := cfg.TLS.Clone()
	t.MinVersion = tls.VersionTLS13
	cfg.TLS = t
	return &Server{cfg: cfg, scheme: ps, rc: proto.NewReplayCache(), params: params}, nil
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// TCPAddr is the fallback listener address (nil if disabled).
func (s *Server) TCPAddr() net.Addr {
	if s.tln == nil {
		return nil
	}
	return s.tln.Addr()
}

func (s *Server) Listen() error {
	// With port 0 the TCP listener reuses QUIC's random port, which may
	// already be taken on TCP: retry with a new random port.
	var err error
	for i := 0; i < 10; i++ {
		if err = s.listenOnce(); err == nil || !strings.HasSuffix(s.cfg.Listen, ":0") {
			return err
		}
	}
	return err
}

func (s *Server) listenOnce() error {
	qt := s.cfg.TLS.Clone()
	qt.NextProtos = []string{ALPN}
	ua, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	var pc net.PacketConn = uc
	if !s.cfg.NoPktFEC {
		s.pfec = pktfec.New(uc, s.cfg.Password, pktfec.Options{LossFloor: s.cfg.FECLossFloor / 100})
		pc = s.pfec.PacketConn()
	}
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.Listen(qt, quicConfig(!s.cfg.NoPktFEC))
	if err != nil {
		pc.Close()
		return err
	}
	s.ln = ln
	s.udp = pc
	if s.cfg.ListenTCP != "-" {
		addr := s.cfg.ListenTCP
		if addr == s.cfg.Listen {
			addr = ln.Addr().String() // same port as QUIC (resolves :0)
		}
		tt := s.cfg.TLS.Clone()
		// http/1.1 only: an unauthenticated browser/prober is spliced to an
		// ordinary HTTP/1.1 fallback server, which then answers consistently.
		tt.NextProtos = []string{"http/1.1"}
		for _, p := range s.cfg.TLS.NextProtos {
			if p == "acme-tls/1" { // ACME TLS-ALPN-01 challenge (autocert)
				tt.NextProtos = append(tt.NextProtos, p)
			}
		}
		tln, err := tls.Listen("tcp", addr, tt)
		if err != nil {
			ln.Close()
			pc.Close()
			return err
		}
		s.tln = tln
	}
	return nil
}

func (s *Server) Serve() error {
	if s.tln != nil {
		go func() {
			for {
				c, err := s.tln.Accept()
				if err != nil {
					return
				}
				go s.handleTLS(c)
			}
		}()
	}
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go s.handleConn(c)
	}
}

// PktFECStats returns the server's packet-FEC counters.
func (s *Server) PktFECStats() pktfec.Stats {
	if s.pfec == nil {
		return pktfec.Stats{}
	}
	return s.pfec.Stats()
}

func (s *Server) Close() error {
	if s.tln != nil {
		s.tln.Close()
	}
	err := s.ln.Close()
	s.udp.Close()
	return err
}

func (s *Server) authFailDelay() {
	time.Sleep(500*time.Millisecond + time.Duration(rand.IntN(1000))*time.Millisecond)
}

type assocTable struct {
	mu sync.Mutex
	m  map[uint32]*proto.UDPSession
}

func (t *assocTable) set(id uint32, s *proto.UDPSession) {
	t.mu.Lock()
	if s == nil {
		delete(t.m, id)
	} else {
		t.m[id] = s
	}
	t.mu.Unlock()
}

func (t *assocTable) get(id uint32) *proto.UDPSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[id]
}

func (s *Server) handleConn(c quic.Connection) {
	applyCC(c, s.cfg.CC)
	ctx, cancel := context.WithTimeout(c.Context(), authTimeout)
	st, err := c.AcceptStream(ctx)
	cancel()
	if err != nil {
		c.CloseWithError(ErrCodeNoError, "")
		return
	}
	st.SetReadDeadline(time.Now().Add(authTimeout))
	hello, err := proto.VerifyAuthHello(st, s.cfg.Password, time.Now(), s.rc)
	if err != nil {
		s.cfg.Logf("tidal: quic auth from %s failed: %v", c.RemoteAddr(), err)
		s.authFailDelay()
		c.CloseWithError(ErrCodeNoError, "")
		return
	}
	s.noteHello(hello)
	st.SetReadDeadline(time.Time{})
	st.Write(proto.AppendPush([]byte{StatusOK}, s.scheme, s.params, headerPadMin, headerPadMax))
	st.Close()

	at := &assocTable{m: map[uint32]*proto.UDPSession{}}
	cs := &connState{qc: c, at: at}
	go dgPump(c, func(dg []byte) {
		if id, ok := proto.PeekAssocID(dg); ok {
			if sess := at.get(id); sess != nil {
				sess.Receive(dg)
			}
		}
	})
	for {
		st, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.handleStream(quicStream{st}, cs)
	}
}

// recorder keeps the bytes read during authentication so they can be
// replayed to the fallback server if authentication fails.
type recorder struct {
	r   io.Reader
	buf []byte
	on  bool
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if r.on {
		r.buf = append(r.buf, p[:n]...)
	}
	return n, err
}

func (s *Server) handleTLS(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(authTimeout))
	rec := &recorder{r: c, on: true}
	// AuthReq starts with a big-endian unix timestamp, so its first byte is
	// always 0x00. Anything else (an HTTP request, a probe) goes straight to the
	// fallback without waiting for 56 bytes that may never come.
	var first [1]byte
	var hello string
	err := func() error {
		if _, err := io.ReadFull(rec, first[:]); err != nil {
			return err
		}
		if first[0] != 0 {
			return errors.New("not an Tidal client")
		}
		var err error
		hello, err = proto.VerifyAuthHello(io.MultiReader(bytes.NewReader(first[:]), rec), s.cfg.Password, time.Now(), s.rc)
		return err
	}()
	if err != nil {
		s.cfg.Logf("tidal: tcp auth from %s failed: %v", c.RemoteAddr(), err)
		if s.cfg.Fallback != "" {
			s.fallback(c, rec.buf)
			return
		}
		s.authFailDelay()
		return
	}
	rec.on, rec.buf = false, nil
	s.noteHello(hello)
	if _, err := c.Write(proto.AppendPush([]byte{StatusOK}, s.scheme, s.params, headerPadMin, headerPadMax)); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	sess, err := smux.Server(c, smuxConfig())
	if err != nil {
		return
	}
	defer sess.Close()
	cs := &connState{}
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleStream(smuxStream{st}, cs)
	}
}

// fallback splices an unauthenticated TLS connection to the fallback server,
// replaying what it already sent, so probers see an ordinary website.
func (s *Server) fallback(c net.Conn, head []byte) {
	f, err := net.DialTimeout("tcp", s.cfg.Fallback, 5*time.Second)
	if err != nil {
		return
	}
	defer f.Close()
	c.SetDeadline(time.Time{})
	if len(head) > 0 {
		if _, err := f.Write(head); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(f, c); f.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(c, f); c.Close(); done <- struct{}{} }()
	<-done
	<-done
}

// connState is per-connection state. qc/at are set for QUIC (UDP via datagrams);
// nil means UDP is carried in-stream (TCP channel).
type connState struct {
	qc     quic.Connection
	at     *assocTable
	assocs atomic.Int32
}

func (s *Server) handleStream(st stream, uc *connState) {
	var cmd [1]byte
	if _, err := io.ReadFull(st, cmd[:]); err != nil {
		st.Abort()
		return
	}
	addr, err := proto.ReadAddr(st)
	if err == nil {
		err = proto.SkipPad(st)
	}
	if err != nil {
		st.Abort()
		return
	}
	switch cmd[0] {
	case CmdConnect:
		tcp, err := net.DialTimeout("tcp", addr.String(), 10*time.Second)
		if err != nil {
			st.Write(proto.AppendPad([]byte{StatusFail}, headerPadMin, headerPadMax))
			st.Close()
			return
		}
		st.Write(proto.AppendPad([]byte{StatusOK}, headerPadMin, headerPadMax))
		pipe(tcp, st, s.scheme)
	case CmdUDPAssoc:
		s.handleUDP(st, uc)
	default:
		st.Abort()
	}
}

type resolver struct {
	mu sync.Mutex
	m  map[proto.Addr]*net.UDPAddr
}

func (r *resolver) resolve(a proto.Addr) *net.UDPAddr {
	r.mu.Lock()
	ua := r.m[a]
	r.mu.Unlock()
	if ua != nil {
		return ua
	}
	ua, err := net.ResolveUDPAddr("udp", a.String())
	if err != nil {
		return nil
	}
	r.mu.Lock()
	if len(r.m) > 1024 {
		r.m = map[proto.Addr]*net.UDPAddr{}
	}
	r.m[a] = ua
	r.mu.Unlock()
	return ua
}

func (s *Server) handleUDP(st stream, uc *connState) {
	var fc [3]byte
	if _, err := io.ReadFull(st, fc[:]); err != nil {
		st.Abort()
		return
	}
	if uc.assocs.Add(1) > int32(s.cfg.MaxAssoc) {
		uc.assocs.Add(-1)
		st.Write(proto.AppendPad([]byte{StatusFail}, headerPadMin, headerPadMax))
		st.Close()
		return
	}
	defer uc.assocs.Add(-1)
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		st.Write(proto.AppendPad([]byte{StatusFail}, headerPadMin, headerPadMax))
		st.Close()
		return
	}
	defer pc.Close()
	defer st.Close()
	tuneUDP(pc)
	id := s.nextID.Add(1)
	res := &resolver{m: map[proto.Addr]*net.UDPAddr{}}
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	stopIdle := make(chan struct{})
	defer close(stopIdle)
	go func() { // idle reaper
		t := time.NewTicker(s.cfg.UDPIdle / 4)
		defer t.Stop()
		for {
			select {
			case <-stopIdle:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > s.cfg.UDPIdle {
					st.Abort()
					pc.Close()
					return
				}
			}
		}
	}()
	toTarget := func(inner []byte) {
		touch()
		a, n, err := proto.DecodeAddr(inner)
		if err != nil {
			return
		}
		if ua := res.resolve(a); ua != nil {
			pc.WriteToUDP(inner[n:], ua)
		}
	}
	// how replies go back to the client
	var toClient func(inner []byte)
	if uc.qc != nil {
		sess := proto.NewUDPSession(id, proto.FECConfigFrom(fc), func() int { return s.cfg.MaxDG }, sendDG(uc.qc, s.cfg.Loss), toTarget)
		defer sess.Close()
		uc.at.set(id, sess)
		defer uc.at.set(id, nil)
		toClient = func(inner []byte) { sess.Send(inner) }
	} else {
		var wmu sync.Mutex
		toClient = func(inner []byte) {
			wmu.Lock()
			proto.WritePacket(st, inner)
			wmu.Unlock()
		}
	}
	resp := proto.AppendPad([]byte{StatusOK}, headerPadMin, headerPadMax)
	resp = binary.BigEndian.AppendUint32(resp, id)
	if _, err := st.Write(resp); err != nil {
		return
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			touch()
			inner := proto.AddrFromUDP(src).Append(make([]byte, 0, n+19))
			toClient(append(inner, buf[:n]...))
		}
	}()
	if uc.qc != nil {
		io.Copy(io.Discard, st) // stream = association lifetime
		return
	}
	buf := make([]byte, 65535)
	for {
		p, err := proto.ReadPacket(st, buf)
		if err != nil {
			return
		}
		toTarget(p)
	}
}
