package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"github.com/qaz69s/Tidal/pktfec"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olicesx/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"

	"github.com/qaz69s/Tidal/proto"
)

// Transport modes.
const (
	ModeAuto = "auto" // QUIC first, fall back to TCP+TLS on failure
	ModeQUIC = "quic"
	ModeTCP  = "tcp"
)

type ClientConfig struct {
	Server      string // host:port (QUIC, and TCP unless ServerTCP set)
	ServerTCP   string // optional separate host:port for the TCP fallback
	SNI         string
	Password    string
	TLS         *tls.Config // optional (RootCAs / InsecureSkipVerify)
	Padding     string
	FEC         proto.FECConfig
	MaxDG       int
	Mode        string        // auto (default) | quic | tcp
	Fingerprint string        // TCP channel ClientHello: chrome (default), firefox, safari, go (crypto/tls)
	QUICTimeout time.Duration // auto mode: QUIC handshake budget before falling back (default 4s)
	RetryQUIC   time.Duration // auto mode: how long to stay on TCP before trying QUIC again (default 5m)
	Loss        *LossHook     // tests
	// CC is the congestion control for what this client sends (uploads):
	// bbr (default), cubic, or brutal:MBPS (fixed send rate in Mbit/s).
	CC string
	// PktFEC adds packet-level FEC under QUIC, so lost QUIC packets (streams
	// included) are rebuilt instead of retransmitted. Needs a v0.8+ server;
	// an older one ignores it.
	PktFEC bool
	// WaitConnect makes DialTCP wait until the server has connected to the
	// target before returning (pre-v0.9.1 behaviour, one extra round trip).
	WaitConnect bool
	// ListenPacket, when set, supplies the UDP socket QUIC runs on and the
	// server address to send to (for embedding: a socket with a firewall
	// mark, or one carried by another proxy). The client closes it.
	ListenPacket func(ctx context.Context) (net.PacketConn, net.Addr, error)
	// DialTCPConn, when set, opens the raw TCP connection to the server for
	// the TCP channel (TLS runs on top of it).
	DialTCPConn func(ctx context.Context) (net.Conn, error)
	// testPacketConn, when set, carries QUIC instead of a real UDP socket (tests).
	testPacketConn func() net.PacketConn
	Logf           func(string, ...any)
}

type Client struct {
	cfg    ClientConfig
	scheme atomic.Pointer[proto.PaddingScheme] // replaced by the server's push on each auth
	qtls   *tls.Config
	ttls   *tls.Config

	mu         sync.Mutex
	conn       tconn
	quicAfter  time.Time // auto mode: don't try QUIC before this time
	probing    bool      // a background QUIC re-probe loop is running
	closed     bool
	pfec       atomic.Pointer[pktfec.Conn]  // the current connection's packet FEC, if on
	pushed     atomic.Pointer[clientParams] // params from the server's last auth reply
	pushedText atomic.Pointer[string]
}

// PktFECStats returns the packet-FEC counters of the current QUIC connection.
func (c *Client) PktFECStats() (pktfec.Stats, bool) {
	if p := c.pfec.Load(); p != nil {
		return p.Stats(), true
	}
	return pktfec.Stats{}, false
}

// tconn is one authenticated transport connection.
type tconn interface {
	open(ctx context.Context) (stream, error)
	alive() bool
	close()
	quicConn() *clientConn // nil for TCP transport
}

type clientConn struct {
	quic.Connection
	at *assocTable
}

func (c *clientConn) open(ctx context.Context) (stream, error) {
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return quicStream{st}, nil
}
func (c *clientConn) alive() bool           { return c.Context().Err() == nil }
func (c *clientConn) close()                { c.CloseWithError(ErrCodeNoError, "") }
func (c *clientConn) quicConn() *clientConn { return c }

type tcpConn struct{ sess *smux.Session }

func (t *tcpConn) open(ctx context.Context) (stream, error) {
	st, err := t.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	return smuxStream{st}, nil
}
func (t *tcpConn) alive() bool           { return !t.sess.IsClosed() }
func (t *tcpConn) close()                { t.sess.Close() }
func (t *tcpConn) quicConn() *clientConn { return nil }

func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Padding == "" {
		cfg.Padding = proto.DefaultPaddingScheme
	}
	if cfg.MaxDG == 0 {
		cfg.MaxDG = DefaultMaxDG
	}
	if cfg.FEC.KMax == 0 {
		cfg.FEC = proto.DefaultFEC
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeAuto
	}
	if cfg.Mode != ModeAuto && cfg.Mode != ModeQUIC && cfg.Mode != ModeTCP {
		return nil, errors.New("tidal: mode must be auto, quic or tcp")
	}
	if err := checkCC(cfg.CC); err != nil {
		return nil, err
	}
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "chrome"
	}
	if _, ok := helloIDs[cfg.Fingerprint]; !ok && cfg.Fingerprint != "go" {
		return nil, errors.New("tidal: fingerprint must be chrome, firefox, safari or go")
	}
	if cfg.QUICTimeout == 0 {
		cfg.QUICTimeout = 4 * time.Second
	}
	if cfg.RetryQUIC == 0 {
		cfg.RetryQUIC = 5 * time.Minute
	}
	if cfg.ServerTCP == "" {
		cfg.ServerTCP = cfg.Server
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	ps, err := proto.ParsePaddingScheme(cfg.Padding)
	if err != nil {
		return nil, err
	}
	var t *tls.Config
	if cfg.TLS != nil {
		t = cfg.TLS.Clone()
	} else {
		t = &tls.Config{}
	}
	t.MinVersion = tls.VersionTLS13
	if cfg.SNI != "" {
		t.ServerName = cfg.SNI
	} else if t.ServerName == "" {
		h, _, _ := net.SplitHostPort(cfg.Server)
		t.ServerName = h
	}
	qt, tt := t.Clone(), t.Clone()
	qt.NextProtos = []string{ALPN}
	tt.NextProtos = []string{ALPNTCP, "http/1.1"}
	cl := &Client{cfg: cfg, qtls: qt, ttls: tt}
	cl.scheme.Store(ps)
	return cl, nil
}

// Transport reports the transport of the current connection ("quic", "tcp" or "").
func (c *Client) Transport() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || !c.conn.alive() {
		return ""
	}
	if c.conn.quicConn() != nil {
		return ModeQUIC
	}
	return ModeTCP
}

func (c *Client) getConn(ctx context.Context) (tconn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn.alive() {
		return c.conn, nil
	}
	var err error
	switch c.cfg.Mode {
	case ModeQUIC:
		c.conn, err = c.dialQUIC(ctx)
	case ModeTCP:
		c.conn, err = c.dialTCP(ctx)
	default:
		if time.Now().After(c.quicAfter) {
			qctx, cancel := context.WithTimeout(ctx, c.cfg.QUICTimeout)
			c.conn, err = c.dialQUIC(qctx)
			cancel()
			if err == nil {
				return c.conn, nil
			}
			if errors.Is(err, errAuthFailed) {
				return nil, err
			}
			c.cfg.Logf("tidal: quic failed (%v), falling back to tcp; re-probing quic every %s", err, c.cfg.RetryQUIC)
			c.quicAfter = time.Now().Add(c.cfg.RetryQUIC)
		}
		c.conn, err = c.dialTCP(ctx)
		if err == nil && !c.probing {
			c.probing = true
			go c.probeQUIC()
		}
	}
	if err != nil {
		c.conn = nil
		return nil, err
	}
	return c.conn, nil
}

func (c *Client) authOn(rw io.ReadWriter) error {
	if _, err := rw.Write(proto.BuildAuthHello(c.cfg.Password, time.Now(), headerPadMin, headerPadMax, clientHello())); err != nil {
		return err
	}
	var status [1]byte
	if _, err := io.ReadFull(rw, status[:]); err != nil || status[0] != StatusOK {
		return errAuthFailed
	}
	ps, params, err := proto.ReadPush(rw)
	if err != nil {
		return err
	}
	if old := c.PushedParams(); params != old {
		if cp, err := parseClientParams(params, false); err == nil {
			c.pushed.Store(cp)
			c.pushedText.Store(&params)
			if params != "" {
				c.cfg.Logf("tidal: client params from server: %s", params)
			}
		}
	}
	if ps != nil && (c.scheme.Load() == nil || ps.Text() != c.scheme.Load().Text()) {
		c.scheme.Store(ps)
		c.cfg.Logf("tidal: padding scheme updated by server")
	}
	return nil
}

// PaddingScheme returns the scheme currently used for new streams.
func (c *Client) PaddingScheme() *proto.PaddingScheme { return c.scheme.Load() }

func (c *Client) dialQUIC(ctx context.Context) (tconn, error) {
	var qc quic.Connection
	var pf *pktfec.Conn
	var err error
	if c.cfg.testPacketConn != nil || c.cfg.PktFEC || c.cfg.ListenPacket != nil {
		var ra net.Addr
		var pc net.PacketConn
		if c.cfg.ListenPacket != nil {
			if pc, ra, err = c.cfg.ListenPacket(ctx); err != nil {
				return nil, err
			}
		} else if ra, err = net.ResolveUDPAddr("udp", c.cfg.Server); err != nil {
			return nil, err
		} else if c.cfg.testPacketConn != nil {
			pc = c.cfg.testPacketConn()
		} else if pc, err = net.ListenUDP("udp", nil); err != nil {
			return nil, err
		}
		if c.cfg.PktFEC {
			pf = pktfec.New(pc, c.cfg.Password, pktfec.Options{Initiator: true})
			if cp := c.pushed.Load(); cp != nil {
				pf.Tune(cp.tune) // last known server params, until this auth refreshes them
			}
			c.pfec.Store(pf)
			pc = pf.PacketConn()
		}
		tr := &quic.Transport{Conn: pc, DisableAddrParsing: c.cfg.ListenPacket != nil}
		qc, err = tr.Dial(ctx, ra, c.qtls, quicConfig(c.cfg.PktFEC))
		if err != nil {
			tr.Close()
			pc.Close()
			return nil, err
		}
		go func() {
			<-qc.Context().Done()
			tr.Close()
			pc.Close()
		}()
	} else {
		qc, err = quic.DialAddr(ctx, c.cfg.Server, c.qtls, quicConfig(false))
	}
	if err != nil {
		return nil, err
	}
	applyCC(qc, c.cfg.CC)
	st, err := qc.OpenStreamSync(ctx)
	if err != nil {
		qc.CloseWithError(ErrCodeNoError, "")
		return nil, err
	}
	st.SetDeadline(time.Now().Add(authTimeout))
	if err := c.authOn(st); err != nil {
		qc.CloseWithError(ErrCodeNoError, "")
		return nil, err
	}
	st.Close()
	c.applyPushed(qc, pf)
	cc := &clientConn{Connection: qc, at: &assocTable{m: map[uint32]*proto.UDPSession{}}}
	go dgPump(qc, func(dg []byte) {
		if id, ok := proto.PeekAssocID(dg); ok {
			if s := cc.at.get(id); s != nil {
				s.Receive(dg)
			}
		}
	})
	return cc, nil
}

var helloIDs = map[string]utls.ClientHelloID{
	"chrome":  utls.HelloChrome_Auto,
	"firefox": utls.HelloFirefox_Auto,
	"safari":  utls.HelloSafari_Auto,
}

func (c *Client) dialTLS(ctx context.Context) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var raw net.Conn
	var err error
	if c.cfg.DialTCPConn != nil {
		raw, err = c.cfg.DialTCPConn(ctx)
	} else {
		raw, err = nd.DialContext(ctx, "tcp", c.cfg.ServerTCP)
	}
	if err != nil {
		return nil, err
	}
	if c.cfg.Fingerprint == "go" {
		tc := tls.Client(raw, c.ttls)
		if err := tc.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return tc, nil
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName:            c.ttls.ServerName,
		RootCAs:               c.ttls.RootCAs,
		InsecureSkipVerify:    c.ttls.InsecureSkipVerify,
		VerifyPeerCertificate: c.ttls.VerifyPeerCertificate,
		NextProtos:            c.ttls.NextProtos,
	}, helloIDs[c.cfg.Fingerprint])
	if err := uc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if v := uc.ConnectionState().Version; v != utls.VersionTLS13 {
		uc.Close()
		return nil, errors.New("tidal: server did not negotiate TLS 1.3")
	}
	return uc, nil
}

func (c *Client) dialTCP(ctx context.Context) (tconn, error) {
	nc, err := c.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Now().Add(authTimeout))
	if err := c.authOn(nc); err != nil {
		nc.Close()
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	sess, err := smux.Client(nc, smuxConfig())
	if err != nil {
		nc.Close()
		return nil, err
	}
	return &tcpConn{sess: sess}, nil
}

// openStream sends a StreamReq. With lazy set it returns as soon as the
// request is written and the caller reads the StreamResp itself (see
// statusReader); otherwise it waits for the response.
func (c *Client) openStream(ctx context.Context, cmd byte, addr proto.Addr, ext []byte, lazy ...bool) (tconn, stream, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		cc, err := c.getConn(ctx)
		if err != nil {
			return nil, nil, err
		}
		st, err := cc.open(ctx)
		if err != nil {
			lastErr = err
			cc.close()
			continue
		}
		if dl, ok := ctx.Deadline(); ok {
			st.SetDeadline(dl)
		}
		req := addr.Append([]byte{cmd})
		req = proto.AppendPad(req, headerPadMin, headerPadMax)
		req = append(req, ext...)
		if _, err := st.Write(req); err != nil {
			lastErr = err
			st.Abort()
			continue
		}
		if len(lazy) > 0 && lazy[0] {
			st.SetDeadline(time.Time{})
			return cc, st, nil
		}
		var status [1]byte
		if _, err := io.ReadFull(st, status[:]); err != nil {
			lastErr = err
			st.Abort()
			continue
		}
		if err := proto.SkipPad(st); err != nil {
			lastErr = err
			st.Abort()
			continue
		}
		st.SetDeadline(time.Time{})
		if status[0] != StatusOK {
			st.Close()
			return nil, nil, errors.New("tidal: remote refused " + addr.String())
		}
		return cc, st, nil
	}
	return nil, nil, lastErr
}

// TCPStream is a proxied TCP connection.
type TCPStream struct {
	st stream
	r  *proto.FrameReader
	w  *proto.FrameWriter
}

// DialTCP opens a proxied TCP connection.
//
// By default it does not wait for the server to reach the target: it returns
// once the request is sent, so the first data goes out with it and a new
// connection costs one round trip less. A refused target then shows up as an
// error from the first Read. Servers of every version accept this, since
// they read the request, answer, and only then read the data behind it.
// ClientConfig.WaitConnect restores the old wait.
func (c *Client) DialTCP(ctx context.Context, addr proto.Addr) (*TCPStream, error) {
	lazy := !c.cfg.WaitConnect
	_, st, err := c.openStream(ctx, CmdConnect, addr, nil, lazy)
	if err != nil {
		return nil, err
	}
	var r io.Reader = st
	if lazy {
		r = &statusReader{st: st, addr: addr}
	}
	return &TCPStream{st: st, r: &proto.FrameReader{R: r}, w: &proto.FrameWriter{W: st, Scheme: c.scheme.Load()}}, nil
}

// statusReader consumes the StreamResp before the first byte of data.
type statusReader struct {
	st   stream
	addr proto.Addr
	done bool
	err  error
}

func (r *statusReader) Read(p []byte) (int, error) {
	if !r.done {
		r.done = true
		var status [1]byte
		if _, err := io.ReadFull(r.st, status[:]); err != nil {
			r.err = err
		} else if err := proto.SkipPad(r.st); err != nil {
			r.err = err
		} else if status[0] != StatusOK {
			r.err = errors.New("tidal: remote refused " + r.addr.String())
		}
		if r.err != nil {
			r.st.Abort()
		}
	}
	if r.err != nil {
		return 0, r.err
	}
	return r.st.Read(p)
}

func (t *TCPStream) Read(p []byte) (int, error)  { return t.r.Read(p) }
func (t *TCPStream) Write(p []byte) (int, error) { return t.w.Write(p) }

// CloseWrite sends end-of-data; reading continues.
func (t *TCPStream) CloseWrite() error {
	t.w.WriteEnd()
	return t.st.CloseWrite()
}
func (t *TCPStream) Close() error { return t.st.Close() }

func (t *TCPStream) SetDeadline(d time.Time) error      { return t.st.SetDeadline(d) }
func (t *TCPStream) SetReadDeadline(d time.Time) error  { return t.st.SetReadDeadline(d) }
func (t *TCPStream) SetWriteDeadline(d time.Time) error { return t.st.SetWriteDeadline(d) }

// UDPAssoc is a client-side UDP association.
type UDPAssoc struct {
	Sess  *proto.UDPSession // nil on the TCP transport
	st    stream
	write func(inner []byte) error
	done  chan struct{}
	stop  func()
}

// OpenUDP creates an association; deliver receives (source addr, payload) and must not retain payload.
func (c *Client) OpenUDP(ctx context.Context, deliver func(proto.Addr, []byte)) (*UDPAssoc, error) {
	cc, st, err := c.openStream(ctx, CmdUDPAssoc, proto.Addr{Host: "0.0.0.0"}, c.cfg.FEC.Bytes())
	if err != nil {
		return nil, err
	}
	var idb [4]byte
	if _, err := io.ReadFull(st, idb[:]); err != nil {
		st.Abort()
		return nil, err
	}
	id := binary.BigEndian.Uint32(idb[:])
	onInner := func(inner []byte) {
		if a, n, err := proto.DecodeAddr(inner); err == nil {
			deliver(a, inner[n:])
		}
	}
	u := &UDPAssoc{st: st, done: make(chan struct{})}
	if q := cc.quicConn(); q != nil {
		sess := proto.NewUDPSession(id, c.cfg.FEC, func() int { return c.cfg.MaxDG }, sendDG(q, c.cfg.Loss), onInner)
		q.at.set(id, sess)
		u.Sess = sess
		u.write = sess.Send
		u.stop = func() { q.at.set(id, nil); sess.Close() }
		go func() { io.Copy(io.Discard, st); close(u.done) }()
	} else {
		var wmu sync.Mutex
		u.write = func(inner []byte) error {
			wmu.Lock()
			defer wmu.Unlock()
			return proto.WritePacket(st, inner)
		}
		u.stop = func() {}
		go func() {
			defer close(u.done)
			buf := make([]byte, 65535)
			for {
				p, err := proto.ReadPacket(st, buf)
				if err != nil {
					return
				}
				onInner(p)
			}
		}()
	}
	return u, nil
}

func (u *UDPAssoc) WriteTo(p []byte, a proto.Addr) error {
	inner := a.Append(make([]byte, 0, len(p)+20))
	return u.write(append(inner, p...))
}

// Done is closed when the server ends the association or the connection drops.
func (u *UDPAssoc) Done() <-chan struct{} { return u.done }

func (u *UDPAssoc) Close() error {
	u.stop()
	return u.st.Close()
}

// probeQUIC runs while the client is on the TCP fallback: every RetryQUIC it
// tries QUIC in the background; on success new streams move to QUIC and the
// old TCP session is closed once its last stream ends.
func (c *Client) probeQUIC() {
	for {
		time.Sleep(c.cfg.RetryQUIC)
		c.mu.Lock()
		if c.closed {
			c.probing = false
			c.mu.Unlock()
			return
		}
		old, onTCP := c.conn.(*tcpConn)
		if c.conn != nil && c.conn.alive() && !onTCP {
			c.probing = false
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), c.cfg.QUICTimeout)
		qc, err := c.dialQUIC(ctx)
		cancel()
		if err != nil {
			continue
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			qc.close()
			return
		}
		c.conn, c.quicAfter, c.probing = qc, time.Time{}, false
		c.mu.Unlock()
		c.cfg.Logf("tidal: quic reachable again, switched back")
		if old != nil {
			go func() {
				for old.alive() && old.sess.NumStreams() > 0 {
					time.Sleep(time.Second)
				}
				old.close()
			}()
		}
		return
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn != nil {
		c.conn.close()
	}
	return nil
}
