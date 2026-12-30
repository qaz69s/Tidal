// Package pktfec adds forward error correction under QUIC, at the UDP socket.
//
// QUIC packets go on the wire unchanged. Every K packets sent to a peer (or
// after a short flush delay) the sender adds repair packets: RLNC/Cauchy
// combinations of the block, identified by the CRC-32C of each member. The
// receiver keeps the packets it got recently, and when a block's repairs
// arrive it rebuilds what is missing and hands it to QUIC as if it had
// arrived, before QUIC declares it lost. So a lost packet costs neither a
// retransmission nor a round trip, and BBR sees no loss.
//
// Control packets (repairs, manifests, loss reports) look like QUIC
// short-header packets: a first byte 01xxxxxx, then random-looking bytes.
// They are encrypted with AES-GCM under a key derived from the password and
// carry a cheap keyed tag so the receiver recognises them without trying to
// decrypt every QUIC packet.
//
// Use is negotiated: the initiator (client) sends loss reports; a peer that
// receives a valid report starts reporting back; each side sends repairs only
// to a peer it has received a report from. An old peer never reports, so it
// never receives anything extra.
//
// The repair ratio adapts to the loss each side reports, from MinPct to
// MaxPct. When the ratio is 0 the sender still sends a small manifest per
// block (its members' CRCs), so the receiver can keep measuring loss.
package pktfec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/qaz69s/Tidal/fec"
)

const (
	typeRepair   = 1
	typeManifest = 2
	typeReport   = 3

	nonceLen = 12
	tagLen   = 8
	ctrlHdr  = 1 + nonceLen + tagLen // + AEAD tag 16 after the ciphertext

	recentMax    = 1024                   // packets remembered per peer
	recentAge    = 600 * time.Millisecond // and for how long
	blockAge     = 600 * time.Millisecond // how long an incomplete block is kept
	reportEvery  = 250 * time.Millisecond
	peerIdle     = 2 * time.Minute
	lossAlpha    = 0.3
	repairPadMax = 1500
	clockTick    = 20 * time.Millisecond
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Options configure a Conn.
type Options struct {
	// Initiator sends the first loss reports (the client). A non-initiator
	// (the server) only reports to peers that reported to it.
	Initiator bool
	K         int           // packets per block, default 32, at most 64
	Flush     time.Duration // close a partial block after this, default 3ms
	StartPct  int           // initial repair percentage, default 10
	MinPct    int           // default 0
	MaxPct    int           // default 50
	Fixed     bool          // keep StartPct, ignore reports
	// LossFloor: a reported loss rate at or below this sends no repairs
	// (manifests only), whatever MinPct says. Default 0.001 (0.1%).
	LossFloor float64
}

// Tuning changes a live Conn. Negative (or zero for durations) fields are
// left as they are.
type Tuning struct {
	K         int
	Flush     time.Duration
	MinPct    int
	MaxPct    int
	LossFloor float64 // < 0: unchanged
}

// NoTuning leaves everything unchanged; set the fields to change.
func NoTuning() Tuning { return Tuning{K: -1, MinPct: -1, MaxPct: -1, LossFloor: -1} }

// Stats are counters for tests and logs.
type Stats struct {
	Repairs, Manifests, Reports uint64 // sent
	Recovered                   uint64 // packets rebuilt and delivered
	Missed                      uint64 // packets seen missing in blocks (before repair)
	BadCRC, Expired             uint64 // rebuilt packets that failed their CRC; blocks dropped unrecovered
	Pct                         int    // current repair percentage to the last peer that reported
}

// Conn wraps a UDP socket. It implements net.PacketConn and is what QUIC is
// given in place of the socket.
type Conn struct {
	pc   net.PacketConn
	opt  Options
	aead cipher.AEAD
	tagb cipher.Block

	mu      sync.Mutex
	peers   map[netip.AddrPort]*peer
	now     time.Time  // coarse clock, ticked by loop; per-packet time.Now is avoided
	pending []delivery // recovered packets waiting for ReadFrom
	stats   Stats
	closed  chan struct{}
	once    sync.Once
}

type delivery struct {
	b    []byte
	addr net.Addr
}

type peer struct {
	addr     net.Addr
	lastSeen time.Time
	remote   bool // has reported to us: sends us repairs, wants ours
	reported bool // we have sent it at least one report

	// sending
	blockID uint32
	src     [][]byte // length-prefixed copies of this block's packets (when repairing)
	srcBuf  [][]byte // reused backing buffers for src
	crcs    []uint32
	timer   *time.Timer
	pct     int
	loss    float64
	lossSet bool

	// receiving
	recent   map[uint32][]byte
	ring     [recentMax]recentEntry // circular, oldest at ringHead
	slots    [recentMax][]byte      // reused packet buffers, one per ring position
	ringHead int
	ringLen  int
	blocks   map[uint32]*rblock
	expected uint32 // since our last report
	missing  uint32
}

type recentEntry struct {
	crc uint32
	t   time.Time
}

type rblock struct {
	created time.Time
	crcs    []uint32
	dec     *fec.Decoder
	counted bool
	done    bool
}

// New wraps pc. password keys the control packets.
func New(pc net.PacketConn, password string, opt Options) *Conn {
	if opt.K <= 0 {
		opt.K = 32
	}
	if opt.K > 64 {
		opt.K = 64
	}
	if opt.Flush <= 0 {
		opt.Flush = 3 * time.Millisecond
	}
	if opt.StartPct == 0 && !opt.Fixed {
		opt.StartPct = 10
	}
	if opt.MaxPct <= 0 {
		opt.MaxPct = 50
	}
	if opt.LossFloor <= 0 {
		opt.LossFloor = defaultLossFloor
	}
	k := sha256.Sum256([]byte("tidal-pktfec-v1\x00" + password))
	blk, _ := aes.NewCipher(k[:16])
	aead, _ := cipher.NewGCM(blk)
	k2 := sha256.Sum256(append([]byte("tidal-pktfec-tag\x00"), k[:]...))
	tagb, _ := aes.NewCipher(k2[:16])
	c := &Conn{pc: pc, opt: opt, aead: aead, tagb: tagb, peers: map[netip.AddrPort]*peer{}, now: time.Now(), closed: make(chan struct{})}
	go c.loop()
	return c
}

const defaultLossFloor = 0.001

// Tune applies t to the connection and re-derives each peer's repair ratio.
func (c *Conn) Tune(t Tuning) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.K > 0 {
		c.opt.K = min(t.K, 64)
	}
	if t.Flush > 0 {
		c.opt.Flush = t.Flush
	}
	if t.MinPct >= 0 {
		c.opt.MinPct = min(t.MinPct, 100)
	}
	if t.MaxPct > 0 {
		c.opt.MaxPct = min(t.MaxPct, 100)
	}
	if c.opt.MinPct > c.opt.MaxPct {
		c.opt.MinPct = c.opt.MaxPct
	}
	if t.LossFloor >= 0 {
		c.opt.LossFloor = t.LossFloor
	}
	if c.opt.Fixed {
		return
	}
	for _, p := range c.peers {
		if p.lossSet {
			p.pct = targetPct(p.loss, c.opt)
		}
	}
}

// Stats returns a snapshot of the counters.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *Conn) peerLocked(addr net.Addr, create bool) *peer {
	key := addrKey(addr)
	p := c.peers[key]
	if p == nil && create {
		p = &peer{addr: addr, pct: c.opt.StartPct, recent: map[uint32][]byte{}, blocks: map[uint32]*rblock{}}
		c.peers[key] = p
	}
	return p
}

// ---------------- control packet framing ----------------

func (c *Conn) tag(nonce []byte, out []byte) {
	var in, o [16]byte
	copy(in[:], nonce)
	c.tagb.Encrypt(o[:], in[:])
	copy(out, o[:tagLen])
}

func (c *Conn) seal(plain []byte) []byte {
	out := make([]byte, ctrlHdr, ctrlHdr+len(plain)+16)
	io.ReadFull(rand.Reader, out[:1+nonceLen])
	out[0] = 0x40 | out[0]&0x3f
	nonce := out[1 : 1+nonceLen]
	c.tag(nonce, out[1+nonceLen:ctrlHdr])
	return c.aead.Seal(out, nonce, plain, nil)
}

// open returns the plaintext of a control packet, or nil for anything else
// (a QUIC packet). The keyed tag rejects QUIC packets with one AES block.
func (c *Conn) open(b []byte) []byte {
	if len(b) < ctrlHdr+16+1 || b[0]&0xc0 != 0x40 {
		return nil
	}
	nonce := b[1 : 1+nonceLen]
	var t [tagLen]byte
	c.tag(nonce, t[:])
	for i := range t {
		if t[i] != b[1+nonceLen+i] {
			return nil
		}
	}
	plain, err := c.aead.Open(nil, nonce, b[ctrlHdr:], nil)
	if err != nil {
		return nil
	}
	return plain
}

// ---------------- net.PacketConn ----------------

func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.pc.WriteTo(b, addr)
	if err != nil {
		return n, err
	}
	c.mu.Lock()
	c.sentLocked(b, addr)
	c.mu.Unlock()
	return n, nil
}

// sentLocked accounts one QUIC packet that went out to addr.
func (c *Conn) sentLocked(b []byte, addr net.Addr) {
	p := c.peerLocked(addr, c.opt.Initiator)
	if p == nil {
		return
	}
	if c.opt.Initiator && !p.reported {
		c.sendReportLocked(p)
	}
	if p.remote {
		if p.pct > 0 { // keep a copy only when repairs will be made
			// Index by src, not crcs: the ratio can rise mid-block (a loss
			// report or Tune), leaving src shorter than crcs. That block
			// then goes out as a manifest (see flushLocked).
			i := len(p.src)
			if len(p.srcBuf) <= i {
				p.srcBuf = append(p.srcBuf, make([]byte, 0, 1500))
			}
			sym := append(p.srcBuf[i][:0], byte(len(b)>>8), byte(len(b)))
			sym = append(sym, b...)
			p.srcBuf[i] = sym
			p.src = append(p.src, sym)
		}
		p.crcs = append(p.crcs, crc32.Checksum(b, castagnoli))
		if len(p.crcs) >= c.opt.K {
			c.flushLocked(p)
		} else if len(p.crcs) == 1 {
			if p.timer == nil {
				p.timer = time.AfterFunc(c.opt.Flush, func() {
					c.mu.Lock()
					c.flushLocked(p)
					c.mu.Unlock()
				})
			} else {
				p.timer.Reset(c.opt.Flush)
			}
		}
	}
	p.lastSeen = c.now
}

// flushLocked closes the current block: repairs when the ratio is above 0,
// else a manifest so the receiver can still measure loss.
func (c *Conn) flushLocked(p *peer) {
	k := len(p.crcs)
	if k == 0 {
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	id := p.blockID
	p.blockID++
	r := 0
	if len(p.src) == k { // copies were kept for the whole block
		r = (k*p.pct + 99) / 100
	}
	hdr := make([]byte, 0, 7+4*k)
	if r == 0 {
		hdr = append(hdr, typeManifest)
	} else {
		hdr = append(hdr, typeRepair)
	}
	hdr = binary.BigEndian.AppendUint32(hdr, id)
	hdr = append(hdr, byte(k), 0)
	for _, x := range p.crcs {
		hdr = binary.BigEndian.AppendUint32(hdr, x)
	}
	if r == 0 {
		c.pc.WriteTo(c.seal(hdr), p.addr)
		c.stats.Manifests++
	} else {
		if r > fec.MaxR {
			r = fec.MaxR
		}
		for j, sym := range fec.Encode(id, p.src, r) {
			pl := make([]byte, 0, len(hdr)+len(sym))
			pl = append(pl, hdr...)
			pl[6] = byte(j)
			pl = append(pl, sym...)
			c.pc.WriteTo(c.seal(pl), p.addr)
			c.stats.Repairs++
		}
	}
	p.src = p.src[:0]
	p.crcs = p.crcs[:0]
}

func (c *Conn) popPending() (delivery, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) == 0 {
		return delivery{}, false
	}
	d := c.pending[0]
	c.pending = c.pending[1:]
	return d, true
}

func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if len(c.pending) > 0 {
			d := c.pending[0]
			c.pending = c.pending[1:]
			c.mu.Unlock()
			return copy(b, d.b), d.addr, nil
		}
		c.mu.Unlock()
		n, addr, err := c.pc.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		pkt := b[:n]
		if plain := c.open(pkt); plain != nil {
			c.handleCtrl(plain, addr)
			continue
		}
		c.mu.Lock()
		c.receivedLocked(pkt, addr)
		c.mu.Unlock()
		return n, addr, nil
	}
}

// receivedLocked accounts one QUIC packet that arrived from addr.
func (c *Conn) receivedLocked(pkt []byte, addr net.Addr) {
	if p := c.peerLocked(addr, false); p != nil {
		p.lastSeen = c.now
		if p.remote {
			c.rememberLocked(p, pkt)
		}
	}
}

func (c *Conn) rememberLocked(p *peer, pkt []byte) {
	crc := crc32.Checksum(pkt, castagnoli)
	if _, ok := p.recent[crc]; ok {
		return
	}
	if p.ringLen == recentMax {
		p.dropOldest()
	}
	pos := (p.ringHead + p.ringLen) % recentMax
	p.ring[pos] = recentEntry{crc, c.now}
	p.ringLen++
	if cap(p.slots[pos]) < 2+len(pkt) {
		p.slots[pos] = make([]byte, 0, max(1500, 2+len(pkt)))
	}
	sym := append(p.slots[pos][:0], byte(len(pkt)>>8), byte(len(pkt)))
	sym = append(sym, pkt...)
	p.slots[pos] = sym
	p.recent[crc] = sym
}

func (p *peer) dropOldest() {
	delete(p.recent, p.ring[p.ringHead].crc)
	p.ringHead = (p.ringHead + 1) % recentMax
	p.ringLen--
}

func (c *Conn) handleCtrl(pl []byte, addr net.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.peerLocked(addr, true)
	p.lastSeen = time.Now()
	switch pl[0] {
	case typeReport:
		if len(pl) < 9 {
			return
		}
		if !p.remote {
			p.remote = true
		}
		exp := binary.BigEndian.Uint32(pl[1:5])
		miss := binary.BigEndian.Uint32(pl[5:9])
		if exp > 0 && !c.opt.Fixed {
			l := float64(miss) / float64(exp)
			if !p.lossSet {
				p.loss, p.lossSet = l, true
			} else {
				p.loss = (1-lossAlpha)*p.loss + lossAlpha*l
			}
			p.pct = targetPct(p.loss, c.opt)
		}
		c.stats.Pct = p.pct
		if !c.opt.Initiator && !p.reported {
			c.sendReportLocked(p) // answer at once so the initiator starts too
		}
	case typeRepair, typeManifest:
		if !p.remote || len(pl) < 7 {
			return
		}
		id := binary.BigEndian.Uint32(pl[1:5])
		k, j := int(pl[5]), int(pl[6])
		if k == 0 || len(pl) < 7+4*k {
			return
		}
		blk := p.blocks[id]
		if blk == nil {
			blk = &rblock{created: time.Now(), crcs: make([]uint32, k), dec: fec.NewDecoder(id)}
			for i := range blk.crcs {
				blk.crcs[i] = binary.BigEndian.Uint32(pl[7+4*i:])
			}
			p.blocks[id] = blk
		}
		if blk.done {
			return
		}
		miss := 0
		for i, crc := range blk.crcs {
			if sym, ok := p.recent[crc]; ok {
				blk.dec.AddSource(i, sym)
			} else {
				miss++
			}
		}
		if !blk.counted {
			blk.counted = true
			p.expected += uint32(k)
			p.missing += uint32(miss)
			c.stats.Missed += uint64(miss)
		}
		if pl[0] == typeManifest {
			blk.done = true
			return
		}
		blk.dec.AddRepair(k+j, k, append([]byte(nil), pl[7+4*k:]...))
		if miss == 0 {
			blk.done = true
			return
		}
		rec, err := blk.dec.TryRecover()
		if err != nil {
			return
		}
		blk.done = true
		for i, sym := range rec {
			if len(sym) < 2 {
				continue
			}
			n := int(binary.BigEndian.Uint16(sym))
			if n > len(sym)-2 || crc32.Checksum(sym[2:2+n], castagnoli) != blk.crcs[i] {
				c.stats.BadCRC++
				continue
			}
			pkt := sym[2 : 2+n]
			c.rememberLocked(p, pkt)
			c.pending = append(c.pending, delivery{pkt, addr})
			c.stats.Recovered++
		}
	}
}

// targetPct: QUIC still retransmits what FEC misses, so the aim is to
// rebuild most losses, not all: 1.5x the loss plus one point, rounded up.
// A path at or below LossFloor gets 0 (manifests only).
func targetPct(loss float64, o Options) int {
	floor := o.LossFloor
	if floor <= 0 {
		floor = defaultLossFloor
	}
	if loss <= floor {
		return 0
	}
	pct := int(loss*150+0.999) + 1
	if pct < o.MinPct {
		pct = o.MinPct
	}
	if pct > o.MaxPct {
		pct = o.MaxPct
	}
	return pct
}

func (c *Conn) sendReportLocked(p *peer) {
	pl := make([]byte, 9)
	pl[0] = typeReport
	binary.BigEndian.PutUint32(pl[1:], p.expected)
	binary.BigEndian.PutUint32(pl[5:], p.missing)
	p.expected, p.missing = 0, 0
	p.reported = true
	c.pc.WriteTo(c.seal(pl), p.addr)
	c.stats.Reports++
}

// loop sends periodic reports and drops stale state.
func (c *Conn) loop() {
	t := time.NewTicker(reportEvery)
	defer t.Stop()
	clk := time.NewTicker(clockTick)
	defer clk.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-clk.C:
			c.mu.Lock()
			c.now = time.Now()
			c.mu.Unlock()
			continue
		case <-t.C:
		}
		now := time.Now()
		c.mu.Lock()
		c.now = now
		for key, p := range c.peers {
			if now.Sub(p.lastSeen) > peerIdle {
				if p.timer != nil {
					p.timer.Stop()
				}
				delete(c.peers, key)
				continue
			}
			if c.opt.Initiator || p.remote {
				c.sendReportLocked(p)
			}
			for id, b := range p.blocks {
				if now.Sub(b.created) > blockAge {
					if !b.done {
						c.stats.Expired++
					}
					delete(p.blocks, id)
				}
			}
			for p.ringLen > 0 && now.Sub(p.ring[p.ringHead].t) > recentAge {
				p.dropOldest()
			}
		}
		c.mu.Unlock()
	}
}

func (c *Conn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.pc.Close()
}
func (c *Conn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

// SetReadBuffer and SetWriteBuffer pass through, so QUIC can still raise
// the socket buffers.
func (c *Conn) SetReadBuffer(n int) error {
	if s, ok := c.pc.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(n)
	}
	return nil
}
func (c *Conn) SetWriteBuffer(n int) error {
	if s, ok := c.pc.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(n)
	}
	return nil
}

// addrKey maps an address to a comparable key without allocating for UDP
// addresses (the common case).
func addrKey(a net.Addr) netip.AddrPort {
	if ua, ok := a.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// Options returns the current options (after defaults and Tune).
func (c *Conn) Options() Options {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opt
}
