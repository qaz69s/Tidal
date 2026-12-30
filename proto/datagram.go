package proto

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qaz69s/Tidal/fec"
)

const (
	DGSource = 0x10
	DGRepair = 0x11
	DGReport = 0x12 // receiver -> sender loss report (adaptive FEC), v0.4

	adaptiveFlag    = 0x80 // high bit of the RepairPct byte in UDP_ASSOC
	reportInterval  = 500 * time.Millisecond
	reportFirst     = 100 * time.Millisecond
	reportFastCount = 5
	reportMinSent   = 20 // need at least this many datagrams in an interval to estimate loss

	DGHeaderLen  = 1 + 4 + 4 + 1 + 1
	SymHeaderLen = 2 + 2 + 1 + 1
	MaxFragments = 8
	padBucket    = 64

	decoderWindow = 64
	blockTTL      = 2 * time.Second
	fragTTL       = 2 * time.Second
)

var ErrTooBig = errors.New("proto: udp packet too large")

// FECConfig is negotiated in UDP_ASSOC.
type FECConfig struct {
	KMax      int           // max sources per block (1..128)
	RepairPct int           // repairs = ceil(k*pct/100); 0 disables FEC
	Flush     time.Duration // close a block this long after its first symbol
	// Adaptive: RepairPct is only the starting point; each side reports the loss
	// it sees and the sender picks repairs per block from the measured loss.
	Adaptive bool
	MinPct   int // adaptive floor (default 10)
	MaxPct   int // adaptive ceiling (default 100)
}

var DefaultFEC = FECConfig{KMax: 10, RepairPct: 30, Flush: 10 * time.Millisecond}

func (c FECConfig) Normalize() FECConfig {
	if c.KMax < 1 {
		c.KMax = 1
	}
	if c.KMax > fec.MaxK {
		c.KMax = fec.MaxK
	}
	if c.RepairPct < 0 {
		c.RepairPct = 0
	}
	if c.RepairPct > 100 {
		c.RepairPct = 100
	}
	if c.Flush <= 0 {
		c.Flush = time.Millisecond
	}
	if c.Adaptive && c.RepairPct == 0 {
		c.RepairPct = 30
	}
	if c.MinPct <= 0 {
		c.MinPct = 10
	}
	if c.MaxPct <= 0 || c.MaxPct > 100 {
		c.MaxPct = 100
	}
	if c.MinPct > c.MaxPct {
		c.MinPct = c.MaxPct
	}
	if c.Flush > 255*time.Millisecond {
		c.Flush = 255 * time.Millisecond
	}
	return c
}

func (c FECConfig) Bytes() []byte {
	c = c.Normalize()
	pct := byte(c.RepairPct)
	if c.Adaptive {
		pct |= adaptiveFlag
	}
	return []byte{byte(c.KMax), pct, byte(c.Flush / time.Millisecond)}
}

// FECConfigFrom parses the 3 config bytes. Min/MaxPct are local policy and
// take their defaults; a server may override them after parsing.
func FECConfigFrom(b [3]byte) FECConfig {
	return FECConfig{KMax: int(b[0]), RepairPct: int(b[1] &^ adaptiveFlag), Adaptive: b[1]&adaptiveFlag != 0,
		Flush: time.Duration(b[2]) * time.Millisecond}.Normalize()
}

// AdaptivePct picks the repair percentage for blocks of k sources at loss
// rate p: mean losses plus two standard deviations plus one spare.
func AdaptivePct(p float64, k, minPct, maxPct int) int {
	if p < 0 {
		p = 0
	}
	if p > 0.9 {
		p = 0.9
	}
	kf := float64(k)
	r := kf*p + 2*math.Sqrt(kf*p*(1-p)) + 1
	pct := int(math.Ceil(r / kf * 100))
	if pct < minPct {
		pct = minPct
	}
	if pct > maxPct {
		pct = maxPct
	}
	return pct
}

// Stats for observation/tests.
type Stats struct {
	SentSource, SentRepair        atomic.Uint64
	RecvSource, RecvRepair        atomic.Uint64
	Delivered, Recovered, Dropped atomic.Uint64
	Reports                       atomic.Uint64 // loss reports received
	CurPct                        atomic.Int64  // repair % currently used for sending
	LossPermille                  atomic.Int64  // smoothed loss estimate of our sending path
}

// UDPSession carries inner UDP packets (Addr|payload) over datagrams with FEC.
type UDPSession struct {
	AssocID uint32
	Cfg     FECConfig
	MaxDG   func() int         // current max datagram size
	SendDG  func([]byte) error // send one datagram
	Deliver func(inner []byte) // inner packet received
	Stats   Stats

	smu     sync.Mutex
	blockID uint32
	cur     [][]byte
	timer   *time.Timer
	fragID  uint16
	closed  bool
	pct     int // current repair % (== Cfg.RepairPct unless adaptive)

	// adaptive FEC
	txAll     atomic.Uint64 // datagrams sent (source+repair)
	rxAll     atomic.Uint64 // valid datagrams received (source+repair)
	lastTx    uint64        // txAll at the last accepted report
	lastRx    uint64        // peer's rx count in that report
	haveRep   bool
	lossEWMA  float64
	estimates int
	stopRep   chan struct{}

	rmu    sync.Mutex
	blocks map[uint32]*rxBlock
	maxBID uint32
	seen   bool
	frags  map[uint16]*fragBuf
	lastGC time.Time
}

type rxBlock struct {
	dec  *fec.Decoder
	born time.Time
}

type fragBuf struct {
	parts [][]byte
	got   int
	born  time.Time
}

func NewUDPSession(assocID uint32, cfg FECConfig, maxDG func() int, send func([]byte) error, deliver func([]byte)) *UDPSession {
	s := &UDPSession{AssocID: assocID, Cfg: cfg.Normalize(), MaxDG: maxDG, SendDG: send, Deliver: deliver,
		blocks: map[uint32]*rxBlock{}, frags: map[uint16]*fragBuf{}}
	s.pct = s.Cfg.RepairPct
	s.Stats.CurPct.Store(int64(s.pct))
	if s.Cfg.Adaptive {
		s.stopRep = make(chan struct{})
		go s.reportLoop()
	}
	return s
}

// reportLoop periodically tells the peer how many datagrams we received.
func (s *UDPSession) reportLoop() {
	// first reports come quickly (100 ms) so the estimate converges within
	// ~0.5 s of a flow starting; then every reportInterval.
	t := time.NewTimer(reportFirst)
	defer t.Stop()
	var last uint64
	sent := 0
	for {
		select {
		case <-s.stopRep:
			return
		case <-t.C:
			sent++
			if sent < reportFastCount {
				t.Reset(reportFirst)
			} else {
				t.Reset(reportInterval)
			}
			n := s.rxAll.Load()
			if n == last {
				continue
			}
			last = n
			b := make([]byte, DGHeaderLen+4, padBucket)
			b[0] = DGReport
			binary.BigEndian.PutUint32(b[1:], s.AssocID)
			binary.BigEndian.PutUint32(b[DGHeaderLen:], uint32(n))
			b = append(b, zeroPad[:padBucket-len(b)]...)
			s.SendDG(b)
		}
	}
}

// onReport updates the loss estimate and the repair percentage.
func (s *UDPSession) onReport(peerRx uint32) {
	s.Stats.Reports.Add(1)
	s.smu.Lock()
	defer s.smu.Unlock()
	tx := s.txAll.Load()
	if !s.haveRep {
		s.haveRep, s.lastTx, s.lastRx = true, tx, uint64(peerRx)
		return
	}
	dRx := uint64(peerRx - uint32(s.lastRx)) // wraps safely
	dTx := tx - s.lastTx
	if dTx < reportMinSent {
		return // too few samples; keep accumulating
	}
	s.lastTx, s.lastRx = tx, uint64(peerRx)
	loss := 1 - float64(dRx)/float64(dTx)
	if loss < 0 {
		loss = 0
	}
	s.estimates++
	if s.estimates == 1 {
		s.lossEWMA = loss
	} else if loss > s.lossEWMA {
		s.lossEWMA = 0.5*s.lossEWMA + 0.5*loss // react fast to worse loss
	} else {
		s.lossEWMA = 0.7*s.lossEWMA + 0.3*loss // recover slowly
	}
	s.pct = AdaptivePct(s.lossEWMA, s.Cfg.KMax, s.Cfg.MinPct, s.Cfg.MaxPct)
	s.Stats.CurPct.Store(int64(s.pct))
	s.Stats.LossPermille.Store(int64(s.lossEWMA * 1000))
}

func (s *UDPSession) hdr(typ byte, bid uint32, idx, k int) []byte {
	b := make([]byte, DGHeaderLen, s.MaxDG()+padBucket)
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], s.AssocID)
	binary.BigEndian.PutUint32(b[5:], bid)
	b[9] = byte(idx)
	b[10] = byte(k)
	return b
}

// Send splits inner into symbols and transmits them.
func (s *UDPSession) Send(inner []byte) error {
	maxDG := s.MaxDG()
	capData := maxDG - DGHeaderLen - SymHeaderLen
	if capData < 16 {
		return ErrTooBig
	}
	cnt := (len(inner) + capData - 1) / capData
	if cnt == 0 {
		cnt = 1
	}
	if cnt > MaxFragments {
		return ErrTooBig
	}
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.closed {
		return errors.New("proto: session closed")
	}
	s.fragID++
	fid := s.fragID
	for i := 0; i < cnt; i++ {
		lo := i * capData
		hi := lo + capData
		if hi > len(inner) {
			hi = len(inner)
		}
		data := inner[lo:hi]
		dg := s.hdr(DGSource, s.blockID, len(s.cur), 0)
		dg = binary.BigEndian.AppendUint16(dg, uint16(4+len(data)))
		dg = binary.BigEndian.AppendUint16(dg, fid)
		dg = append(dg, byte(i), byte(cnt))
		dg = append(dg, data...)
		if err := s.sendSourceLocked(dg, maxDG); err != nil {
			return err
		}
	}
	return nil
}

// sendSourceLocked sends a SOURCE datagram (header+symbol) and tracks the symbol for FEC.
// The symbol is kept as a sub-slice of dg, so dg must not be reused by the caller.
func (s *UDPSession) sendSourceLocked(dg []byte, maxDG int) error {
	symLen := len(dg) - DGHeaderLen
	// pad to 64B bucket, capped. Content is encrypted by QUIC, zeros are fine.
	want := (len(dg) + padBucket - 1) / padBucket * padBucket
	if want > maxDG {
		want = maxDG
	}
	if want > len(dg) {
		dg = append(dg, zeroPad[:want-len(dg)]...)
	}
	err := s.SendDG(dg)
	s.Stats.SentSource.Add(1)
	s.txAll.Add(1)
	if s.Cfg.RepairPct == 0 {
		s.blockID++
		return err
	}
	s.cur = append(s.cur, dg[DGHeaderLen:DGHeaderLen+symLen:DGHeaderLen+symLen])
	if len(s.cur) == 1 {
		bid := s.blockID
		s.timer = time.AfterFunc(s.Cfg.Flush, func() {
			s.smu.Lock()
			defer s.smu.Unlock()
			if s.blockID == bid && len(s.cur) > 0 {
				s.closeBlockLocked()
			}
		})
	}
	if len(s.cur) >= s.Cfg.KMax {
		s.closeBlockLocked()
	}
	return err
}

var zeroPad [padBucket]byte

func (s *UDPSession) closeBlockLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	k := len(s.cur)
	r := (k*s.pct + 99) / 100
	if r > fec.MaxR {
		r = fec.MaxR
	}
	reps := fec.Encode(s.blockID, s.cur, r)
	for j, rep := range reps {
		dg := s.hdr(DGRepair, s.blockID, k+j, k)
		dg = append(dg, rep...)
		s.SendDG(dg)
		s.Stats.SentRepair.Add(1)
		s.txAll.Add(1)
	}
	s.cur = nil
	s.blockID++
}

// Flush closes the current block immediately.
func (s *UDPSession) Flush() {
	s.smu.Lock()
	if len(s.cur) > 0 {
		s.closeBlockLocked()
	}
	s.smu.Unlock()
}

func (s *UDPSession) Close() {
	s.smu.Lock()
	if !s.closed && s.stopRep != nil {
		close(s.stopRep)
	}
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	s.smu.Unlock()
}

// PeekAssocID reads the assoc id of a datagram.
func PeekAssocID(dg []byte) (uint32, bool) {
	if len(dg) < DGHeaderLen || (dg[0] != DGSource && dg[0] != DGRepair && dg[0] != DGReport) {
		return 0, false
	}
	return binary.BigEndian.Uint32(dg[1:]), true
}

// Receive handles one incoming datagram.
func (s *UDPSession) Receive(dg []byte) {
	if len(dg) < DGHeaderLen {
		return
	}
	typ := dg[0]
	if typ == DGReport {
		if len(dg) >= DGHeaderLen+4 && s.Cfg.Adaptive {
			s.onReport(binary.BigEndian.Uint32(dg[DGHeaderLen:]))
		}
		return
	}
	bid := binary.BigEndian.Uint32(dg[5:])
	idx := int(dg[9])
	k := int(dg[10])
	body := dg[DGHeaderLen:]
	now := time.Now()

	s.rmu.Lock()
	var out [][]byte
	defer func() {
		s.rmu.Unlock()
		for _, sym := range out {
			s.deliverSymbol(sym)
		}
	}()

	if s.Cfg.RepairPct == 0 {
		if typ == DGSource && len(body) >= SymHeaderLen {
			l := int(binary.BigEndian.Uint16(body))
			if l >= 4 && 2+l <= len(body) {
				s.Stats.RecvSource.Add(1)
				s.rxAll.Add(1)
				out = append(out, body[:2+l])
			}
		}
		return
	}
	if !s.seen || int32(bid-s.maxBID) > 0 {
		s.maxBID = bid
		s.seen = true
	}
	if int32(s.maxBID-bid) >= decoderWindow {
		s.Stats.Dropped.Add(1)
		return
	}
	blk := s.blocks[bid]
	if blk == nil {
		blk = &rxBlock{dec: fec.NewDecoder(bid), born: now}
		s.blocks[bid] = blk
		if len(s.blocks) > 2*decoderWindow || now.Sub(s.lastGC) > 500*time.Millisecond {
			s.gcLocked(now)
			s.lastGC = now
		}
	}
	switch typ {
	case DGSource:
		if len(body) < SymHeaderLen {
			return
		}
		l := int(binary.BigEndian.Uint16(body))
		if l < 4 || 2+l > len(body) {
			return
		}
		sym := body[:2+l]
		s.Stats.RecvSource.Add(1)
		s.rxAll.Add(1)
		if !blk.dec.AddSource(idx, sym) {
			return
		}
		out = append(out, sym)
	case DGRepair:
		if k == 0 || idx < k {
			return
		}
		s.Stats.RecvRepair.Add(1)
		s.rxAll.Add(1)
		blk.dec.AddRepair(idx, k, body)
	default:
		return
	}
	if blk.dec.K > 0 && !blk.dec.Done {
		if rec, err := blk.dec.TryRecover(); err == nil {
			for _, sym := range rec {
				if len(sym) < 2 {
					continue
				}
				l := int(binary.BigEndian.Uint16(sym))
				if l < 4 || 2+l > len(sym) {
					continue
				}
				s.Stats.Recovered.Add(1)
				out = append(out, sym[:2+l])
			}
		}
	}
}

func (s *UDPSession) gcLocked(now time.Time) {
	for id, b := range s.blocks {
		if now.Sub(b.born) > blockTTL || int32(s.maxBID-id) >= decoderWindow {
			delete(s.blocks, id)
		}
	}
}

func (s *UDPSession) deliverSymbol(sym []byte) {
	fid := binary.BigEndian.Uint16(sym[2:])
	fi := int(sym[4])
	fc := int(sym[5])
	data := sym[6:]
	if fc <= 1 {
		s.Stats.Delivered.Add(1)
		s.Deliver(data) // symbol memory is owned by this session; Deliver must not retain it
		return
	}
	if fc > MaxFragments || fi >= fc {
		return
	}
	now := time.Now()
	s.rmu.Lock()
	for id, f := range s.frags {
		if now.Sub(f.born) > fragTTL {
			delete(s.frags, id)
		}
	}
	f := s.frags[fid]
	if f == nil || len(f.parts) != fc {
		f = &fragBuf{parts: make([][]byte, fc), born: now}
		s.frags[fid] = f
	}
	if f.parts[fi] == nil {
		f.parts[fi] = append([]byte(nil), data...)
		f.got++
	}
	var full []byte
	if f.got == fc {
		for _, p := range f.parts {
			full = append(full, p...)
		}
		delete(s.frags, fid)
	}
	s.rmu.Unlock()
	if full != nil {
		s.Stats.Delivered.Add(1)
		s.Deliver(full)
	}
}
