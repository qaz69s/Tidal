package proto

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"strconv"
	"strings"
)

const (
	FrameData = 0x00
	FramePad  = 0x01
	FrameEnd  = 0x02 // sender finished writing (half-close); needed on transports without native half-close
	MaxFrame  = 65535
)

// PaddingScheme follows anytls syntax.
type PaddingScheme struct {
	Stop  int
	Lines [][]rng // nil entry for "c"
	text  string
}

type rng struct{ lo, hi int }

const DefaultPaddingScheme = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

// Text returns the scheme source it was parsed from.
func (ps *PaddingScheme) Text() string { return ps.text }

// PushMagic marks a padding scheme carried inside the padding of the
// server's auth-OK reply: "TPS1" | len(2) | scheme text | random.
// Old clients treat it as random padding and skip it.
const PushMagic = "TPS1"

// AppendSchemePush appends status-reply padding that carries the scheme.
func AppendSchemePush(b []byte, ps *PaddingScheme, extraMin, extraMax int) []byte {
	t := ps.text
	extra := extraMin
	if extraMax > extraMin {
		extra += mrand.IntN(extraMax - extraMin + 1)
	}
	n := len(PushMagic) + 2 + len(t) + extra
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	b = append(b, PushMagic...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(t)))
	b = append(b, t...)
	p := make([]byte, extra)
	crand.Read(p)
	return append(b, p...)
}

// ReadPadScheme reads a padding block (len(2)|body) and returns the pushed
// scheme in it, or nil if the body carries none or a bad one.
func ReadPadScheme(r io.Reader) (*PaddingScheme, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if len(body) < 6 || string(body[:4]) != PushMagic {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint16(body[4:]))
	if 6+n > len(body) {
		return nil, nil
	}
	ps, err := ParsePaddingScheme(string(body[6 : 6+n]))
	if err != nil {
		return nil, nil // ignore a bad push, keep the current scheme
	}
	return ps, nil
}

func ParsePaddingScheme(s string) (*PaddingScheme, error) {
	if len(s) > 4096 {
		return nil, errors.New("padding: scheme too long")
	}
	ps := &PaddingScheme{text: s}
	m := map[int][]rng{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("padding: bad line %q", line)
		}
		if k == "stop" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, err
			}
			ps.Stop = n
			continue
		}
		idx, err := strconv.Atoi(k)
		if err != nil {
			return nil, err
		}
		var rs []rng
		for _, part := range strings.Split(v, ",") {
			if part == "c" {
				rs = append(rs, rng{-1, -1})
				continue
			}
			a, b, ok := strings.Cut(part, "-")
			if !ok {
				return nil, fmt.Errorf("padding: bad range %q", part)
			}
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 != nil || e2 != nil || lo > hi || lo < 0 || hi > MaxFrame {
				return nil, fmt.Errorf("padding: bad range %q", part)
			}
			rs = append(rs, rng{lo, hi})
		}
		m[idx] = rs
	}
	if ps.Stop < 0 || ps.Stop > 256 {
		return nil, errors.New("padding: stop out of range")
	}
	ps.Lines = make([][]rng, ps.Stop)
	for i := 0; i < ps.Stop; i++ {
		ps.Lines[i] = m[i]
	}
	return ps, nil
}

// FrameWriter writes DATA/PAD frames applying the padding scheme to first Stop writes.
type FrameWriter struct {
	W      io.Writer
	Scheme *PaddingScheme
	n      int
	buf    []byte // reused output buffer
}

func appendFrame(b []byte, typ byte, body []byte) []byte {
	b = append(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

func appendPadFrame(b []byte, total int) []byte {
	// total = bytes on wire including 3B header
	if total < 3 {
		total = 3
	}
	// stream payload is encrypted by QUIC; zero padding is indistinguishable on the wire
	n := total - 3
	b = append(b, FramePad)
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	return append(b, make([]byte, n)...)
}

func (w *FrameWriter) Write(p []byte) (int, error) {
	written := len(p)
	out := w.buf[:0]
	if w.Scheme != nil && w.n < w.Scheme.Stop {
		line := w.Scheme.Lines[w.n]
		w.n++
		for _, r := range line {
			if r.lo < 0 { // check
				if len(p) == 0 {
					break
				}
				continue
			}
			target := r.lo
			if r.hi > r.lo {
				target += mrand.IntN(r.hi - r.lo + 1)
			}
			if len(p) == 0 {
				out = appendPadFrame(out, target)
				continue
			}
			room := target - 3
			if room <= 0 {
				room = 1
			}
			if room > len(p) {
				chunk := p
				p = nil
				out = appendFrame(out, FrameData, chunk)
				if pad := target - 3 - len(chunk); pad >= 3 {
					out = appendPadFrame(out, pad)
				}
			} else {
				out = appendFrame(out, FrameData, p[:room])
				p = p[room:]
			}
		}
	}
	for len(p) > 0 {
		n := len(p)
		if n > MaxFrame {
			n = MaxFrame
		}
		out = appendFrame(out, FrameData, p[:n])
		p = p[n:]
	}
	if len(out) == 0 {
		return written, nil
	}
	_, err := w.W.Write(out)
	if cap(out) <= 2*MaxFrame {
		w.buf = out[:0]
	}
	if err != nil {
		return 0, err
	}
	return written, nil
}

// FrameReader strips framing.
type FrameReader struct {
	R    io.Reader
	left int
}

var ErrBadFrame = errors.New("proto: bad frame type")

func (r *FrameReader) Read(p []byte) (int, error) {
	for r.left == 0 {
		var h [3]byte
		if _, err := io.ReadFull(r.R, h[:]); err != nil {
			return 0, err
		}
		l := int(binary.BigEndian.Uint16(h[1:]))
		switch h[0] {
		case FrameData:
			r.left = l
		case FrameEnd:
			return 0, io.EOF
		case FramePad:
			if _, err := io.CopyN(io.Discard, r.R, int64(l)); err != nil {
				return 0, err
			}
		default:
			return 0, ErrBadFrame
		}
	}
	if len(p) > r.left {
		p = p[:r.left]
	}
	n, err := r.R.Read(p)
	r.left -= n
	if err == io.EOF && r.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// WriteEnd signals end-of-data to the peer's FrameReader.
func (w *FrameWriter) WriteEnd() error {
	_, err := w.W.Write([]byte{FrameEnd, 0, 0})
	return err
}

// Packet framing for UDP carried inside a stream (TCP fallback): len(2B)|inner.
func WritePacket(w io.Writer, inner []byte) error {
	if len(inner) > MaxFrame {
		return ErrTooBig
	}
	b := make([]byte, 2, 2+len(inner))
	binary.BigEndian.PutUint16(b, uint16(len(inner)))
	_, err := w.Write(append(b, inner...))
	return err
}

func ReadPacket(r io.Reader, buf []byte) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > len(buf) {
		return nil, ErrTooBig
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}
