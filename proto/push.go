package proto

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sort"
	"strings"
	"time"
)

// Records carried inside padding blocks (padLen(2) | body). A peer that does
// not know a record skips the whole block as random padding, so each record
// is optional and backward compatible in both directions.
//
// Server auth-OK reply body:  "TPS1" | len(2) | scheme | ["TSP1" | len(2) | params] | random
// Client AuthReq pad body:    ["TCH1" | len(2) | hello] | random
//
// params and hello are "key=value" pairs separated by ';'. Unknown keys are
// ignored, so a server can add new keys without breaking any client.
const (
	ParamsMagic = "TSP1" // server -> client tuning (v0.9+)
	HelloMagic  = "TCH1" // client -> server version and capabilities (v0.9+)
	maxRecord   = 4096
)

// Params is a set of key=value settings.
type Params map[string]string

// ParseParams parses "k=v;k=v". Empty items are skipped; an item without '='
// or with an empty key is an error.
func ParseParams(s string) (Params, error) {
	p := Params{}
	for _, it := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == '\n' || r == ',' }) {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		k, v, ok := strings.Cut(it, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" {
			return nil, errors.New("params: want key=value, got " + it)
		}
		p[k] = v
	}
	return p, nil
}

// String encodes p with sorted keys.
func (p Params) String() string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(p[k])
	}
	return b.String()
}

func appendRecord(b []byte, magic, text string) []byte {
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(text)))
	return append(b, text...)
}

// readRecord returns the record text at body[off:] if it starts with magic.
func readRecord(body []byte, off int, magic string) (string, int, bool) {
	if len(body)-off < 6 || string(body[off:off+4]) != magic {
		return "", off, false
	}
	n := int(binary.BigEndian.Uint16(body[off+4:]))
	if off+6+n > len(body) {
		return "", off, false
	}
	return string(body[off+6 : off+6+n]), off + 6 + n, true
}

func randExtra(min, max int) []byte {
	n := min
	if max > min {
		n += mrand.IntN(max - min + 1)
	}
	p := make([]byte, n)
	crand.Read(p)
	return p
}

// AppendPush appends the auth-OK padding block carrying the padding scheme
// and, when non-empty, the server params.
func AppendPush(b []byte, ps *PaddingScheme, params string, extraMin, extraMax int) []byte {
	if len(params) > maxRecord {
		params = ""
	}
	body := appendRecord(nil, PushMagic, ps.text)
	if params != "" {
		body = appendRecord(body, ParamsMagic, params)
	}
	body = append(body, randExtra(extraMin, extraMax)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

// ReadPush reads the auth-OK padding block. It returns the pushed scheme
// (nil if none or invalid) and the pushed params text ("" if none).
func ReadPush(r io.Reader) (*PaddingScheme, string, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, "", err
	}
	body := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, "", err
	}
	text, off, ok := readRecord(body, 0, PushMagic)
	if !ok {
		return nil, "", nil
	}
	ps, err := ParsePaddingScheme(text)
	if err != nil {
		ps = nil // ignore a bad push, keep the current scheme
	}
	params, _, _ := readRecord(body, off, ParamsMagic)
	return ps, params, nil
}

// BuildAuthHello is BuildAuth whose padding also carries the client hello.
func BuildAuthHello(password string, now time.Time, padMin, padMax int, hello string) []byte {
	if hello == "" || len(hello) > maxRecord {
		return BuildAuth(password, now, padMin, padMax)
	}
	b := BuildAuth(password, now, 0, 0)
	b = b[:authFixedLen]
	body := appendRecord(nil, HelloMagic, hello)
	body = append(body, randExtra(padMin, padMax)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

// VerifyAuthHello is VerifyAuth that also returns the client hello ("" for
// clients before v0.9).
func VerifyAuthHello(r io.Reader, password string, now time.Time, rc *ReplayCache) (string, error) {
	if err := verifyFixed(r, password, now, rc); err != nil {
		return "", err
	}
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	head := n
	if head > 6+maxRecord {
		head = 6 + maxRecord
	}
	body := make([]byte, head)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", err
	}
	if _, err := io.CopyN(io.Discard, r, int64(n-head)); err != nil {
		return "", err
	}
	hello, _, _ := readRecord(body, 0, HelloMagic)
	return hello, nil
}
