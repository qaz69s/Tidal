package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sync"
	"time"
)

const (
	AuthSkew     = 120 * time.Second
	replayTTL    = 300 * time.Second
	authLabel    = "AQ-AUTH-v1"
	authFixedLen = 8 + 16 + 32
)

var (
	ErrAuthExpired = errors.New("proto: auth timestamp out of window")
	ErrAuthReplay  = errors.New("proto: auth replay")
	ErrAuthBad     = errors.New("proto: auth mac mismatch")
)

func authMAC(password string, ts []byte, nonce []byte) []byte {
	k := sha256.Sum256([]byte(password))
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(authLabel))
	m.Write(ts)
	m.Write(nonce)
	return m.Sum(nil)
}

// BuildAuth builds AuthReq with random padding [padMin,padMax].
func BuildAuth(password string, now time.Time, padMin, padMax int) []byte {
	b := make([]byte, 0, authFixedLen+2+padMax)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Unix()))
	var nonce [16]byte
	rand.Read(nonce[:])
	b = append(b, nonce[:]...)
	b = append(b, authMAC(password, b[:8], nonce[:])...)
	return AppendPad(b, padMin, padMax)
}

// AppendPad appends padLen(2B)|random pad.
func AppendPad(b []byte, padMin, padMax int) []byte {
	n := padMin
	if padMax > padMin {
		n += mrand.IntN(padMax - padMin + 1)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	p := make([]byte, n)
	rand.Read(p)
	return append(b, p...)
}

func SkipPad(r io.Reader) error {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(l[:])))
	return err
}

// ReplayCache remembers nonces.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[[16]byte]time.Time
	last time.Time
}

func NewReplayCache() *ReplayCache { return &ReplayCache{seen: map[[16]byte]time.Time{}} }

func (c *ReplayCache) check(n [16]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.last) > time.Minute {
		for k, t := range c.seen {
			if now.Sub(t) > replayTTL {
				delete(c.seen, k)
			}
		}
		c.last = now
	}
	if _, ok := c.seen[n]; ok {
		return false
	}
	c.seen[n] = now
	return true
}

// VerifyAuth reads and verifies an AuthReq from r.
func VerifyAuth(r io.Reader, password string, now time.Time, rc *ReplayCache) error {
	if err := verifyFixed(r, password, now, rc); err != nil {
		return err
	}
	return SkipPad(r)
}

// verifyFixed reads and checks the fixed part (ts | nonce | mac).
func verifyFixed(r io.Reader, password string, now time.Time, rc *ReplayCache) error {
	var b [authFixedLen]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	// verify before reading padding, so a non-Tidal peer (prober, browser) is
	// rejected without consuming more of its bytes
	ts := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	if d := now.Sub(ts); d > AuthSkew || d < -AuthSkew {
		return ErrAuthExpired
	}
	if !hmac.Equal(authMAC(password, b[:8], b[8:24]), b[24:56]) {
		return ErrAuthBad
	}
	if rc != nil && !rc.check([16]byte(b[8:24]), now) {
		return ErrAuthReplay
	}
	return nil
}
