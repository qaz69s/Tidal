package proto

import (
	"bytes"
	"io"
	"testing"
	"time"
)

const sentinel = 0xA5

func ps(t *testing.T) *PaddingScheme {
	p, err := ParsePaddingScheme(DefaultPaddingScheme)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// next checks that exactly the block was consumed.
func next(t *testing.T, r io.Reader) {
	t.Helper()
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != sentinel {
		t.Fatalf("block not consumed exactly: %v %x", err, b)
	}
}

func TestPushCompat(t *testing.T) {
	scheme := ps(t)
	params := "cc=brutal:100;fec.floor=0.5"
	for i := 0; i < 200; i++ {
		blk := append(AppendPush(nil, scheme, params, 16, 128), sentinel)

		// a pre-0.9 client reads the scheme and skips the params as padding
		r := bytes.NewReader(blk)
		got, err := ReadPadScheme(r)
		if err != nil || got == nil || got.Text() != scheme.Text() {
			t.Fatalf("old reader: %v %v", got, err)
		}
		next(t, r)

		r = bytes.NewReader(blk)
		got, p, err := ReadPush(r)
		if err != nil || got == nil || got.Text() != scheme.Text() || p != params {
			t.Fatalf("new reader: %q %v", p, err)
		}
		next(t, r)
	}

	// a pre-0.9 server: scheme only
	r := bytes.NewReader(append(AppendSchemePush(nil, scheme, 16, 128), sentinel))
	got, p, err := ReadPush(r)
	if err != nil || got == nil || p != "" {
		t.Fatalf("old server push: %q %v", p, err)
	}
	next(t, r)

	// plain random padding
	r = bytes.NewReader(append(AppendPad(nil, 0, 64), sentinel))
	got, p, err = ReadPush(r)
	if err != nil || got != nil || p != "" {
		t.Fatalf("plain pad: %v %q %v", got, p, err)
	}
	next(t, r)
}

func TestHelloCompat(t *testing.T) {
	now := time.Now()
	hello := "caps=params;v=0.9.0"
	for i := 0; i < 100; i++ {
		req := append(BuildAuthHello("pw", now, 16, 128, hello), sentinel)

		// a pre-0.9 server verifies and skips the hello as padding
		r := bytes.NewReader(req)
		if err := VerifyAuth(r, "pw", now, nil); err != nil {
			t.Fatal(err)
		}
		next(t, r)

		r = bytes.NewReader(req)
		h, err := VerifyAuthHello(r, "pw", now, nil)
		if err != nil || h != hello {
			t.Fatalf("hello %q %v", h, err)
		}
		next(t, r)
	}
	// a pre-0.9 client
	r := bytes.NewReader(append(BuildAuth("pw", now, 16, 128), sentinel))
	h, err := VerifyAuthHello(r, "pw", now, nil)
	if err != nil || h != "" {
		t.Fatalf("old client: %q %v", h, err)
	}
	next(t, r)

	// wrong password still rejected, replay still caught
	if _, err := VerifyAuthHello(bytes.NewReader(BuildAuthHello("pw", now, 0, 0, hello)), "bad", now, nil); err != ErrAuthBad {
		t.Fatal("bad password accepted", err)
	}
	rc := NewReplayCache()
	req := BuildAuthHello("pw", now, 0, 0, hello)
	if _, err := VerifyAuthHello(bytes.NewReader(req), "pw", now, rc); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuthHello(bytes.NewReader(req), "pw", now, rc); err != ErrAuthReplay {
		t.Fatal("replay accepted", err)
	}
}

func TestParseParams(t *testing.T) {
	p, err := ParseParams(" b=2 ; a=1;;c=x=y\n")
	if err != nil || p["a"] != "1" || p["b"] != "2" || p["c"] != "x=y" {
		t.Fatal(p, err)
	}
	if p.String() != "a=1;b=2;c=x=y" {
		t.Fatal(p.String())
	}
	for _, bad := range []string{"novalue", "=1"} {
		if _, err := ParseParams(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
