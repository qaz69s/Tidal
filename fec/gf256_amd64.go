//go:build !noasm

package fec

import "golang.org/x/sys/cpu"

var (
	useAVX2  = cpu.X86.HasAVX2
	useSSSE3 = cpu.X86.HasSSSE3
)

const simdKernel = "amd64"

// dst[i] ^= lo[src[i]&15] ^ hi[src[i]>>4] for i < n; n is a multiple of 32.
//
//go:noescape
func mulAddAVX2(lo, hi *[16]byte, dst, src []byte, n int)

// dst[i] = lo[src[i]&15] ^ hi[src[i]>>4] for i < n; n is a multiple of 32.
//
//go:noescape
func mulAVX2(lo, hi *[16]byte, dst, src []byte, n int)

// As above, n is a multiple of 16.
//
//go:noescape
func mulAddSSSE3(lo, hi *[16]byte, dst, src []byte, n int)

//go:noescape
func mulSSSE3(lo, hi *[16]byte, dst, src []byte, n int)

// mulAddSIMD processes a prefix of src and returns its length.
func mulAddSIMD(c byte, dst, src []byte) int {
	switch {
	case useAVX2:
		n := len(src) &^ 31
		if n > 0 {
			mulAddAVX2(&mulTabLo[c], &mulTabHi[c], dst, src, n)
		}
		return n
	case useSSSE3:
		n := len(src) &^ 15
		if n > 0 {
			mulAddSSSE3(&mulTabLo[c], &mulTabHi[c], dst, src, n)
		}
		return n
	}
	return 0
}

func mulSIMD(c byte, dst []byte) int {
	switch {
	case useAVX2:
		n := len(dst) &^ 31
		if n > 0 {
			mulAVX2(&mulTabLo[c], &mulTabHi[c], dst, dst, n)
		}
		return n
	case useSSSE3:
		n := len(dst) &^ 15
		if n > 0 {
			mulSSSE3(&mulTabLo[c], &mulTabHi[c], dst, dst, n)
		}
		return n
	}
	return 0
}
