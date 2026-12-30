//go:build !noasm

package fec

import "golang.org/x/sys/cpu"

var useNEON = cpu.ARM64.HasASIMD

const simdKernel = "arm64"

// dst[i] ^= lo[src[i]&15] ^ hi[src[i]>>4] for i < n; n is a multiple of 32.
//
//go:noescape
func mulAddNEON(lo, hi *[16]byte, dst, src []byte, n int)

// dst[i] = lo[src[i]&15] ^ hi[src[i]>>4] for i < n; n is a multiple of 32.
//
//go:noescape
func mulNEON(lo, hi *[16]byte, dst, src []byte, n int)

func mulAddSIMD(c byte, dst, src []byte) int {
	if !useNEON {
		return 0
	}
	n := len(src) &^ 31
	if n > 0 {
		mulAddNEON(&mulTabLo[c], &mulTabHi[c], dst, src, n)
	}
	return n
}

func mulSIMD(c byte, dst []byte) int {
	if !useNEON {
		return 0
	}
	n := len(dst) &^ 31
	if n > 0 {
		mulNEON(&mulTabLo[c], &mulTabHi[c], dst, dst, n)
	}
	return n
}
