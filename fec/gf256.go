// Package fec implements random linear network coding over GF(2^8).
package fec

var (
	expTab [512]byte
	logTab [256]byte
	mulTab [256][256]byte // mulTab[c][x] = c*x

	// Split nibble tables for the SIMD kernels:
	// c*x == mulTabLo[c][x&15] ^ mulTabHi[c][x>>4].
	mulTabLo [256][16]byte
	mulTabHi [256][16]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		expTab[i] = byte(x)
		logTab[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		expTab[i] = expTab[i-255]
	}
	for c := 1; c < 256; c++ {
		for x := 1; x < 256; x++ {
			mulTab[c][x] = expTab[int(logTab[c])+int(logTab[x])]
		}
	}
	for c := 0; c < 256; c++ {
		for n := 0; n < 16; n++ {
			mulTabLo[c][n] = mulTab[c][n]
			mulTabHi[c][n] = mulTab[c][n<<4]
		}
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return expTab[int(logTab[a])+int(logTab[b])]
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("gf: inverse of zero")
	}
	return expTab[255-int(logTab[a])]
}

// mulAddSlice: dst[i] ^= c*src[i]  (len(dst) >= len(src))
//
// The bulk is handled by an architecture kernel (AVX2/SSSE3 PSHUFB on amd64,
// NEON TBL on arm64) when available; the remainder uses the table code below.
// Both paths produce byte-identical output.
func mulAddSlice(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	dst = dst[:len(src)]
	if c == 1 {
		xorSlice(dst, src)
		return
	}
	if n := mulAddSIMD(c, dst, src); n > 0 {
		dst, src = dst[n:], src[n:]
	}
	mulAddGeneric(dst, src, c)
}

// mulAddGeneric is the portable dst[i] ^= c*src[i] (c >= 2, len(dst) == len(src)).
func mulAddGeneric(dst, src []byte, c byte) {
	t := &mulTab[c]
	i := 0
	for ; i+8 <= len(src); i += 8 {
		d := dst[i : i+8 : i+8]
		s := src[i : i+8 : i+8]
		d[0] ^= t[s[0]]
		d[1] ^= t[s[1]]
		d[2] ^= t[s[2]]
		d[3] ^= t[s[3]]
		d[4] ^= t[s[4]]
		d[5] ^= t[s[5]]
		d[6] ^= t[s[6]]
		d[7] ^= t[s[7]]
	}
	for ; i < len(src); i++ {
		dst[i] ^= t[src[i]]
	}
}

// mulSlice: dst[i] = c*dst[i]
func mulSlice(dst []byte, c byte) {
	if c == 1 {
		return
	}
	if n := mulSIMD(c, dst); n > 0 {
		dst = dst[n:]
	}
	mulGeneric(dst, c)
}

// mulGeneric is the portable dst[i] = c*dst[i].
func mulGeneric(dst []byte, c byte) {
	t := &mulTab[c]
	for i, s := range dst {
		dst[i] = t[s]
	}
}
