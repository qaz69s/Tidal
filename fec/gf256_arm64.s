//go:build !noasm

#include "textflag.h"

// Split-nibble GF(2^8) multiply with TBL: c*x = lo[x&15] ^ hi[x>>4].
// Arguments: lo, hi *[16]byte; dst, src []byte; n int (multiple of 32).

#define NEON_SETUP \
	MOVD lo+0(FP), R0 \
	MOVD hi+8(FP), R1 \
	MOVD dst_base+16(FP), R2 \
	MOVD src_base+40(FP), R3 \
	MOVD n+64(FP), R4 \
	LSR  $5, R4 \
	VLD1 (R0), [V0.B16] \
	VLD1 (R1), [V1.B16] \
	VMOVI $15, V2.B16

// V3,V4 <- c*V3, c*V4 (clobbers V7, V16)
#define NEON_MUL \
	VUSHR $4, V3.B16, V7.B16 \
	VUSHR $4, V4.B16, V16.B16 \
	VAND  V2.B16, V3.B16, V3.B16 \
	VAND  V2.B16, V4.B16, V4.B16 \
	VTBL  V3.B16, [V0.B16], V3.B16 \
	VTBL  V4.B16, [V0.B16], V4.B16 \
	VTBL  V7.B16, [V1.B16], V7.B16 \
	VTBL  V16.B16, [V1.B16], V16.B16 \
	VEOR  V7.B16, V3.B16, V3.B16 \
	VEOR  V16.B16, V4.B16, V4.B16

// func mulAddNEON(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulAddNEON(SB), NOSPLIT, $0-72
	NEON_SETUP
	CBZ R4, done

loop:
	VLD1.P 32(R3), [V3.B16, V4.B16]
	VLD1   (R2), [V5.B16, V6.B16]
	NEON_MUL
	VEOR   V3.B16, V5.B16, V5.B16
	VEOR   V4.B16, V6.B16, V6.B16
	VST1.P [V5.B16, V6.B16], 32(R2)
	SUBS   $1, R4, R4
	BNE    loop

done:
	RET

// func mulNEON(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulNEON(SB), NOSPLIT, $0-72
	NEON_SETUP
	CBZ R4, mdone

mloop:
	VLD1.P 32(R3), [V3.B16, V4.B16]
	NEON_MUL
	VST1.P [V3.B16, V4.B16], 32(R2)
	SUBS   $1, R4, R4
	BNE    mloop

mdone:
	RET
