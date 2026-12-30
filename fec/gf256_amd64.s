//go:build !noasm

#include "textflag.h"

DATA nibmask<>+0(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA nibmask<>+8(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA nibmask<>+16(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA nibmask<>+24(SB)/8, $0x0f0f0f0f0f0f0f0f
GLOBL nibmask<>(SB), RODATA|NOPTR, $32

// Split-nibble GF(2^8) multiply: c*x = lo[x&15] ^ hi[x>>4], 16 lanes per
// PSHUFB. Arguments: lo, hi *[16]byte; dst, src []byte; n int.

#define AVX2_SETUP \
	MOVQ lo+0(FP), AX \
	MOVQ hi+8(FP), BX \
	MOVQ dst_base+16(FP), DI \
	MOVQ src_base+40(FP), SI \
	MOVQ n+64(FP), CX \
	VBROADCASTI128 (AX), Y0 \
	VBROADCASTI128 (BX), Y1 \
	VMOVDQU nibmask<>(SB), Y2

// Y3 <- c*Y3 (clobbers Y5, Y6)
#define AVX2_MUL(in, t) \
	VPSRLQ $4, in, t \
	VPAND Y2, in, in \
	VPAND Y2, t, t \
	VPSHUFB in, Y0, in \
	VPSHUFB t, Y1, t \
	VPXOR t, in, in

// func mulAddAVX2(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulAddAVX2(SB), NOSPLIT, $0-72
	AVX2_SETUP
	CMPQ CX, $64
	JB   tail32

loop64:
	VMOVDQU (SI), Y3
	VMOVDQU 32(SI), Y4
	AVX2_MUL(Y3, Y5)
	AVX2_MUL(Y4, Y6)
	VPXOR   (DI), Y3, Y3
	VPXOR   32(DI), Y4, Y4
	VMOVDQU Y3, (DI)
	VMOVDQU Y4, 32(DI)
	ADDQ    $64, SI
	ADDQ    $64, DI
	SUBQ    $64, CX
	CMPQ    CX, $64
	JAE     loop64

tail32:
	TESTQ CX, CX
	JZ    done
	VMOVDQU (SI), Y3
	AVX2_MUL(Y3, Y5)
	VPXOR   (DI), Y3, Y3
	VMOVDQU Y3, (DI)

done:
	VZEROUPPER
	RET

// func mulAVX2(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulAVX2(SB), NOSPLIT, $0-72
	AVX2_SETUP
	CMPQ CX, $64
	JB   mtail32

mloop64:
	VMOVDQU (SI), Y3
	VMOVDQU 32(SI), Y4
	AVX2_MUL(Y3, Y5)
	AVX2_MUL(Y4, Y6)
	VMOVDQU Y3, (DI)
	VMOVDQU Y4, 32(DI)
	ADDQ    $64, SI
	ADDQ    $64, DI
	SUBQ    $64, CX
	CMPQ    CX, $64
	JAE     mloop64

mtail32:
	TESTQ CX, CX
	JZ    mdone
	VMOVDQU (SI), Y3
	AVX2_MUL(Y3, Y5)
	VMOVDQU Y3, (DI)

mdone:
	VZEROUPPER
	RET

#define SSSE3_SETUP \
	MOVQ lo+0(FP), AX \
	MOVQ hi+8(FP), BX \
	MOVQ dst_base+16(FP), DI \
	MOVQ src_base+40(FP), SI \
	MOVQ n+64(FP), CX \
	SHRQ $4, CX \
	MOVOU (AX), X0 \
	MOVOU (BX), X1 \
	MOVOU nibmask<>(SB), X2

// X3 <- c*X3 (clobbers X5, X6)
#define SSSE3_MUL \
	MOVOU X3, X5 \
	PSRLQ $4, X5 \
	PAND X2, X3 \
	PAND X2, X5 \
	MOVOU X0, X6 \
	PSHUFB X3, X6 \
	MOVOU X1, X3 \
	PSHUFB X5, X3 \
	PXOR X6, X3

// func mulAddSSSE3(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulAddSSSE3(SB), NOSPLIT, $0-72
	SSSE3_SETUP
	TESTQ CX, CX
	JZ    sdone

sloop:
	MOVOU (SI), X3
	SSSE3_MUL
	MOVOU (DI), X4
	PXOR  X4, X3
	MOVOU X3, (DI)
	ADDQ  $16, SI
	ADDQ  $16, DI
	DECQ  CX
	JNZ   sloop

sdone:
	RET

// func mulSSSE3(lo, hi *[16]byte, dst, src []byte, n int)
TEXT ·mulSSSE3(SB), NOSPLIT, $0-72
	SSSE3_SETUP
	TESTQ CX, CX
	JZ    smdone

smloop:
	MOVOU (SI), X3
	SSSE3_MUL
	MOVOU X3, (DI)
	ADDQ  $16, SI
	ADDQ  $16, DI
	DECQ  CX
	JNZ   smloop

smdone:
	RET
