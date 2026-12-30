//go:build !noasm

package fec

import "testing"

func withGenericKernels(f func()) {
	a, s := useAVX2, useSSSE3
	useAVX2, useSSSE3 = false, false
	defer func() { useAVX2, useSSSE3 = a, s }()
	f()
}

// TestSSSE3Path exercises the SSSE3 fallback on machines that have AVX2.
func TestSSSE3Path(t *testing.T) {
	if !useSSSE3 {
		t.Skip("no SSSE3")
	}
	a := useAVX2
	useAVX2 = false
	defer func() { useAVX2 = a }()
	checkKernels(t)
}

func BenchmarkMulAddSliceSSSE3(b *testing.B) {
	if !useSSSE3 {
		b.Skip("no SSSE3")
	}
	a := useAVX2
	useAVX2 = false
	defer func() { useAVX2 = a }()
	BenchmarkMulAddSlice(b)
}
