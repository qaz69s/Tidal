//go:build !noasm

package fec

func withGenericKernels(f func()) {
	n := useNEON
	useNEON = false
	defer func() { useNEON = n }()
	f()
}
