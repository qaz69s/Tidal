//go:build (!amd64 && !arm64) || noasm

package fec

func withGenericKernels(f func()) { f() }
