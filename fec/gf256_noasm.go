//go:build (!amd64 && !arm64) || noasm

package fec

func mulAddSIMD(c byte, dst, src []byte) int { return 0 }

func mulSIMD(c byte, dst []byte) int { return 0 }

const simdKernel = "generic"
