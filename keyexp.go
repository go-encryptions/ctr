//go:build amd64 || arm64

package ctr

import (
	"encoding/binary"
	"math/bits"
)

// The key schedule is the only place where secret key bytes could index a
// memory table. A 256-byte S-box lookup indexed by a key byte leaves a
// cache-line footprint an attacker sharing the core can observe, once per
// key. The S-box is therefore computed, not looked up: the multiplicative
// inverse in GF(2^8) followed by the FIPS 197 section 5.1.1 affine transform,
// with no secret-dependent branch or index. Key set-up runs once per key, so
// the cost does not matter; the round loop uses the AES instructions.

// powx holds the round constants of FIPS 197 section 5.2.
var powx = [10]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}

// sbox is the AES S-box of FIPS 197 figure 7, computed in constant time.
func sbox(x byte) byte {
	// x^254 is the inverse of x in GF(2^8), and 0 for x == 0: the product of
	// x^2, x^4, ..., x^128.
	r, p := byte(1), x
	for range 7 {
		p = gmul(p, p)
		r = gmul(r, p)
	}
	return r ^ bits.RotateLeft8(r, 1) ^ bits.RotateLeft8(r, 2) ^
		bits.RotateLeft8(r, 3) ^ bits.RotateLeft8(r, 4) ^ 0x63
}

// xtime multiplies by x in GF(2^8), without a branch on the high bit.
func xtime(b byte) byte {
	return b<<1 ^ 0x1b&-(b>>7)
}

// gmul multiplies in GF(2^8) without a branch or index depending on a or b.
func gmul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		b >>= 1
		a = xtime(a)
	}
	return p
}

func subw(w uint32) uint32 {
	return uint32(sbox(byte(w>>24)))<<24 | uint32(sbox(byte(w>>16)))<<16 |
		uint32(sbox(byte(w>>8)))<<8 | uint32(sbox(byte(w)))
}

func rotw(w uint32) uint32 { return w<<8 | w>>24 }

// expandKey writes the encryption round keys of key (16, 24 or 32 bytes) into
// out as 16*(rounds+1) bytes, the layout AESE and AESENC consume, and returns
// the round count. It is the FIPS 197 schedule, in a flat array the caller
// owns: crypto/aes keeps its own copy out of reach, and this one can be wiped.
func expandKey(out *[240]byte, key []byte) int {
	nk := len(key) / 4
	rounds := nk + 6
	n := (rounds + 1) * 4
	var enc [60]uint32
	for i := 0; i < nk; i++ {
		enc[i] = binary.BigEndian.Uint32(key[4*i:])
	}
	for i := nk; i < n; i++ {
		t := enc[i-1]
		if i%nk == 0 {
			t = subw(rotw(t)) ^ (uint32(powx[i/nk-1]) << 24)
		} else if nk > 6 && i%nk == 4 {
			t = subw(t)
		}
		enc[i] = enc[i-nk] ^ t
	}
	for j := 0; j < n; j++ {
		binary.BigEndian.PutUint32(out[j*4:], enc[j])
	}
	clear(enc[:])
	return rounds
}
