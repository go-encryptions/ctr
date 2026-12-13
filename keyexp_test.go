//go:build amd64 || arm64

package ctr

import (
	"bytes"
	"testing"
)

// TestSboxMatchesFIPS197 checks the computed S-box against an oracle written
// independently: log/antilog tables over the generator 3, then the affine map.
func TestSboxMatchesFIPS197(t *testing.T) {
	var exp, log [256]int
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = x
		log[x] = i
		y := x << 1
		if y&0x100 != 0 {
			y ^= 0x11b
		}
		x = y ^ x
	}
	for v := 0; v < 256; v++ {
		inv := 0
		if v != 0 {
			inv = exp[(255-log[v])%255]
		}
		want := byte(0x63)
		for k := 0; k < 5; k++ {
			want ^= byte(inv<<k | inv>>(8-k))
		}
		if got := sbox(byte(v)); got != want {
			t.Fatalf("sbox(%#02x) = %#02x, want %#02x", v, got, want)
		}
	}
	for in, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16} {
		if got := sbox(in); got != want {
			t.Errorf("sbox(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}

func TestGmulXtime(t *testing.T) {
	if got := gmul(0x57, 0x83); got != 0xc1 {
		t.Errorf("gmul(57,83) = %#02x", got)
	}
	if got := gmul(0x83, 0x57); got != 0xc1 {
		t.Errorf("gmul(83,57) = %#02x", got)
	}
	for in, want := range map[byte]byte{0x80: 0x1b, 0x57: 0xae, 0xae: 0x47, 0x47: 0x8e, 0x8e: 0x07, 0x00: 0x00, 0xff: 0xe5} {
		if got := xtime(in); got != want {
			t.Errorf("xtime(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}

// TestExpandKeyFIPS197 checks the last round key of FIPS 197 appendix A.1
// (AES-128), A.2 (AES-192) and A.3 (AES-256).
func TestExpandKeyFIPS197(t *testing.T) {
	for _, c := range []struct{ key, last string }{
		{"2b7e151628aed2a6abf7158809cf4f3c", "d014f9a8c9ee2589e13f0cc8b6630ca6"},
		{"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "e98ba06f448c773c8ecc720401002202"},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "fe4890d1e6188d0b046df344706c631e"},
	} {
		key := unhex(t, c.key)
		var out [240]byte
		rounds := expandKey(&out, key)
		if rounds != len(key)/4+6 {
			t.Fatalf("AES-%d: %d rounds", len(key)*8, rounds)
		}
		if got := out[16*rounds : 16*rounds+16]; !bytes.Equal(got, unhex(t, c.last)) {
			t.Errorf("AES-%d: last round key %x, want %s", len(key)*8, got, c.last)
		}
	}
}
