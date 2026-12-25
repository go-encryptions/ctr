// SPDX-License-Identifier: BSD-3-Clause

package ctr

import "github.com/go-encryptions/aeskeys"

// expandKey writes the AES encryption schedule of key into dst and returns the
// round count. The schedule itself lives in go-encryptions/aeskeys.
func expandKey(dst *[aeskeys.MaxSize]byte, key []byte) int {
	return aeskeys.Expand(dst, key)
}
