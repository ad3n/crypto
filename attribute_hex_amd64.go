// SPDX-FileCopyrightText: 2026 The crypto11 Contributors
// SPDX-License-Identifier: MIT

//go:build !purego && !race

package crypto11

import "encoding/hex"

const useAttributeHexASM = true

func encodeAttributeHex(dst, src []byte) {
	blockBytes := len(src) &^ 15
	encodeAttributeHexBlocks(dst[:2*blockBytes], src[:blockBytes])
	hex.Encode(dst[2*blockBytes:], src[blockBytes:])
}

//go:noescape
func encodeAttributeHexBlocks(dst, src []byte)
