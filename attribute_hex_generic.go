// SPDX-FileCopyrightText: 2026 The crypto11 Contributors
// SPDX-License-Identifier: MIT

//go:build !amd64 || purego || race

package crypto11

import "encoding/hex"

const useAttributeHexASM = false

func encodeAttributeHex(dst, src []byte) {
	hex.Encode(dst, src)
}
