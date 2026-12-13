// SPDX-FileCopyrightText: 2026 The crypto11 Contributors
// SPDX-License-Identifier: MIT

//go:build !purego && !race

#include "textflag.h"

DATA nibbleMask<>+0(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA nibbleMask<>+8(SB)/8, $0x0f0f0f0f0f0f0f0f
GLOBL nibbleMask<>(SB), RODATA|NOPTR, $16

DATA lastDigit<>+0(SB)/8, $0x0909090909090909
DATA lastDigit<>+8(SB)/8, $0x0909090909090909
GLOBL lastDigit<>(SB), RODATA|NOPTR, $16

DATA asciiZero<>+0(SB)/8, $0x3030303030303030
DATA asciiZero<>+8(SB)/8, $0x3030303030303030
GLOBL asciiZero<>(SB), RODATA|NOPTR, $16

DATA letterOffset<>+0(SB)/8, $0x2727272727272727
DATA letterOffset<>+8(SB)/8, $0x2727272727272727
GLOBL letterOffset<>(SB), RODATA|NOPTR, $16

// Encode whole 16-byte blocks from the bounded slices using SSE2.
TEXT ·encodeAttributeHexBlocks(SB), NOSPLIT, $0-48
	MOVQ	dst_base+0(FP), DI
	MOVQ	src_base+24(FP), SI
	MOVQ	src_len+32(FP), CX
	SHRQ	$4, CX
	JZ	done

	MOVOU	nibbleMask<>(SB), X8
	MOVOU	lastDigit<>(SB), X9
	MOVOU	asciiZero<>(SB), X10
	MOVOU	letterOffset<>(SB), X11

loop:
	MOVOU	(SI), X0
	MOVO	X0, X1
	PAND	X8, X0
	PSRLW	$4, X1
	PAND	X8, X1

	MOVO	X0, X2
	MOVO	X1, X3
	PCMPGTB	X9, X2
	PCMPGTB	X9, X3
	PAND	X11, X2
	PAND	X11, X3
	PADDB	X10, X0
	PADDB	X10, X1
	PADDB	X2, X0
	PADDB	X3, X1

	MOVO	X1, X4
	PUNPCKLBW	X0, X1
	PUNPCKHBW	X0, X4
	MOVOU	X1, (DI)
	MOVOU	X4, 16(DI)
	ADDQ	$16, SI
	ADDQ	$32, DI
	DECQ	CX
	JNZ	loop
done:
	RET
