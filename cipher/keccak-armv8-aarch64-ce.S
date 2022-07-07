/* keccak-armv8-aarch64-ce.S - ARM/CE accelerated implementation of Keccak
 * Copyright (C) 2022 Jussi Kivilinna <jussi.kivilinna@iki.fi>
 *
 * This file is part of Libgcrypt.
 *
 * Libgcrypt is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * Libgcrypt is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program; if not, see <http://www.gnu.org/licenses/>.
 *
 *
 * Based on Keccak implementation by Andy Polyakov from CRYPTOGAMS
 * distribution (arm/keccak1800-armv8.pl).
 *
 * Original copyright license follows:
 *
 *  Copyright (c) 2006, CRYPTOGAMS by <appro@openssl.org>
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions
 *  are met:
 *
 *        * Redistributions of source code must retain copyright notices,
 *          this list of conditions and the following disclaimer.
 *
 *        * Redistributions in binary form must reproduce the above
 *          copyright notice, this list of conditions and the following
 *          disclaimer in the documentation and/or other materials
 *          provided with the distribution.
 *
 *        * Neither the name of the CRYPTOGAMS nor the names of its
 *          copyright holder and contributors may be used to endorse or
 *          promote products derived from this software without specific
 *          prior written permission.
 *
 *  ALTERNATIVELY, provided that this notice is retained in full, this
 *  product may be distributed under the terms of the GNU General Public
 *  License (GPL), in which case the provisions of the GPL apply INSTEAD OF
 *  those given above.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AND CONTRIBUTORS
 *  "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 *  LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 *  A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 *  OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 *  SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 *  LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 *  DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 *  THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 *  (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 *  OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "asm-common-aarch64.h"

#if defined(__AARCH64EL__) && \
    defined(HAVE_COMPATIBLE_GCC_AARCH64_PLATFORM_AS) && \
    defined(HAVE_GCC_INLINE_ASM_AARCH64_SHA3_SHA512_SM3_SM4) && \
    defined(USE_SHA3)

.arch armv8.2-a+sha3+sm4

/* Register macros */

#define A_0_0 v0
#define A_0_1 v1
#define A_0_2 v2
#define A_0_3 v3
#define A_0_4 v4
#define A_1_0 v5
#define A_1_1 v6
#define A_1_2 v7
#define A_1_3 v8
#define A_1_4 v9
#define A_2_0 v10
#define A_2_1 v11
#define A_2_2 v12
#define A_2_3 v13
#define A_2_4 v14
#define A_3_0 v15
#define A_3_1 v16
#define A_3_2 v17
#define A_3_3 v18
#define A_3_4 v19
#define A_4_0 v20
#define A_4_1 v21
#define A_4_2 v22
#define A_4_3 v23
#define A_4_4 v24

#define dA_0_0 d0
#define dA_0_1 d1
#define dA_0_2 d2
#define dA_0_3 d3
#define dA_0_4 d4
#define dA_1_0 d5
#define dA_1_1 d6
#define dA_1_2 d7
#define dA_1_3 d8
#define dA_1_4 d9
#define dA_2_0 d10
#define dA_2_1 d11
#define dA_2_2 d12
#define dA_2_3 d13
#define dA_2_4 d14
#define dA_3_0 d15
#define dA_3_1 d16
#define dA_3_2 d17
#define dA_3_3 d18
#define dA_3_4 d19
#define dA_4_0 d20
#define dA_4_1 d21
#define dA_4_2 d22
#define dA_4_3 d23
#define dA_4_4 d24

#define C_0 v25
#define C_1 v26
#define C_2 v27
#define C_3 v28
#define C_4 v29
#define C_5 v30
#define C_6 v31

#define D_0 C_4
#define D_1 C_5
#define D_2 C_6
#define D_3 C_2
#define D_4 C_3

ELF(.type KeccakF1600_ce,@function)
.align	5
KeccakF1600_ce:
.Loop_ce:
	////////////////////////////////////////////////// Theta
	eor3	C_0.16b, A_4_0.16b, A_3_0.16b, A_2_0.16b
	eor3	C_1.16b, A_4_1.16b, A_3_1.16b, A_2_1.16b
	eor3	C_2.16b, A_4_2.16b, A_3_2.16b, A_2_2.16b
	eor3	C_3.16b, A_4_3.16b, A_3_3.16b, A_2_3.16b
	eor3	C_4.16b, A_4_4.16b, A_3_4.16b, A_2_4.16b
	eor3	C_0.16b, C_0.16b, A_1_0.16b, A_0_0.16b
	eor3	C_1.16b, C_1.16b, A_1_1.16b, A_0_1.16b
	eor3	C_2.16b, C_2.16b, A_1_2.16b, A_0_2.16b
	eor3	C_3.16b, C_3.16b, A_1_3.16b, A_0_3.16b
	eor3	C_4.16b, C_4.16b, A_1_4.16b, A_0_4.16b

	rax1	C_5.2d, C_0.2d, C_2.2d				// D[1]
	rax1	C_6.2d, C_1.2d, C_3.2d				// D[2]
	rax1	C_2.2d, C_2.2d, C_4.2d				// D[3]
	rax1	C_3.2d, C_3.2d, C_0.2d				// D[4]
	rax1	C_4.2d, C_4.2d, C_1.2d				// D[0]

	////////////////////////////////////////////////// Theta+Rho+Pi
	xar	C_0.2d, A_0_1.2d, D_1.2d, #64-1			// C[0]=A[2][0]

	xar	A_0_1.2d, A_1_1.2d, D_1.2d, #64-44
	xar	A_1_1.2d, A_1_4.2d, D_4.2d, #64-20
	xar	A_1_4.2d, A_4_2.2d, D_2.2d, #64-61
	xar	A_4_2.2d, A_2_4.2d, D_4.2d, #64-39
	xar	A_2_4.2d, A_4_0.2d, D_0.2d, #64-18

	xar	C_1.2d, A_0_2.2d, D_2.2d, #64-62		// C[1]=A[4][0]

	xar	A_0_2.2d, A_2_2.2d, D_2.2d, #64-43
	xar	A_2_2.2d, A_2_3.2d, D_3.2d, #64-25
	xar	A_2_3.2d, A_3_4.2d, D_4.2d, #64-8
	xar	A_3_4.2d, A_4_3.2d, D_3.2d, #64-56
	xar	A_4_3.2d, A_3_0.2d, D_0.2d, #64-41

	xar	A_3_0.2d, A_0_4.2d, D_4.2d, #64-27

	xar	D_4.2d, A_4_4.2d, D_4.2d, #64-14		// D[4]=A[0][4]
	xar	A_4_4.2d, A_4_1.2d, D_1.2d, #64-2
	xar	A_1_3.2d, A_1_3.2d, D_3.2d, #64-55		// A[1][3]=A[4][1]
	xar	A_0_4.2d, A_3_1.2d, D_1.2d, #64-45		// A[0][4]=A[1][3]
	xar	A_3_1.2d, A_1_0.2d, D_0.2d, #64-36

	xar	A_1_0.2d, A_0_3.2d, D_3.2d, #64-28

	eor	A_0_0.16b, A_0_0.16b, D_0.16b

	xar	D_3.2d, A_3_3.2d, D_3.2d, #64-21		// D[3]=A[0][3]
	xar	A_0_3.2d, A_3_2.2d, D_2.2d, #64-15		// A[0][3]=A[3][3]
	xar	D_1.2d, A_2_1.2d, D_1.2d, #64-10		// D[1]=A[3][2]
	xar	D_2.2d, A_1_2.2d, D_2.2d, #64-6			// D[2]=A[2][1]
	xar	D_0.2d, A_2_0.2d, D_0.2d, #64-3			// D[0]=A[1][2]

	////////////////////////////////////////////////// Chi+Iota
	bcax	A_4_0.16b, C_1.16b, A_4_2.16b, A_1_3.16b	// A[1][3]=A[4][1]
	bcax	A_4_1.16b, A_1_3.16b, A_4_3.16b, A_4_2.16b	// A[1][3]=A[4][1]
	bcax	A_4_2.16b, A_4_2.16b, A_4_4.16b, A_4_3.16b
	bcax	A_4_3.16b, A_4_3.16b, C_1.16b, A_4_4.16b
	bcax	A_4_4.16b, A_4_4.16b, A_1_3.16b, C_1.16b	// A[1][3]=A[4][1]

	ld1r {C_1.2d}, [x10], #8

	bcax	A_3_2.16b, D_1.16b, A_3_4.16b, A_0_3.16b	// A[0][3]=A[3][3]
	bcax	A_3_3.16b, A_0_3.16b, A_3_0.16b, A_3_4.16b	// A[0][3]=A[3][3]
	bcax	A_3_4.16b, A_3_4.16b, A_3_1.16b, A_3_0.16b
	bcax	A_3_0.16b, A_3_0.16b, D_1.16b, A_3_1.16b
	bcax	A_3_1.16b, A_3_1.16b, A_0_3.16b, D_1.16b	// A[0][3]=A[3][3]

	bcax	A_2_0.16b, C_0.16b, A_2_2.16b, D_2.16b
	bcax	A_2_1.16b, D_2.16b, A_2_3.16b, A_2_2.16b
	bcax	A_2_2.16b, A_2_2.16b, A_2_4.16b, A_2_3.16b
	bcax	A_2_3.16b, A_2_3.16b, C_0.16b, A_2_4.16b
	bcax	A_2_4.16b, A_2_4.16b, D_2.16b, C_0.16b

	bcax	A_1_2.16b, D_0.16b, A_1_4.16b, A_0_4.16b	// A[0][4]=A[1][3]
	bcax	A_1_3.16b, A_0_4.16b, A_1_0.16b, A_1_4.16b	// A[0][4]=A[1][3]
	bcax	A_1_4.16b, A_1_4.16b, A_1_1.16b, A_1_0.16b
	bcax	A_1_0.16b, A_1_0.16b, D_0.16b, A_1_1.16b
	bcax	A_1_1.16b, A_1_1.16b, A_0_4.16b, D_0.16b	// A[0][4]=A[1][3]

	bcax	A_0_3.16b, D_3.16b, A_0_0.16b, D_4.16b
	bcax	A_0_4.16b, D_4.16b, A_0_1.16b, A_0_0.16b
	bcax	A_0_0.16b, A_0_0.16b, A_0_2.16b, A_0_1.16b
	bcax	A_0_1.16b, A_0_1.16b, D_3.16b, A_0_2.16b
	bcax	A_0_2.16b, A_0_2.16b, D_4.16b, D_3.16b

	eor	A_0_0.16b, A_0_0.16b, C_1.16b

	cmp	x10, x11
	bne	.Loop_ce

	ret
ELF(.size KeccakF1600_ce,.-KeccakF1600_ce)

/*
 * unsigned int
 * _gcry_keccak_permute_armv8_ce (u64 state[25], const u64 consts[24])
 */
.globl _gcry_keccak_permute_armv8_ce
ELF(.type _gcry_keccak_permute_armv8_ce,@function)
.align	5
_gcry_keccak_permute_armv8_ce:
	CFI_STARTPROC()

	stp	x29, x30, [sp, #-16]!
	CFI_ADJUST_CFA_OFFSET(16)
	CFI_REG_ON_STACK(29, 0)
	CFI_REG_ON_STACK(30, 8)

	VPUSH_ABI

	add	x29, sp, #0

	ld1	{A_0_0.8b-A_0_3.8b}, [x0], #32
	ld1	{A_0_4.8b-A_1_2.8b}, [x0], #32
	ld1	{A_1_3.8b-A_2_1.8b}, [x0], #32
	ld1	{A_2_2.8b-A_3_0.8b}, [x0], #32
	ld1	{A_3_1.8b-A_3_4.8b}, [x0], #32
	ld1	{A_4_0.8b-A_4_3.8b}, [x0], #32
	ldr	dA_4_4, [x0], #-24*8
	mov	x10, x1
	add	x11, x1, #8*24
	bl	KeccakF1600_ce
	st1	{A_0_0.8b-A_0_3.8b}, [x0], #32
	st1	{A_0_4.8b-A_1_2.8b}, [x0], #32
	st1	{A_1_3.8b-A_2_1.8b}, [x0], #32
	st1	{A_2_2.8b-A_3_0.8b}, [x0], #32
	st1	{A_3_1.8b-A_3_4.8b}, [x0], #32
	st1	{A_4_0.8b-A_4_3.8b}, [x0], #32
	str	dA_4_4, [x0]
	mov	x0, #0

	VPOP_ABI

	ldp	x29, x30, [sp], #16
	CFI_ADJUST_CFA_OFFSET(-16)
	CFI_RESTORE(x29)
	CFI_RESTORE(x30)

	ret_spec_stop
	CFI_ENDPROC()
ELF(.size _gcry_keccak_permute_armv8_ce,.-_gcry_keccak_permute_armv8_ce)


.globl _gcry_keccak_absorb_armv8_ce
ELF(.type _gcry_keccak_absorb_armv8_ce,@function)
.align	5
_gcry_keccak_absorb_armv8_ce:
	CFI_STARTPROC()

	stp	x29, x30, [sp, #-16]!
	CFI_ADJUST_CFA_OFFSET(16)
	CFI_REG_ON_STACK(29, 0)
	CFI_REG_ON_STACK(30, 8)

	VPUSH_ABI

	add	x29, sp, #0

	ld1	{A_0_0.8b-A_0_3.8b}, [x0], #32
	ld1	{A_0_4.8b-A_1_2.8b}, [x0], #32
	ld1	{A_1_3.8b-A_2_1.8b}, [x0], #32
	ld1	{A_2_2.8b-A_3_0.8b}, [x0], #32
	ld1	{A_3_1.8b-A_3_4.8b}, [x0], #32
	ld1	{A_4_0.8b-A_4_3.8b}, [x0], #32
	ldr	dA_4_4, [x0], #-24*8
	b	.Loop_absorb_ce

.align	4
.Loop_absorb_ce:
	subs	x2, x2, x3		// len - bsz
	blo	.Labsorbed_ce

	cmp	x3, #104/8
	ld1	{C_0.8b-C_3.8b}, [x1], #32
	eor 	A_0_0.16b, A_0_0.16b, C_0.16b
	eor 	A_0_1.16b, A_0_1.16b, C_1.16b
	ld1	{C_4.8b-C_6.8b}, [x1], #24
	eor 	A_0_2.16b, A_0_2.16b, C_2.16b
	eor 	A_0_3.16b, A_0_3.16b, C_3.16b
	eor 	A_0_4.16b, A_0_4.16b, C_4.16b
	ld1	{C_0.8b-C_1.8b}, [x1], #16
	eor 	A_1_0.16b, A_1_0.16b, C_5.16b
	eor 	A_1_1.16b, A_1_1.16b, C_6.16b
	eor 	A_1_2.16b, A_1_2.16b, C_0.16b
	eor	A_1_3.16b, A_1_3.16b, C_1.16b
	blo	.Lprocess_block_ce

	ld1	{C_2.8b-C_5.8b}, [x1], #32
	eor 	A_1_4.16b, A_1_4.16b, C_2.16b
	eor 	A_2_0.16b, A_2_0.16b, C_3.16b
	eor 	A_2_1.16b, A_2_1.16b, C_4.16b
	eor 	A_2_2.16b, A_2_2.16b, C_5.16b
	beq	.Lprocess_block_ce

	cmp	x3, #144/8
	ld1	{C_2.8b-C_5.8b}, [x1], #32
	eor 	A_2_3.16b, A_2_3.16b, C_2.16b
	eor 	A_2_4.16b, A_2_4.16b, C_3.16b
	eor 	A_3_0.16b, A_3_0.16b, C_4.16b
	eor 	A_3_1.16b, A_3_1.16b, C_5.16b
	blo	.Lprocess_block_ce

	ld1	{C_6.8b}, [x1], #8
	eor	A_3_2.16b, A_3_2.16b, C_6.16b
	beq	.Lprocess_block_ce

	ld1	{C_3.8b-C_5.8b}, [x1], #24
	eor 	A_3_3.16b, A_3_3.16b, C_3.16b
	eor 	A_3_4.16b, A_3_4.16b, C_4.16b
	eor 	A_4_0.16b, A_4_0.16b, C_5.16b

.Lprocess_block_ce:
	mov	x10, x4
	add	x11, x4, #8*24
	bl	KeccakF1600_ce

	b	.Loop_absorb_ce

.align	4
.Labsorbed_ce:
	st1	{A_0_0.8b-A_0_3.8b}, [x0], #32
	st1	{A_0_4.8b-A_1_2.8b}, [x0], #32
	st1	{A_1_3.8b-A_2_1.8b}, [x0], #32
	st1	{A_2_2.8b-A_3_0.8b}, [x0], #32
	st1	{A_3_1.8b-A_3_4.8b}, [x0], #32
	st1	{A_4_0.8b-A_4_3.8b}, [x0], #32
	str	dA_4_4, [x0]
	add	x0, x2, x3		// return value
	str	x1, [x5]		// return input pointer

	VPOP_ABI

	ldp	x29, x30, [sp], #16
	CFI_ADJUST_CFA_OFFSET(-16)
	CFI_RESTORE(x29)
	CFI_RESTORE(x30)

	ret_spec_stop
	CFI_ENDPROC()
ELF(.size _gcry_keccak_absorb_armv8_ce,.-_gcry_keccak_absorb_armv8_ce)

.align	4
.asciz "Keccak-1600 absorb and squeeze for ARMv8, CRYPTOGAMS by @dot-asm"
.align	4

#endif
