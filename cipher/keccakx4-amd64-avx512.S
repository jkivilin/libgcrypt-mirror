/* keccakx4-amd64-avx512.S  -  x86-64 AVX512 implementation of 4-way Keccak
 *
 * Copyright (C) 2022-2026 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
 * ---
 *
 * Core function `KeccakF1600_times4` based on ARMv8-CE KeccakF1600
 * implementation by Andy Polyakov from CRYPTOGAMS distribution
 * `arm/keccak1600-armv8.pl`. `KeccakF1600_ce` was ported to x86-64 AVX512
 * and converted to use GCC preprocessed assembly and fitted with new absorb
 * function optimized for x86-64. Also converted from times1 to times4.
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

#ifdef __x86_64
#include <config.h>
#if defined(HAVE_GCC_INLINE_ASM_AVX512) && \
   (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
    defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS))

#include "asm-common-amd64.h"

.text

/* Register macros. */
#define A_0_0 %ymm31
#define A_0_1 %ymm30
#define A_0_2 %ymm29
#define A_0_3 %ymm28
#define A_0_4 %ymm27
#define A_1_0 %ymm26
#define A_1_1 %ymm25
#define A_1_2 %ymm24
#define A_1_3 %ymm23
#define A_1_4 %ymm22
#define A_2_0 %ymm21
#define A_2_1 %ymm20
#define A_2_2 %ymm19
#define A_2_3 %ymm18
#define A_2_4 %ymm17
#define A_3_0 %ymm16
#define A_3_1 %ymm15
#define A_3_2 %ymm14
#define A_3_3 %ymm13
#define A_3_4 %ymm12
#define A_4_0 %ymm11
#define A_4_1 %ymm10
#define A_4_2 %ymm9
#define A_4_3 %ymm8
#define A_4_4 %ymm7

#define C_0 %ymm6
#define C_1 %ymm5
#define C_2 %ymm4
#define C_3 %ymm3
#define C_4 %ymm2
#define C_5 %ymm1
#define C_6 %ymm0

#define C_0x %xmm6
#define C_1x %xmm5

#define D_0 C_4
#define D_1 C_5
#define D_2 C_6
#define D_3 C_2
#define D_4 C_3

/* Helper macros for ARMv8-CE to x86-64/AVX512 conversion. */
#define eor3_d(dst_s1, s2, s3) \
	vpternlogq $0x96, s3, s2, dst_s1;

#define eor3(dst, s1, s2, s3) \
	vmovdqa s1, dst; \
	eor3_d(dst, s2, s3);

#define rax1_c(dst, s1, s2_rol1) \
	vprolq $1, s2_rol1, dst; \
	vpxor s1, dst, dst;

#define rax1_t(dst_s1, s2_rol1, tmp) \
	vprolq $1, s2_rol1, tmp; \
	vpxor tmp, dst_s1, dst_s1;

#define rax1_s(dst_s1, s2_rol1) \
	vprolq $1, s2_rol1, s2_rol1; \
	vpxor s2_rol1, dst_s1, dst_s1;

#define xar(dst, s1, s2, rol) \
	vpxorq s2, s1, dst; \
	vprolq $(rol), dst, dst;

#define xar_x(dst, s1, s2, rol) \
	vpxor s2, s1, dst; \
	vprolq $(rol), dst, dst;

#define bcax_d(dst_s1, s2, s3) \
	vpternlogq $0xb4, s3, s2, dst_s1;

#define bcax(dst, s1, s2, s3) \
	vmovdqa64 s1, dst; \
	bcax_d(dst, s2, s3);

#define bcax_x(dst, s1, s2, s3) \
	vmovdqa s1, dst; \
	bcax_d(dst, s2, s3);

#define eor(dst, s1, s2) \
	vpxorq s2, s1, dst;

/* Misc helper macros. */
#define clear_avx512_4regs(a, b, c, d) \
	eor(a, a, a); eor(b, b, b); eor(c, c, c); eor(d, d, d);

#define clear_regs() \
	vzeroall; /* xmm0-xmm15 */ \
	clear_avx512_4regs(%ymm16, %ymm17, %ymm18, %ymm19); \
	clear_avx512_4regs(%ymm20, %ymm21, %ymm22, %ymm23); \
	clear_avx512_4regs(%ymm24, %ymm25, %ymm26, %ymm27); \
	clear_avx512_4regs(%ymm28, %ymm29, %ymm30, %ymm31);

/* 2x2 64-bit integer matrix transpose */
#define transpose_8byte_2x2(x0, x1, t1) \
	vmovdqa x1, t1; \
	vpunpckhqdq x1, x0, x1; \
	vpunpcklqdq t1, x0, x0;

/* 2x2 128-bit matrix transpose */
#define transpose_16byte_2x2(x0, x1, t1) \
	vmovdqa x1, t1; \
	vshufi64x2 $0x3, x1, x0, x1; \
	vshufi64x2 $0x0, t1, x0, x0;

/* 4x4 64-bit matrix transpose */
#define transpose_8byte_4x4(x0, x1, x2, x3, t1) \
	transpose_8byte_2x2(x0, x1, t1); \
	transpose_8byte_2x2(x2, x3, t1); \
	transpose_16byte_2x2(x0, x2, t1); \
	transpose_16byte_2x2(x1, x3, t1);

/* State load/store. */
#define load_state(s) \
	vmovdqu64	0*32(s), A_0_0; \
	vmovdqu64	1*32(s), A_0_1; \
	vmovdqu64	2*32(s), A_0_2; \
	vmovdqu64	3*32(s), A_0_3; \
	vmovdqu64	4*32(s), A_0_4; \
	vmovdqu64	5*32(s), A_1_0; \
	vmovdqu64	6*32(s), A_1_1; \
	vmovdqu64	7*32(s), A_1_2; \
	vmovdqu64	8*32(s), A_1_3; \
	vmovdqu64	9*32(s), A_1_4; \
	vmovdqu64	10*32(s), A_2_0; \
	vmovdqu64	11*32(s), A_2_1; \
	vmovdqu64	12*32(s), A_2_2; \
	vmovdqu64	13*32(s), A_2_3; \
	vmovdqu64	14*32(s), A_2_4; \
	vmovdqu64	15*32(s), A_3_0; \
	vmovdqu		16*32(s), A_3_1; \
	vmovdqu		17*32(s), A_3_2; \
	vmovdqu		18*32(s), A_3_3; \
	vmovdqu		19*32(s), A_3_4; \
	vmovdqu		20*32(s), A_4_0; \
	vmovdqu		21*32(s), A_4_1; \
	vmovdqu		22*32(s), A_4_2; \
	vmovdqu		23*32(s), A_4_3; \
	vmovdqu		24*32(s), A_4_4;

#define store_state(s) \
	vmovdqu64	A_0_0, 0*32(s); \
	vmovdqu64	A_0_1, 1*32(s); \
	vmovdqu64	A_0_2, 2*32(s); \
	vmovdqu64	A_0_3, 3*32(s); \
	vmovdqu64	A_0_4, 4*32(s); \
	vmovdqu64	A_1_0, 5*32(s); \
	vmovdqu64	A_1_1, 6*32(s); \
	vmovdqu64	A_1_2, 7*32(s); \
	vmovdqu64	A_1_3, 8*32(s); \
	vmovdqu64	A_1_4, 9*32(s); \
	vmovdqu64	A_2_0, 10*32(s); \
	vmovdqu64	A_2_1, 11*32(s); \
	vmovdqu64	A_2_2, 12*32(s); \
	vmovdqu64	A_2_3, 13*32(s); \
	vmovdqu64	A_2_4, 14*32(s); \
	vmovdqu64	A_3_0, 15*32(s); \
	vmovdqu		A_3_1, 16*32(s); \
	vmovdqu		A_3_2, 17*32(s); \
	vmovdqu		A_3_3, 18*32(s); \
	vmovdqu		A_3_4, 19*32(s); \
	vmovdqu		A_4_0, 20*32(s); \
	vmovdqu		A_4_1, 21*32(s); \
	vmovdqu		A_4_2, 22*32(s); \
	vmovdqu		A_4_3, 23*32(s); \
	vmovdqu		A_4_4, 24*32(s);

/* Data pointers of four instances. */
#define P0 %rax
#define P1 %r12
#define P2 %r13
#define P3 %rsi
#define P0e %eax
#define P1e %r12d
#define P2e %r13d
#define P3e %esi

#define absorb_lanes_x4(off, a0, a1, a2, a3) \
	vmovdqu		(off)(P0), C_0; \
	vmovdqu		(off)(P1), C_1; \
	vmovdqu		(off)(P2), C_2; \
	vmovdqu		(off)(P3), C_3; \
	transpose_8byte_4x4(C_0, C_1, C_2, C_3, C_4); \
	vpxorq		C_0, a0, a0; \
	vpxorq		C_1, a1, a1; \
	vpxorq		C_2, a2, a2; \
	vpxorq		C_3, a3, a3;

#define absorb_lane_x1(off, a) \
	vmovq		(off)(P0), C_0x; \
	vpinsrq		$1, (off)(P1), C_0x, C_0x; \
	vmovq		(off)(P2), C_1x; \
	vpinsrq		$1, (off)(P3), C_1x, C_1x; \
	vinserti128	$1, C_1x, C_0, C_0; \
	vpxorq		C_0, a, a;

#define squeeze_lanes_x4(off, a0, a1, a2, a3) \
	vmovdqa64	a0, C_0; \
	vmovdqa64	a1, C_1; \
	vmovdqa64	a2, C_2; \
	vmovdqa64	a3, C_3; \
	transpose_8byte_4x4(C_0, C_1, C_2, C_3, C_4); \
	vmovdqu		C_0, (off)(P0); \
	vmovdqu		C_1, (off)(P1); \
	vmovdqu		C_2, (off)(P2); \
	vmovdqu		C_3, (off)(P3);

#define squeeze_lane_x1(off, a) \
	vmovdqa64	a, C_0; \
	vextracti128	$1, C_0, C_1x; \
	vmovq		C_0x, (off)(P0); \
	vpextrq		$1, C_0x, (off)(P1); \
	vmovq		C_1x, (off)(P2); \
	vpextrq		$1, C_1x, (off)(P3);

/* Pointer array in %rsi, loaded last as it is overwritten by P3. */
#if SIZEOF_VOID_P == 4
/* x32 pointers, zero-extended to 64-bit. */
#define load_data_pointers() \
	movl		0*4(%rsi), P0e; \
	movl		1*4(%rsi), P1e; \
	movl		2*4(%rsi), P2e; \
	movl		3*4(%rsi), P3e;
#else
#define load_data_pointers() \
	movq		0*8(%rsi), P0; \
	movq		1*8(%rsi), P1; \
	movq		2*8(%rsi), P2; \
	movq		3*8(%rsi), P3;
#endif

#define advance_data_pointers(bytes) \
	leaq		(P0, bytes), P0; \
	leaq		(P1, bytes), P1; \
	leaq		(P2, bytes), P2; \
	leaq		(P3, bytes), P3;

ELF(.type	KeccakF1600_times4,@function)
.align	64, 0xcc
KeccakF1600_times4:
.Loop_times4:
	CFI_STARTPROC()

	////////////////////////////////////////////////// Theta
	eor3(	C_0, A_4_0, A_3_0, A_2_0)
	eor3(	C_1, A_4_1, A_3_1, A_2_1)
	eor3(	C_3, A_4_3, A_3_3, A_2_3)
	eor3(	C_2, A_4_2, A_3_2, A_2_2)
	eor3(	C_4, A_4_4, A_3_4, A_2_4)
	eor3_d(	C_0, A_1_0, A_0_0)
	eor3_d(	C_1, A_1_1, A_0_1)
	eor3_d(	C_3, A_1_3, A_0_3)
	eor3_d(	C_2, A_1_2, A_0_2)
	eor3_d(	C_4, A_1_4, A_0_4)

	rax1_c(	C_5, C_0, C_2)			// D[1]
	rax1_t(	C_2, C_4, C_6)			// D[3]
	rax1_c(	C_6, C_1, C_3)			// D[2]
	rax1_s(	C_3, C_0)			// D[4]
	rax1_s(	C_4, C_1)			// D[0]

	////////////////////////////////////////////////// Theta+Rho+Pi
	xar(	C_0, A_0_1, D_1, 1)		// C[0]=A[2][0]

	xar(	A_0_1, A_1_1, D_1, 44)
	xar(	A_1_1, A_1_4, D_4, 20)
	xar(	A_1_4, A_4_2, D_2, 61)
	xar(	A_4_2, A_2_4, D_4, 39)
	xar(	A_2_4, A_4_0, D_0, 18)

	xar(	C_1, A_0_2, D_2, 62)		// C[1]=A[4][0]

	xar(	A_0_2, A_2_2, D_2, 43)
	xar(	A_2_2, A_2_3, D_3, 25)
	xar(	A_2_3, A_3_4, D_4, 8)
	xar_x(	A_3_4, A_4_3, D_3, 56)
	xar(	A_4_3, A_3_0, D_0, 41)

	xar(	A_3_0, A_0_4, D_4, 27)

	xar_x(	D_4, A_4_4, D_4, 14)		// D[4]=A[0][4]
	xar_x(	A_4_4, A_4_1, D_1, 2)
	xar(	A_1_3, A_1_3, D_3, 55)		// A[1][3]=A[4][1]
	xar(	A_0_4, A_3_1, D_1, 45)		// A[0][4]=A[1][3]
	xar(	A_3_1, A_1_0, D_0, 36)

	xar(	A_1_0, A_0_3, D_3, 28)

	eor(	A_0_0, A_0_0, D_0)

	xar_x(	D_3, A_3_3, D_3, 21)		// D[3]=A[0][3]
	xar(	A_0_3, A_3_2, D_2, 15)		// A[0][3]=A[3][3]
	xar(	D_1, A_2_1, D_1, 10)		// D[1]=A[3][2]
	xar(	D_2, A_1_2, D_2, 6)		// D[2]=A[2][1]
	xar(	D_0, A_2_0, D_0, 3)		// D[0]=A[1][2]

	////////////////////////////////////////////////// Chi+Iota
	bcax_x(	A_4_0, C_1, A_4_2, A_1_3)	// A[1][3]=A[4][1]
	bcax(	A_4_1, A_1_3, A_4_3, A_4_2)	// A[1][3]=A[4][1]
	bcax_d(	A_4_2, A_4_4, A_4_3)
	bcax_d(	A_4_3, C_1, A_4_4)
	bcax_d(	A_4_4, A_1_3, C_1)		// A[1][3]=A[4][1]

	bcax_x(	A_3_2, D_1, A_3_4, A_0_3)	// A[0][3]=A[3][3]
	bcax(	A_3_3, A_0_3, A_3_0, A_3_4)	// A[0][3]=A[3][3]
	bcax_d(	A_3_4, A_3_1, A_3_0)
	bcax_d(	A_3_0, D_1, A_3_1)
	bcax_d(	A_3_1, A_0_3, D_1)		// A[0][3]=A[3][3]

	bcax(	A_2_0, C_0, A_2_2, D_2)
	bcax(	A_2_1, D_2, A_2_3, A_2_2)
	bcax_d(	A_2_2, A_2_4, A_2_3)
	bcax_d(	A_2_3, C_0, A_2_4)
	bcax_d(	A_2_4, D_2, C_0)

	bcax(	A_1_2, D_0, A_1_4, A_0_4)	// A[0][4]=A[1][3]
	bcax(	A_1_3, A_0_4, A_1_0, A_1_4)	// A[0][4]=A[1][3]
	bcax_d(	A_1_4, A_1_1, A_1_0)
	bcax_d(	A_1_0, D_0, A_1_1)
	bcax_d(	A_1_1, A_0_4, D_0)		// A[0][4]=A[1][3]

	bcax(	A_0_3, D_3, A_0_0, D_4)
	bcax(	A_0_4, D_4, A_0_1, A_0_0)
	bcax_d(	A_0_0, A_0_2, A_0_1)
	bcax_d(	A_0_1, D_3, A_0_2)
	bcax_d(	A_0_2, D_4, D_3)
	eor(	A_0_0, A_0_0, (%r10){1to4})

	cmpq	%r10, %r11
	je	.Lend_times4

	addq	$8, %r10
	jmp	.Loop_times4

.align	64, 0xcc
.Lend_times4:
	ret_spec_stop
	CFI_ENDPROC()
ELF(.size	KeccakF1600_times4,.-KeccakF1600_times4)

.globl		_gcry_keccakx4_absorb_once_avx512
ELF(.type	_gcry_keccakx4_absorb_once_avx512,@function)
.align	64, 0xcc
_gcry_keccakx4_absorb_once_avx512:
	/* input:
	 *	%rdi: states (4 states interleaved)
	 *	%rsi: data pointers (4 x pointer)
	 *	%rdx: input length
	 *	%rcx: block size in bytes (136 or 168)
	 *	%r8 : suffix
	 *	%r9 : round constants
	 */
	CFI_STARTPROC()

	spec_stop_avx512;

	pushq		%r12
	CFI_PUSH(%r12)
	pushq		%r13
	CFI_PUSH(%r13)

	load_data_pointers()

	cmpq		%rcx, %rdx
	jb		.Labsorb_last_times4

	leaq		(24-1)*8(%r9), %r11 # last round constant

	load_state(%rdi)

	cmpq		$136, %rcx
	je		.Loop_absorb_136_times4

.align	16
.Loop_absorb_168_times4:
	absorb_lanes_x4(0*8, A_0_0, A_0_1, A_0_2, A_0_3)
	absorb_lanes_x4(4*8, A_0_4, A_1_0, A_1_1, A_1_2)
	absorb_lanes_x4(8*8, A_1_3, A_1_4, A_2_0, A_2_1)
	absorb_lanes_x4(12*8, A_2_2, A_2_3, A_2_4, A_3_0)
	absorb_lanes_x4(16*8, A_3_1, A_3_2, A_3_3, A_3_4)
	absorb_lane_x1(20*8, A_4_0)
	advance_data_pointers(%rcx)

	movq		%r9, %r10
	call		KeccakF1600_times4

	subq		%rcx, %rdx
	cmpq		%rcx, %rdx
	jae		.Loop_absorb_168_times4
	jmp		.Labsorbed_times4

.align	16
.Loop_absorb_136_times4:
	absorb_lanes_x4(0*8, A_0_0, A_0_1, A_0_2, A_0_3)
	absorb_lanes_x4(4*8, A_0_4, A_1_0, A_1_1, A_1_2)
	absorb_lanes_x4(8*8, A_1_3, A_1_4, A_2_0, A_2_1)
	absorb_lanes_x4(12*8, A_2_2, A_2_3, A_2_4, A_3_0)
	absorb_lane_x1(16*8, A_3_1)
	advance_data_pointers(%rcx)

	movq		%r9, %r10
	call		KeccakF1600_times4

	subq		%rcx, %rdx
	cmpq		%rcx, %rdx
	jae		.Loop_absorb_136_times4

.Labsorbed_times4:
	store_state(%rdi)

.Labsorb_last_times4:
	/* Last partial block of in-memory state, %rdx: remaining length. */
	leaq		-32(%rdi, %rcx, 4), %r9 # last lane of block
	movl		$32, %r11d

.align	16
.Loop_absorb_last_times4:
	/* k1: data bytes of group, k2: suffix byte. */
	movl		%edx, %ecx
	cmpl		%r11d, %ecx
	cmoval		%r11d, %ecx
	movl		$1, %r10d
	shlq		%cl, %r10
	kmovd		%r10d, %k2
	leaq		-1(%r10), %r10
	kmovd		%r10d, %k1

	vmovdqu8	(P0), C_0{%k1}{z}
	vmovdqu8	(P1), C_1{%k1}{z}
	vmovdqu8	(P2), C_2{%k1}{z}
	vmovdqu8	(P3), C_3{%k1}{z}
	vpbroadcastb	%r8d, C_4{%k2}{z}
	vpxor		C_4, C_0, C_0
	vpxor		C_4, C_1, C_1
	vpxor		C_4, C_2, C_2
	vpxor		C_4, C_3, C_3
	transpose_8byte_4x4(C_0, C_1, C_2, C_3, C_4)
	vpxor		0*32(%rdi), C_0, C_0
	vpxor		1*32(%rdi), C_1, C_1
	vpxor		2*32(%rdi), C_2, C_2
	vpxor		3*32(%rdi), C_3, C_3
	vmovdqu		C_0, 0*32(%rdi)
	vmovdqu		C_1, 1*32(%rdi)
	vmovdqu		C_2, 2*32(%rdi)
	vmovdqu		C_3, 3*32(%rdi)

	leaq		32(P0), P0
	leaq		32(P1), P1
	leaq		32(P2), P2
	leaq		32(P3), P3
	leaq		(4*32)(%rdi), %rdi
	subq		$32, %rdx
	jns		.Loop_absorb_last_times4

	movabsq		$0x8000000000000000, %r10
	vpbroadcastq	%r10, C_0
	vpxor		(%r9), C_0, C_0
	vmovdqu		C_0, (%r9)

	xorl		%eax, %eax

	clear_regs()
	kxorq		%k1, %k1, %k1
	kxorq		%k2, %k2, %k2
	popq		%r13
	CFI_POP(%r13)
	popq		%r12
	CFI_POP(%r12)
	ret_spec_stop
	CFI_ENDPROC()
ELF(.size	_gcry_keccakx4_absorb_once_avx512,
		.-_gcry_keccakx4_absorb_once_avx512)

.globl		_gcry_keccakx4_squeeze_blocks_avx512
ELF(.type	_gcry_keccakx4_squeeze_blocks_avx512,@function)
.align	64, 0xcc
_gcry_keccakx4_squeeze_blocks_avx512:
	/* input:
	 *	%rdi: states (4 states interleaved)
	 *	%rsi: data pointers (4 x pointer)
	 *	%rdx: number of blocks
	 *	%rcx: block size in bytes (136 or 168)
	 *	%r8 : round constants
	 */
	CFI_STARTPROC()

	spec_stop_avx512;

	pushq		%r12
	CFI_PUSH(%r12)
	pushq		%r13
	CFI_PUSH(%r13)

	load_data_pointers()
	leaq		(24-1)*8(%r8), %r11 # last round constant

	load_state(%rdi)

	cmpq		$136, %rcx
	je		.Loop_squeeze_136_times4
	jmp		.Loop_squeeze_168_times4

.align	16
.Loop_squeeze_168_times4:
	subq		$1, %rdx
	jb		.Lsqueezed_times4

	movq		%r8, %r10
	call		KeccakF1600_times4

	squeeze_lanes_x4(0*8, A_0_0, A_0_1, A_0_2, A_0_3)
	squeeze_lanes_x4(4*8, A_0_4, A_1_0, A_1_1, A_1_2)
	squeeze_lanes_x4(8*8, A_1_3, A_1_4, A_2_0, A_2_1)
	squeeze_lanes_x4(12*8, A_2_2, A_2_3, A_2_4, A_3_0)
	squeeze_lanes_x4(16*8, A_3_1, A_3_2, A_3_3, A_3_4)
	squeeze_lane_x1(20*8, A_4_0)
	advance_data_pointers(%rcx)

	jmp		.Loop_squeeze_168_times4

.align	16
.Loop_squeeze_136_times4:
	subq		$1, %rdx
	jb		.Lsqueezed_times4

	movq		%r8, %r10
	call		KeccakF1600_times4

	squeeze_lanes_x4(0*8, A_0_0, A_0_1, A_0_2, A_0_3)
	squeeze_lanes_x4(4*8, A_0_4, A_1_0, A_1_1, A_1_2)
	squeeze_lanes_x4(8*8, A_1_3, A_1_4, A_2_0, A_2_1)
	squeeze_lanes_x4(12*8, A_2_2, A_2_3, A_2_4, A_3_0)
	squeeze_lane_x1(16*8, A_3_1)
	advance_data_pointers(%rcx)

	jmp		.Loop_squeeze_136_times4

.align	16
.Lsqueezed_times4:
	store_state(%rdi)

	xorl		%eax, %eax

	clear_regs()
	popq		%r13
	CFI_POP(%r13)
	popq		%r12
	CFI_POP(%r12)
	ret_spec_stop
	CFI_ENDPROC()
ELF(.size	_gcry_keccakx4_squeeze_blocks_avx512,
		.-_gcry_keccakx4_squeeze_blocks_avx512)

#endif /* HAVE_GCC_INLINE_ASM_AVX512 */
#endif /* __x86_64 */
