/* seed-gfni-avx512-amd64.S  -  GFNI/AVX512 implementation of SEED cipher
 *
 * Copyright (C) 2026 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
 */

/*
 * Using GF2P8AFFINEINVQB for SEED S-boxes and byte broadcasts with masks
 * for G function mixing follows the idea of the AVX512/GFNI SEED
 * implementation by Jack Lloyd in Botan.
 */

#include <config.h>

#ifdef __x86_64
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(USE_SEED) && \
    defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT)

#include "asm-common-amd64.h"

.text

/* structure of SEED_context: */
#define keyschedule	0

/* register macros */
#define CTX	%rdi

#define RROUND	%rax
#define RROUNDd	%eax

/* Words of blocks; group n holds blocks 16 * n to 16 * n + 15. */
#define RA0	%zmm0
#define RB0	%zmm1
#define RC0	%zmm2
#define RD0	%zmm3
#define RA1	%zmm4
#define RB1	%zmm5
#define RC1	%zmm6
#define RD1	%zmm7
#define RA2	%zmm8
#define RB2	%zmm9
#define RC2	%zmm10
#define RD2	%zmm11
#define RA3	%zmm12
#define RB3	%zmm13
#define RC3	%zmm14
#define RD3	%zmm15

#define RX0	%zmm16
#define RX1	%zmm17
#define RX2	%zmm18
#define RX3	%zmm19
#define RY0	%zmm20
#define RY1	%zmm21
#define RY2	%zmm22
#define RY3	%zmm23

#define RS0	%zmm24
#define RS1	%zmm25
#define RPOST0	%zmm26
#define RPRE	%zmm27

#define RBC0	%zmm28
#define RBC1	%zmm29
#define RBC2	%zmm30
#define RBC3	%zmm31

/**********************************************************************
  helper macros
 **********************************************************************/

#define clear_vec4(v0,v1,v2,v3) \
	vpxord v0, v0, v0; \
	vpxord v1, v1, v1; \
	vpxord v2, v2, v2; \
	vpxord v3, v3, v3

#define clear_zmm16_zmm31() \
	clear_vec4(%ymm16, %ymm20, %ymm24, %ymm28); \
	clear_vec4(%ymm17, %ymm21, %ymm25, %ymm29); \
	clear_vec4(%ymm18, %ymm22, %ymm26, %ymm30); \
	clear_vec4(%ymm19, %ymm23, %ymm27, %ymm31)

#define clear_regs() \
	kxorq %k2, %k2, %k2; \
	vzeroall; \
	clear_zmm16_zmm31()

/* Transpose four 32-bit words between 128-bit vectors. */
#define transpose_4x4(x0, x1, x2, x3, t1, t2) \
	vpunpckhdq x1, x0, t2; \
	vpunpckldq x1, x0, x0; \
	\
	vpunpckldq x3, x2, t1; \
	vpunpckhdq x3, x2, x2; \
	\
	vpunpckhqdq t1, x0, x1; \
	vpunpcklqdq t1, x0, x0; \
	\
	vpunpckhqdq x2, t2, x3; \
	vpunpcklqdq x2, t2, x2;

/* Byte-swap words and transpose to word-sliced form. */
#define input_4x4(a, b, c, d, t1, t2, bswap) \
	vpshufb bswap, a, a; \
	vpshufb bswap, b, b; \
	vpshufb bswap, c, c; \
	vpshufb bswap, d, d; \
	transpose_4x4(a, b, c, d, t1, t2)

/* Transpose words in output order c, d, a, b back to blocks in a, b, c
 * and d, and byte-swap words. */
#define output_4x4(a, b, c, d, t1, t2, bswap) \
	vpunpckhdq d, c, t2; \
	vpunpckldq d, c, c; \
	vpunpckldq b, a, t1; \
	vpunpckhdq b, a, a; \
	vpunpckhqdq t1, c, b; \
	vpunpckhqdq a, t2, d; \
	vpunpcklqdq a, t2, t2; \
	vpunpcklqdq t1, c, a; \
	vpshufb bswap, a, a; \
	vpshufb bswap, b, b; \
	vpshufb bswap, t2, c; \
	vpshufb bswap, d, d;

/**********************************************************************
  64-way SEED
 **********************************************************************/

/* G function, result in 'x'. */
#define G(x) \
	vgf2p8affineqb $0, RPRE, x, RS1; \
	vgf2p8affineinvqb $0xa9, RPOST0, RS1, RS0; \
	vgf2p8affineinvqb $0x38, .Lpost_affine_s1 rRIP {1to8}, RS1, RS1; \
	vpshufb RBC0, RS0, x; \
	vpandd .Lmix_mask0 rRIP {1to16}, x, x; \
	vpshufb RBC2, RS0, RS0; \
	vpternlogd $0x78, .Lmix_mask2 rRIP {1to16}, RS0, x; \
	vpshufb RBC1, RS1, RS0; \
	vpternlogd $0x78, .Lmix_mask1 rRIP {1to16}, RS0, x; \
	vpshufb RBC3, RS1, RS1; \
	vpternlogd $0x78, .Lmix_mask3 rRIP {1to16}, RS1, x;

#define G4(x) \
	G(x ## 0); \
	G(x ## 1); \
	G(x ## 2); \
	G(x ## 3);

#define add4(x, y) \
	vpaddd x ## 0, y ## 0, y ## 0; \
	vpaddd x ## 1, y ## 1, y ## 1; \
	vpaddd x ## 2, y ## 2, y ## 2; \
	vpaddd x ## 3, y ## 3, y ## 3;

#define xor4(x, y) \
	vpxord x ## 0, y ## 0, y ## 0; \
	vpxord x ## 1, y ## 1, y ## 1; \
	vpxord x ## 2, y ## 2, y ## 2; \
	vpxord x ## 3, y ## 3, y ## 3;

#define round_keys(c, d, nk, n) \
	vpxord ((nk) * 4 + keyschedule)(CTX, RROUND){1to16}, c ## n, RX ## n; \
	vpxord ((nk) * 4 + 4 + keyschedule)(CTX, RROUND){1to16}, d ## n, RY ## n; \
	vpxord RX ## n, RY ## n, RY ## n;

#define round64(a, b, c, d, nk) \
	round_keys(c, d, nk, 0); \
	round_keys(c, d, nk, 1); \
	round_keys(c, d, nk, 2); \
	round_keys(c, d, nk, 3); \
	G4(RY); \
	add4(RY, RX); \
	G4(RX); \
	add4(RX, RY); \
	G4(RY); \
	add4(RY, RX); \
	xor4(RX, a); \
	xor4(RY, b);

#define input64() \
	vbroadcasti32x4 .Lbswap32_mask rRIP, RS0; \
	input_4x4(RA0, RB0, RC0, RD0, RS1, RPRE, RS0); \
	input_4x4(RA1, RB1, RC1, RD1, RS1, RPRE, RS0); \
	input_4x4(RA2, RB2, RC2, RD2, RS1, RPRE, RS0); \
	input_4x4(RA3, RB3, RC3, RD3, RS1, RPRE, RS0); \
	vpbroadcastq .Lpre_affine rRIP, RPRE; \
	vpbroadcastq .Lpost_affine_s0 rRIP, RPOST0; \
	vbroadcasti32x4 .Lbcast_b0 rRIP, RBC0; \
	vbroadcasti32x4 .Lbcast_b1 rRIP, RBC1; \
	vbroadcasti32x4 .Lbcast_b2 rRIP, RBC2; \
	vbroadcasti32x4 .Lbcast_b3 rRIP, RBC3;

#define output64() \
	vbroadcasti32x4 .Lbswap32_mask rRIP, RS0; \
	output_4x4(RA0, RB0, RC0, RD0, RS1, RPRE, RS0); \
	output_4x4(RA1, RB1, RC1, RD1, RS1, RPRE, RS0); \
	output_4x4(RA2, RB2, RC2, RD2, RS1, RPRE, RS0); \
	output_4x4(RA3, RB3, RC3, RD3, RS1, RPRE, RS0);

.align 16
ELF(.type __seed_gfni_avx512_enc_blk64,@function;)
__seed_gfni_avx512_enc_blk64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%zmm0..%zmm15: 64 plaintext blocks
	 * output:
	 *	%zmm0..%zmm15: 64 ciphertext blocks
	 */
	CFI_STARTPROC();

	input64();

	xorl RROUNDd, RROUNDd;

.align 16
.Loop_enc64:
	round64(RA, RB, RC, RD, 0);
	round64(RC, RD, RA, RB, 2);
	addl $16, RROUNDd;
	cmpl $(16 * 8), RROUNDd;
	jb .Loop_enc64;

	output64();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __seed_gfni_avx512_enc_blk64,.-__seed_gfni_avx512_enc_blk64;)

.align 16
ELF(.type __seed_gfni_avx512_dec_blk64,@function;)
__seed_gfni_avx512_dec_blk64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%zmm0..%zmm15: 64 ciphertext blocks
	 * output:
	 *	%zmm0..%zmm15: 64 plaintext blocks
	 */
	CFI_STARTPROC();

	input64();

	movl $(16 * 7), RROUNDd;

.align 16
.Loop_dec64:
	round64(RA, RB, RC, RD, 2);
	round64(RC, RD, RA, RB, 0);
	subl $16, RROUNDd;
	jnc .Loop_dec64;

	output64();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __seed_gfni_avx512_dec_blk64,.-__seed_gfni_avx512_dec_blk64;)

#define load_input64(src) \
	vmovdqu64 (0 * 64)(src), %zmm0; \
	vmovdqu64 (1 * 64)(src), %zmm1; \
	vmovdqu64 (2 * 64)(src), %zmm2; \
	vmovdqu64 (3 * 64)(src), %zmm3; \
	vmovdqu64 (4 * 64)(src), %zmm4; \
	vmovdqu64 (5 * 64)(src), %zmm5; \
	vmovdqu64 (6 * 64)(src), %zmm6; \
	vmovdqu64 (7 * 64)(src), %zmm7; \
	vmovdqu64 (8 * 64)(src), %zmm8; \
	vmovdqu64 (9 * 64)(src), %zmm9; \
	vmovdqu64 (10 * 64)(src), %zmm10; \
	vmovdqu64 (11 * 64)(src), %zmm11; \
	vmovdqu64 (12 * 64)(src), %zmm12; \
	vmovdqu64 (13 * 64)(src), %zmm13; \
	vmovdqu64 (14 * 64)(src), %zmm14; \
	vmovdqu64 (15 * 64)(src), %zmm15;

#define xor_input64(src) \
	vpxorq (0 * 64)(src), %zmm0, %zmm0; \
	vpxorq (1 * 64)(src), %zmm1, %zmm1; \
	vpxorq (2 * 64)(src), %zmm2, %zmm2; \
	vpxorq (3 * 64)(src), %zmm3, %zmm3; \
	vpxorq (4 * 64)(src), %zmm4, %zmm4; \
	vpxorq (5 * 64)(src), %zmm5, %zmm5; \
	vpxorq (6 * 64)(src), %zmm6, %zmm6; \
	vpxorq (7 * 64)(src), %zmm7, %zmm7; \
	vpxorq (8 * 64)(src), %zmm8, %zmm8; \
	vpxorq (9 * 64)(src), %zmm9, %zmm9; \
	vpxorq (10 * 64)(src), %zmm10, %zmm10; \
	vpxorq (11 * 64)(src), %zmm11, %zmm11; \
	vpxorq (12 * 64)(src), %zmm12, %zmm12; \
	vpxorq (13 * 64)(src), %zmm13, %zmm13; \
	vpxorq (14 * 64)(src), %zmm14, %zmm14; \
	vpxorq (15 * 64)(src), %zmm15, %zmm15;

#define store_output64(dst) \
	vmovdqu64 %zmm0, (0 * 64)(dst); \
	vmovdqu64 %zmm1, (1 * 64)(dst); \
	vmovdqu64 %zmm2, (2 * 64)(dst); \
	vmovdqu64 %zmm3, (3 * 64)(dst); \
	vmovdqu64 %zmm4, (4 * 64)(dst); \
	vmovdqu64 %zmm5, (5 * 64)(dst); \
	vmovdqu64 %zmm6, (6 * 64)(dst); \
	vmovdqu64 %zmm7, (7 * 64)(dst); \
	vmovdqu64 %zmm8, (8 * 64)(dst); \
	vmovdqu64 %zmm9, (9 * 64)(dst); \
	vmovdqu64 %zmm10, (10 * 64)(dst); \
	vmovdqu64 %zmm11, (11 * 64)(dst); \
	vmovdqu64 %zmm12, (12 * 64)(dst); \
	vmovdqu64 %zmm13, (13 * 64)(dst); \
	vmovdqu64 %zmm14, (14 * 64)(dst); \
	vmovdqu64 %zmm15, (15 * 64)(dst);

/* Masked load/store of 1 to 64 blocks, 64-bit lane masks in %r10 for
 * %zmm0..%zmm7 and in %r11 for %zmm8..%zmm15.  Registers past the last
 * block are not accessed; on load, they are cleared. */
#define load_input64_masked(src, nblks) \
	vpxor %xmm1, %xmm1, %xmm1; \
	vpxor %xmm2, %xmm2, %xmm2; \
	vpxor %xmm3, %xmm3, %xmm3; \
	vpxor %xmm4, %xmm4, %xmm4; \
	vpxor %xmm5, %xmm5, %xmm5; \
	vpxor %xmm6, %xmm6, %xmm6; \
	vpxor %xmm7, %xmm7, %xmm7; \
	vpxor %xmm8, %xmm8, %xmm8; \
	vpxor %xmm9, %xmm9, %xmm9; \
	vpxor %xmm10, %xmm10, %xmm10; \
	vpxor %xmm11, %xmm11, %xmm11; \
	vpxor %xmm12, %xmm12, %xmm12; \
	vpxor %xmm13, %xmm13, %xmm13; \
	vpxor %xmm14, %xmm14, %xmm14; \
	vpxor %xmm15, %xmm15, %xmm15; \
	kmovq %r10, %k2; \
	vmovdqu64 (0 * 64)(src), %zmm0{%k2}{z}; \
	cmpl $(4 * 1), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (1 * 64)(src), %zmm1{%k2}{z}; \
	cmpl $(4 * 2), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (2 * 64)(src), %zmm2{%k2}{z}; \
	cmpl $(4 * 3), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (3 * 64)(src), %zmm3{%k2}{z}; \
	cmpl $(4 * 4), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (4 * 64)(src), %zmm4{%k2}{z}; \
	cmpl $(4 * 5), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (5 * 64)(src), %zmm5{%k2}{z}; \
	cmpl $(4 * 6), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (6 * 64)(src), %zmm6{%k2}{z}; \
	cmpl $(4 * 7), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (7 * 64)(src), %zmm7{%k2}{z}; \
	cmpl $(4 * 8), nblks; \
	jbe 1f; \
	kmovq %r11, %k2; \
	vmovdqu64 (8 * 64)(src), %zmm8{%k2}{z}; \
	cmpl $(4 * 9), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (9 * 64)(src), %zmm9{%k2}{z}; \
	cmpl $(4 * 10), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (10 * 64)(src), %zmm10{%k2}{z}; \
	cmpl $(4 * 11), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (11 * 64)(src), %zmm11{%k2}{z}; \
	cmpl $(4 * 12), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (12 * 64)(src), %zmm12{%k2}{z}; \
	cmpl $(4 * 13), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (13 * 64)(src), %zmm13{%k2}{z}; \
	cmpl $(4 * 14), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (14 * 64)(src), %zmm14{%k2}{z}; \
	cmpl $(4 * 15), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 (15 * 64)(src), %zmm15{%k2}{z}; \
	1:;

#define store_output64_masked(dst, nblks) \
	kmovq %r10, %k2; \
	vmovdqu64 %zmm0, (0 * 64)(dst){%k2}; \
	cmpl $(4 * 1), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm1, (1 * 64)(dst){%k2}; \
	cmpl $(4 * 2), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm2, (2 * 64)(dst){%k2}; \
	cmpl $(4 * 3), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm3, (3 * 64)(dst){%k2}; \
	cmpl $(4 * 4), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm4, (4 * 64)(dst){%k2}; \
	cmpl $(4 * 5), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm5, (5 * 64)(dst){%k2}; \
	cmpl $(4 * 6), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm6, (6 * 64)(dst){%k2}; \
	cmpl $(4 * 7), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm7, (7 * 64)(dst){%k2}; \
	cmpl $(4 * 8), nblks; \
	jbe 1f; \
	kmovq %r11, %k2; \
	vmovdqu64 %zmm8, (8 * 64)(dst){%k2}; \
	cmpl $(4 * 9), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm9, (9 * 64)(dst){%k2}; \
	cmpl $(4 * 10), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm10, (10 * 64)(dst){%k2}; \
	cmpl $(4 * 11), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm11, (11 * 64)(dst){%k2}; \
	cmpl $(4 * 12), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm12, (12 * 64)(dst){%k2}; \
	cmpl $(4 * 13), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm13, (13 * 64)(dst){%k2}; \
	cmpl $(4 * 14), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm14, (14 * 64)(dst){%k2}; \
	cmpl $(4 * 15), nblks; \
	jbe 1f; \
	kshiftrq $8, %k2, %k2; \
	vmovdqu64 %zmm15, (15 * 64)(dst){%k2}; \
	1:;

/* Fold 64 blocks in %zmm0..%zmm15 to one block in %xmm0. */
#define xor_fold64() \
	vpternlogq $0x96, %zmm2, %zmm1, %zmm0; \
	vpternlogq $0x96, %zmm5, %zmm4, %zmm3; \
	vpternlogq $0x96, %zmm8, %zmm7, %zmm6; \
	vpternlogq $0x96, %zmm11, %zmm10, %zmm9; \
	vpternlogq $0x96, %zmm14, %zmm13, %zmm12; \
	vpternlogq $0x96, %zmm3, %zmm15, %zmm0; \
	vpternlogq $0x96, %zmm9, %zmm6, %zmm12; \
	vpxorq %zmm12, %zmm0, %zmm0; \
	vextracti64x4 $1, %zmm0, %ymm1; \
	vpxor %ymm1, %ymm0, %ymm0; \
	vextracti128 $1, %ymm0, %xmm1; \
	vpxor %xmm1, %xmm0, %xmm0;

.align 16
.globl _gcry_seed_gfni_avx512_blk1_64
ELF(.type _gcry_seed_gfni_avx512_blk1_64,@function;)
_gcry_seed_gfni_avx512_blk1_64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (1..64 blocks)
	 *	%rdx: src (1..64 blocks)
	 *	%ecx: number of blocks (1..64)
	 *	%r8d: encrypt
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	/* Lane masks, two bits per block: shift right all-ones masks by
	 * 128 - 2 * nblks bits in total. */
	movq $-1, %r10;
	movq $-1, %r11;
	movl %ecx, %r9d;
	leal (%rcx, %rcx), %ecx;
	negl %ecx;
	addl $128, %ecx;
	cmpl $64, %ecx;
	jb .Lblk1_64_hi_mask;
	subl $64, %ecx;
	shrq %cl, %r10;
	xorl %r11d, %r11d;
	jmp .Lblk1_64_load;
.Lblk1_64_hi_mask:
	shrq %cl, %r11;

.Lblk1_64_load:
	load_input64_masked(%rdx, %r9d);

	testl %r8d, %r8d;
	jz .Lblk1_64_dec;
		call __seed_gfni_avx512_enc_blk64;
		jmp .Lblk1_64_end;
	.Lblk1_64_dec:
		call __seed_gfni_avx512_dec_blk64;

.Lblk1_64_end:
	store_output64_masked(%rsi, %r9d);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_blk1_64,.-_gcry_seed_gfni_avx512_blk1_64;)

.align 16
.globl _gcry_seed_gfni_avx512_ctr_enc
ELF(.type _gcry_seed_gfni_avx512_ctr_enc,@function;)
_gcry_seed_gfni_avx512_ctr_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv (big endian, 128bit)
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vbroadcasti64x2 .Lbswap128_mask rRIP, RX0;
	vbroadcasti64x2 .Lcounter4444_lo rRIP, RX1;
	vbroadcasti64x2 .Lcounter8888_lo rRIP, RX2;
	vbroadcasti64x2 .Lcounter16161616_lo rRIP, RX3;
	vbroadcasti64x2 .Lcounter32323232_lo rRIP, RY0;

	/* load IV and byteswap */
	vbroadcasti64x2 (%rcx), %zmm0;
	vpshufb RX0, %zmm0, %zmm0;

	/* construct IVs */
	vpaddw .Lcounter0123_lo rRIP, %zmm0, %zmm0; /* +0:+1:+2:+3 */
	vpaddw RX1, %zmm0, %zmm1;
	vpaddw RX2, %zmm0, %zmm2;
	vpaddw RX2, %zmm1, %zmm3;
	vpaddw RX3, %zmm0, %zmm4;
	vpaddw RX3, %zmm1, %zmm5;
	vpaddw RX3, %zmm2, %zmm6;
	vpaddw RX3, %zmm3, %zmm7;
	vpaddw RY0, %zmm0, %zmm8;
	vpaddw RY0, %zmm1, %zmm9;
	vpaddw RY0, %zmm2, %zmm10;
	vpaddw RY0, %zmm3, %zmm11;
	vpaddw RY0, %zmm4, %zmm12;
	vpaddw RY0, %zmm5, %zmm13;
	vpaddw RY0, %zmm6, %zmm14;
	vpaddw RY0, %zmm7, %zmm15;
	vpshufb RX0, %zmm0, %zmm0;
	vpshufb RX0, %zmm1, %zmm1;
	vpshufb RX0, %zmm2, %zmm2;
	vpshufb RX0, %zmm3, %zmm3;
	vpshufb RX0, %zmm4, %zmm4;
	vpshufb RX0, %zmm5, %zmm5;
	vpshufb RX0, %zmm6, %zmm6;
	vpshufb RX0, %zmm7, %zmm7;
	vpshufb RX0, %zmm8, %zmm8;
	vpshufb RX0, %zmm9, %zmm9;
	vpshufb RX0, %zmm10, %zmm10;
	vpshufb RX0, %zmm11, %zmm11;
	vpshufb RX0, %zmm12, %zmm12;
	vpshufb RX0, %zmm13, %zmm13;
	vpshufb RX0, %zmm14, %zmm14;
	vpshufb RX0, %zmm15, %zmm15;

	/* Update IV */
	addb $64, 15(%rcx);
	adcb $0, 14(%rcx);

	call __seed_gfni_avx512_enc_blk64;

	xor_input64(%rdx);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_ctr_enc,.-_gcry_seed_gfni_avx512_ctr_enc;)

.align 16
.globl _gcry_seed_gfni_avx512_cbc_dec
ELF(.type _gcry_seed_gfni_avx512_cbc_dec,@function;)
_gcry_seed_gfni_avx512_cbc_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	load_input64(%rdx);

	call __seed_gfni_avx512_dec_blk64;

	/* XOR output with IV and previous ciphertext blocks */
	vmovdqu64 (%rcx), %xmm16;
	vinserti64x2 $1, (0 * 16)(%rdx), %ymm16, %ymm16;
	vinserti64x4 $1, (1 * 16)(%rdx), %zmm16, %zmm16;
	vpxorq %zmm16, %zmm0, %zmm0;
	vpxorq (1 * 64 - 16)(%rdx), %zmm1, %zmm1;
	vpxorq (2 * 64 - 16)(%rdx), %zmm2, %zmm2;
	vpxorq (3 * 64 - 16)(%rdx), %zmm3, %zmm3;
	vpxorq (4 * 64 - 16)(%rdx), %zmm4, %zmm4;
	vpxorq (5 * 64 - 16)(%rdx), %zmm5, %zmm5;
	vpxorq (6 * 64 - 16)(%rdx), %zmm6, %zmm6;
	vpxorq (7 * 64 - 16)(%rdx), %zmm7, %zmm7;
	vpxorq (8 * 64 - 16)(%rdx), %zmm8, %zmm8;
	vpxorq (9 * 64 - 16)(%rdx), %zmm9, %zmm9;
	vpxorq (10 * 64 - 16)(%rdx), %zmm10, %zmm10;
	vpxorq (11 * 64 - 16)(%rdx), %zmm11, %zmm11;
	vpxorq (12 * 64 - 16)(%rdx), %zmm12, %zmm12;
	vpxorq (13 * 64 - 16)(%rdx), %zmm13, %zmm13;
	vpxorq (14 * 64 - 16)(%rdx), %zmm14, %zmm14;
	vpxorq (15 * 64 - 16)(%rdx), %zmm15, %zmm15;
	vmovdqu64 (16 * 64 - 16)(%rdx), %xmm16;

	store_output64(%rsi);

	/* store new IV */
	vmovdqu64 %xmm16, (%rcx);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_cbc_dec,.-_gcry_seed_gfni_avx512_cbc_dec;)

.align 16
.globl _gcry_seed_gfni_avx512_cfb_dec
ELF(.type _gcry_seed_gfni_avx512_cfb_dec,@function;)
_gcry_seed_gfni_avx512_cfb_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	/* IV and ciphertext blocks shifted by one block */
	vmovdqu64 (%rcx), %xmm0;
	vinserti64x2 $1, (0 * 16)(%rdx), %ymm0, %ymm0;
	vinserti64x4 $1, (1 * 16)(%rdx), %zmm0, %zmm0;
	vmovdqu64 (1 * 64 - 16)(%rdx), %zmm1;
	vmovdqu64 (2 * 64 - 16)(%rdx), %zmm2;
	vmovdqu64 (3 * 64 - 16)(%rdx), %zmm3;
	vmovdqu64 (4 * 64 - 16)(%rdx), %zmm4;
	vmovdqu64 (5 * 64 - 16)(%rdx), %zmm5;
	vmovdqu64 (6 * 64 - 16)(%rdx), %zmm6;
	vmovdqu64 (7 * 64 - 16)(%rdx), %zmm7;
	vmovdqu64 (8 * 64 - 16)(%rdx), %zmm8;
	vmovdqu64 (9 * 64 - 16)(%rdx), %zmm9;
	vmovdqu64 (10 * 64 - 16)(%rdx), %zmm10;
	vmovdqu64 (11 * 64 - 16)(%rdx), %zmm11;
	vmovdqu64 (12 * 64 - 16)(%rdx), %zmm12;
	vmovdqu64 (13 * 64 - 16)(%rdx), %zmm13;
	vmovdqu64 (14 * 64 - 16)(%rdx), %zmm14;
	vmovdqu64 (15 * 64 - 16)(%rdx), %zmm15;

	/* store new IV */
	vmovdqu64 (16 * 64 - 16)(%rdx), %xmm16;
	vmovdqu64 %xmm16, (%rcx);

	call __seed_gfni_avx512_enc_blk64;

	xor_input64(%rdx);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_cfb_dec,.-_gcry_seed_gfni_avx512_cfb_dec;)

/* Offset_i = Offset_{i-1} xor L_{ntz(i)} for four blocks; offsets to
 * %zmm16, running offset in %xmm30. */
#define OCB_OFFSETS(l0reg, l1reg, l2reg, l3reg) \
	vpxorq (l0reg), %xmm30, %xmm16; \
	vpxorq (l1reg), %xmm16, %xmm30; \
	vinserti64x2 $1, %xmm30, %ymm16, %ymm16; \
	vpxorq (l2reg), %xmm30, %xmm30; \
	vinserti64x2 $2, %xmm30, %zmm16, %zmm16; \
	vpxorq (l3reg), %xmm30, %xmm30; \
	vinserti64x2 $3, %xmm30, %zmm16, %zmm16;

#define OCB_LOAD_PTRS(lptrs, n) \
	movq ((n * 4 * 8) + (0 * 8))(lptrs), %r10; \
	movq ((n * 4 * 8) + (1 * 8))(lptrs), %r11; \
	movq ((n * 4 * 8) + (2 * 8))(lptrs), %r12; \
	movq ((n * 4 * 8) + (3 * 8))(lptrs), %r13; \
	movq ((n * 4 * 8) + (4 * 8))(lptrs), %r14; \
	movq ((n * 4 * 8) + (5 * 8))(lptrs), %r15; \
	movq ((n * 4 * 8) + (6 * 8))(lptrs), %rax; \
	movq ((n * 4 * 8) + (7 * 8))(lptrs), %rbx;

#define OCB_INPUT64(lptrs) \
	OCB_LOAD_PTRS(lptrs, 0); \
	OCB_INPUT(0, %r10, %r11, %r12, %r13, %zmm0); \
	OCB_INPUT(1, %r14, %r15, %rax, %rbx, %zmm1); \
	OCB_LOAD_PTRS(lptrs, 2); \
	OCB_INPUT(2, %r10, %r11, %r12, %r13, %zmm2); \
	OCB_INPUT(3, %r14, %r15, %rax, %rbx, %zmm3); \
	OCB_LOAD_PTRS(lptrs, 4); \
	OCB_INPUT(4, %r10, %r11, %r12, %r13, %zmm4); \
	OCB_INPUT(5, %r14, %r15, %rax, %rbx, %zmm5); \
	OCB_LOAD_PTRS(lptrs, 6); \
	OCB_INPUT(6, %r10, %r11, %r12, %r13, %zmm6); \
	OCB_INPUT(7, %r14, %r15, %rax, %rbx, %zmm7); \
	OCB_LOAD_PTRS(lptrs, 8); \
	OCB_INPUT(8, %r10, %r11, %r12, %r13, %zmm8); \
	OCB_INPUT(9, %r14, %r15, %rax, %rbx, %zmm9); \
	OCB_LOAD_PTRS(lptrs, 10); \
	OCB_INPUT(10, %r10, %r11, %r12, %r13, %zmm10); \
	OCB_INPUT(11, %r14, %r15, %rax, %rbx, %zmm11); \
	OCB_LOAD_PTRS(lptrs, 12); \
	OCB_INPUT(12, %r10, %r11, %r12, %r13, %zmm12); \
	OCB_INPUT(13, %r14, %r15, %rax, %rbx, %zmm13); \
	OCB_LOAD_PTRS(lptrs, 14); \
	OCB_INPUT(14, %r10, %r11, %r12, %r13, %zmm14); \
	OCB_INPUT(15, %r14, %r15, %rax, %rbx, %zmm15);

#define OCB_PUSH_REGS() \
	pushq %r12; \
	CFI_PUSH(%r12); \
	pushq %r13; \
	CFI_PUSH(%r13); \
	pushq %r14; \
	CFI_PUSH(%r14); \
	pushq %r15; \
	CFI_PUSH(%r15); \
	pushq %rbx; \
	CFI_PUSH(%rbx);

#define OCB_POP_REGS() \
	popq %rbx; \
	CFI_POP(%rbx); \
	popq %r15; \
	CFI_POP(%r15); \
	popq %r14; \
	CFI_POP(%r14); \
	popq %r13; \
	CFI_POP(%r13); \
	popq %r12; \
	CFI_POP(%r12);

.align 16
.globl _gcry_seed_gfni_avx512_ocb_enc
ELF(.type _gcry_seed_gfni_avx512_ocb_enc,@function;)
_gcry_seed_gfni_avx512_ocb_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[64])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	OCB_PUSH_REGS();

	vmovdqu64 (%rcx), %xmm30;
	vpxord %xmm31, %xmm31, %xmm31;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Checksum_i = Checksum_{i-1} xor P_i  */
	/* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, l2reg, l3reg, zreg) \
	vmovdqu64 (n * 64)(%rdx), zreg; \
	OCB_OFFSETS(l0reg, l1reg, l2reg, l3reg); \
	vpxorq zreg, %zmm31, %zmm31; \
	vpxorq zreg, %zmm16, zreg; \
	vmovdqu64 %zmm16, (n * 64)(%rsi);

	OCB_INPUT64(%r9);
#undef OCB_INPUT

	vextracti64x4 $1, %zmm31, %ymm16;
	vpxorq %ymm16, %ymm31, %ymm31;
	vextracti64x2 $1, %ymm31, %xmm16;
	vpternlogq $0x96, (%r8), %xmm16, %xmm31;
	vmovdqu64 %xmm30, (%rcx);
	vmovdqu64 %xmm31, (%r8);

	OCB_POP_REGS();

	call __seed_gfni_avx512_enc_blk64;

	xor_input64(%rsi);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_ocb_enc,.-_gcry_seed_gfni_avx512_ocb_enc;)

.align 16
.globl _gcry_seed_gfni_avx512_ocb_dec
ELF(.type _gcry_seed_gfni_avx512_ocb_dec,@function;)
_gcry_seed_gfni_avx512_ocb_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[64])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	OCB_PUSH_REGS();

	vmovdqu64 (%rcx), %xmm30;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* P_i = Offset_i xor DECIPHER(K, C_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, l2reg, l3reg, zreg) \
	OCB_OFFSETS(l0reg, l1reg, l2reg, l3reg); \
	vpxorq (n * 64)(%rdx), %zmm16, zreg; \
	vmovdqu64 %zmm16, (n * 64)(%rsi);

	OCB_INPUT64(%r9);
#undef OCB_INPUT

	vmovdqu64 %xmm30, (%rcx);

	OCB_POP_REGS();

	call __seed_gfni_avx512_dec_blk64;

	xor_input64(%rsi);
	store_output64(%rsi);

	/* Checksum_i = Checksum_{i-1} xor P_i  */
	xor_fold64();
	vpxor (%r8), %xmm0, %xmm0;
	vmovdqu %xmm0, (%r8);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_ocb_dec,.-_gcry_seed_gfni_avx512_ocb_dec;)

.align 16
.globl _gcry_seed_gfni_avx512_ocb_auth
ELF(.type _gcry_seed_gfni_avx512_ocb_auth,@function;)
_gcry_seed_gfni_avx512_ocb_auth:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: abuf (64 blocks)
	 *	%rdx: offset
	 *	%rcx: checksum
	 *	%r8 : L pointers (void *L[64])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	OCB_PUSH_REGS();

	vmovdqu64 (%rdx), %xmm30;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Sum_i = Sum_{i-1} xor ENCIPHER(K, A_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, l2reg, l3reg, zreg) \
	OCB_OFFSETS(l0reg, l1reg, l2reg, l3reg); \
	vpxorq (n * 64)(%rsi), %zmm16, zreg;

	OCB_INPUT64(%r8);
#undef OCB_INPUT

	vmovdqu64 %xmm30, (%rdx);

	OCB_POP_REGS();

	call __seed_gfni_avx512_enc_blk64;

	xor_fold64();
	vpxor (%rcx), %xmm0, %xmm0;
	vmovdqu %xmm0, (%rcx);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_seed_gfni_avx512_ocb_auth,.-_gcry_seed_gfni_avx512_ocb_auth;)

SECTION_RODATA

.align 64
ELF(.type _gcry_seed_gfni_avx512_consts,@object)
_gcry_seed_gfni_avx512_consts:

.Lcounter0123_lo:
	.quad 0, 0
	.quad 1, 0
	.quad 2, 0
	.quad 3, 0

.Lcounter4444_lo:
	.quad 4, 0
.Lcounter8888_lo:
	.quad 8, 0
.Lcounter16161616_lo:
	.quad 16, 0
.Lcounter32323232_lo:
	.quad 32, 0

/* For CTR-mode IV byteswap */
.Lbswap128_mask:
	.byte 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0

/* For input/output word byteswap */
.Lbswap32_mask:
	.byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12

/* Broadcast byte 'n' of each word to all bytes of the word. */
.Lbcast_b0:
	.byte 0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12
.Lbcast_b1:
	.byte 1, 1, 1, 1, 5, 5, 5, 5, 9, 9, 9, 9, 13, 13, 13, 13
.Lbcast_b2:
	.byte 2, 2, 2, 2, 6, 6, 6, 6, 10, 10, 10, 10, 14, 14, 14, 14
.Lbcast_b3:
	.byte 3, 3, 3, 3, 7, 7, 7, 7, 11, 11, 11, 11, 15, 15, 15, 15

/* Affine transform, SEED field to AES field */
.Lpre_affine:
	.quad 0x0bccb02e16183c70

/* Affine transform from AES field inverse to SEED S0 and S1 outputs
 * (with constants 0xa9 and 0x38). */
.Lpost_affine_s0:
	.quad 0x9a5c7193dadface8
.Lpost_affine_s1:
	.quad 0x6c46dac00bd2d78f

/* G function output masks for broadcasted S-box output bytes 0..3. */
.Lmix_mask0:
	.long 0x3fcff3fc
.Lmix_mask1:
	.long 0xfc3fcff3
.Lmix_mask2:
	.long 0xf3fc3fcf
.Lmix_mask3:
	.long 0xcff3fc3f

ELF(.size _gcry_seed_gfni_avx512_consts,.-_gcry_seed_gfni_avx512_consts)

#endif /*defined(USE_SEED) && defined(ENABLE_GFNI_SUPPORT) && ...*/
#endif /*__x86_64*/
