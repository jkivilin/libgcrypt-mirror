/* twofish-gfni-avx512-amd64.S  -  GFNI/AVX512 implementation of Twofish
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
 * Using VPERMI2B/VPERMT2B lookups of 8-bit Twofish S-boxes together with
 * GF2P8AFFINEQB for MDS follows the idea of the AVX512/GFNI Twofish
 * implementation by Jack Lloyd in Botan.
 */

#include <config.h>

#ifdef __x86_64
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(USE_TWOFISH) && \
    defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT)

#include "asm-common-amd64.h"

.text

/* structure of TWOFISH_context: */
#define s0	0
#define s1	((s0) + 4 * 256)
#define s2	((s1) + 4 * 256)
#define s3	((s2) + 4 * 256)
#define w	((s3) + 4 * 256)
#define k	((w) + 4 * 8)
#define qs	((k) + 4 * 32)

/* register macros */
#define CTX	%rdi

#define RROUND	%rax
#define RROUNDd	%eax

/* State, chain 0 in RA0..RD1, chain 1 in RA2..RD3. */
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

#define RT0	%zmm16
#define RT1	%zmm17
#define RT2	%zmm18
#define RT3	%zmm19
#define RT4	%zmm20
#define RT5	%zmm21
#define RT6	%zmm22
#define RT7	%zmm23

#define RX0	%zmm24
#define RX1	%zmm25
#define RY0	%zmm26
#define RY1	%zmm27

#define RT8	RX0
#define RT9	RX1
#define RT10	RY0
#define RT11	RY1

#define RM5B	%zmm28
#define RMEF	%zmm29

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
	kxorq %k1, %k1, %k1; \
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

#define transpose4x4_64(a, b, c, d) \
	transpose_4x4(a ## 0, b ## 0, c ## 0, d ## 0, RT0, RT1); \
	transpose_4x4(a ## 1, b ## 1, c ## 1, d ## 1, RT0, RT1); \
	transpose_4x4(a ## 2, b ## 2, c ## 2, d ## 2, RT0, RT1); \
	transpose_4x4(a ## 3, b ## 3, c ## 3, d ## 3, RT0, RT1);

/**********************************************************************
  64-way twofish
 **********************************************************************/

/* 256-entry table lookup, result in 's'. */
#define sbox_lookup(s, tbl) \
	vpmovb2m s, %k1; \
	vmovdqu64 ((tbl) + 0 * 64)(CTX), RT8; \
	vmovdqu64 ((tbl) + 2 * 64)(CTX), RT9; \
	vpermt2b ((tbl) + 1 * 64)(CTX), s, RT8; \
	vpermt2b ((tbl) + 3 * 64)(CTX), s, RT9; \
	vpblendmb RT9, RT8, s{%k1};

/* Byte-sliced MDS, rows [01 EF 5B 5B] [5B EF EF 01] [EF 5B 01 EF]
 * [EF 01 EF 5B]. */
#define mds_slices(x0, x1, x2, x3, y0, y1, y2, y3) \
	vpxorq x3, x2, y0; \
	vpxorq x2, x1, y1; \
	vpxorq x3, x0, y2; \
	vpxorq x2, x0, y3; \
	vgf2p8affineqb $0, RM5B, y0, y0; \
	vgf2p8affineqb $0, RMEF, y1, y1; \
	vgf2p8affineqb $0, RMEF, y2, y2; \
	vgf2p8affineqb $0, RMEF, y3, y3; \
	vgf2p8affineqb $0, RMEF, x1, RT8; \
	vgf2p8affineqb $0, RM5B, x0, RT9; \
	vgf2p8affineqb $0, RM5B, x1, RT10; \
	vgf2p8affineqb $0, RM5B, x3, RT11; \
	vpternlogq $0x96, x0, RT8, y0; \
	vpternlogq $0x96, x3, RT9, y1; \
	vpternlogq $0x96, x2, RT10, y2; \
	vpternlogq $0x96, x1, RT11, y3;

/* RX = g(a), RY = g(rol(b, 8)) for 32 blocks. */
#define g2_32(a0, a1, b0, b1) \
	vmovdqa64 .Ltin_a01 rRIP, RT0; \
	vmovdqa64 .Ltin_a23 rRIP, RT1; \
	vmovdqa64 .Ltin_b30 rRIP, RT2; \
	vmovdqa64 .Ltin_b12 rRIP, RT3; \
	vpermi2b a1, a0, RT0; \
	vpermi2b a1, a0, RT1; \
	vpermi2b b1, b0, RT2; \
	vpermi2b b1, b0, RT3; \
	vshufi64x2 $0x44, RT2, RT0, RT4; \
	vshufi64x2 $0xee, RT2, RT0, RT5; \
	vshufi64x2 $0x44, RT3, RT1, RT6; \
	vshufi64x2 $0xee, RT3, RT1, RT7; \
	\
	sbox_lookup(RT4, qs + 0 * 256); \
	sbox_lookup(RT5, qs + 1 * 256); \
	sbox_lookup(RT6, qs + 2 * 256); \
	sbox_lookup(RT7, qs + 3 * 256); \
	\
	mds_slices(RT4, RT5, RT6, RT7, RT0, RT1, RT2, RT3); \
	\
	vshufi64x2 $0x44, RT1, RT0, RT4; \
	vshufi64x2 $0x44, RT3, RT2, RT5; \
	vshufi64x2 $0xee, RT1, RT0, RT6; \
	vshufi64x2 $0xee, RT3, RT2, RT7; \
	vmovdqa64 .Ltout_0 rRIP, RX0; \
	vmovdqa64 .Ltout_1 rRIP, RX1; \
	vmovdqa64 .Ltout_0 rRIP, RY0; \
	vmovdqa64 .Ltout_1 rRIP, RY1; \
	vpermi2b RT5, RT4, RX0; \
	vpermi2b RT5, RT4, RX1; \
	vpermi2b RT7, RT6, RY0; \
	vpermi2b RT7, RT6, RY1;

#define encrypt_round_end(c, d, x, y, nk) \
	vpaddd y, x, x; \
	vpaddd x, y, y; \
	vpaddd (k + (nk))(CTX, RROUND){1to16}, x, x; \
	vpaddd (k + (nk) + 4)(CTX, RROUND){1to16}, y, y; \
	vpxord x, c, c; \
	vprold $1, d, d; \
	vprord $1, c, c; \
	vpxord y, d, d;

#define decrypt_round_end(c, d, x, y, nk) \
	vpaddd y, x, x; \
	vpaddd x, y, y; \
	vpaddd (k + (nk))(CTX, RROUND){1to16}, x, x; \
	vpaddd (k + (nk) + 4)(CTX, RROUND){1to16}, y, y; \
	vpxord y, d, d; \
	vprold $1, c, c; \
	vprord $1, d, d; \
	vpxord x, c, c;

#define encrypt_round64(a, b, c, d, nk) \
	g2_32(a ## 0, a ## 1, b ## 0, b ## 1); \
	encrypt_round_end(c ## 0, d ## 0, RX0, RY0, nk); \
	encrypt_round_end(c ## 1, d ## 1, RX1, RY1, nk); \
	g2_32(a ## 2, a ## 3, b ## 2, b ## 3); \
	encrypt_round_end(c ## 2, d ## 2, RX0, RY0, nk); \
	encrypt_round_end(c ## 3, d ## 3, RX1, RY1, nk);

#define decrypt_round64(a, b, c, d, nk) \
	g2_32(a ## 0, a ## 1, b ## 0, b ## 1); \
	decrypt_round_end(c ## 0, d ## 0, RX0, RY0, nk); \
	decrypt_round_end(c ## 1, d ## 1, RX1, RY1, nk); \
	g2_32(a ## 2, a ## 3, b ## 2, b ## 3); \
	decrypt_round_end(c ## 2, d ## 2, RX0, RY0, nk); \
	decrypt_round_end(c ## 3, d ## 3, RX1, RY1, nk);

#define xor_w(a, b, c, d, nw) \
	vpxord (w + 4 * (nw) + 0)(CTX){1to16}, a, a; \
	vpxord (w + 4 * (nw) + 4)(CTX){1to16}, b, b; \
	vpxord (w + 4 * (nw) + 8)(CTX){1to16}, c, c; \
	vpxord (w + 4 * (nw) + 12)(CTX){1to16}, d, d;

/* (a, b, c, d) = (c ^ w[na], d ^ w[na + 1], a ^ w[nc], b ^ w[nc + 1]) */
#define xor_w_swap(a, b, c, d, na, nc) \
	vpxord (w + 4 * (na) + 0)(CTX){1to16}, c, RT0; \
	vpxord (w + 4 * (na) + 4)(CTX){1to16}, d, RT1; \
	vpxord (w + 4 * (nc) + 0)(CTX){1to16}, a, c; \
	vpxord (w + 4 * (nc) + 4)(CTX){1to16}, b, d; \
	vmovdqa64 RT0, a; \
	vmovdqa64 RT1, b;

#define xor_w_64(a, b, c, d, nw) \
	xor_w(a ## 0, b ## 0, c ## 0, d ## 0, nw); \
	xor_w(a ## 1, b ## 1, c ## 1, d ## 1, nw); \
	xor_w(a ## 2, b ## 2, c ## 2, d ## 2, nw); \
	xor_w(a ## 3, b ## 3, c ## 3, d ## 3, nw);

#define xor_w_swap_64(a, b, c, d, na, nc) \
	xor_w_swap(a ## 0, b ## 0, c ## 0, d ## 0, na, nc); \
	xor_w_swap(a ## 1, b ## 1, c ## 1, d ## 1, na, nc); \
	xor_w_swap(a ## 2, b ## 2, c ## 2, d ## 2, na, nc); \
	xor_w_swap(a ## 3, b ## 3, c ## 3, d ## 3, na, nc);

.align 16
ELF(.type __twofish_gfni_avx512_enc_blk64,@function;)
__twofish_gfni_avx512_enc_blk64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%zmm0..%zmm15: 64 plaintext blocks
	 * output:
	 *	%zmm0..%zmm15: 64 ciphertext blocks
	 */
	CFI_STARTPROC();

	vpbroadcastq .Lmul_5b rRIP, RM5B;
	vpbroadcastq .Lmul_ef rRIP, RMEF;

	transpose4x4_64(RA, RB, RC, RD);
	xor_w_64(RA, RB, RC, RD, 0);

	xorl RROUNDd, RROUNDd;

.align 16
.Loop_enc64:
	encrypt_round64(RA, RB, RC, RD, 0);
	encrypt_round64(RC, RD, RA, RB, 8);
	addl $16, RROUNDd;
	cmpl $(16 * 8), RROUNDd;
	jb .Loop_enc64;

	xor_w_swap_64(RA, RB, RC, RD, 4, 6);
	transpose4x4_64(RA, RB, RC, RD);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_gfni_avx512_enc_blk64,.-__twofish_gfni_avx512_enc_blk64;)

.align 16
ELF(.type __twofish_gfni_avx512_dec_blk64,@function;)
__twofish_gfni_avx512_dec_blk64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%zmm0..%zmm15: 64 ciphertext blocks
	 * output:
	 *	%zmm0..%zmm15: 64 plaintext blocks
	 */
	CFI_STARTPROC();

	vpbroadcastq .Lmul_5b rRIP, RM5B;
	vpbroadcastq .Lmul_ef rRIP, RMEF;

	transpose4x4_64(RA, RB, RC, RD);
	xor_w_swap_64(RA, RB, RC, RD, 6, 4);

	movl $(16 * 7), RROUNDd;

.align 16
.Loop_dec64:
	decrypt_round64(RC, RD, RA, RB, 8);
	decrypt_round64(RA, RB, RC, RD, 0);
	subl $16, RROUNDd;
	jnc .Loop_dec64;

	xor_w_64(RA, RB, RC, RD, 0);
	transpose4x4_64(RA, RB, RC, RD);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_gfni_avx512_dec_blk64,.-__twofish_gfni_avx512_dec_blk64;)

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
.globl _gcry_twofish_gfni_avx512_blk1_64
ELF(.type _gcry_twofish_gfni_avx512_blk1_64,@function;)
_gcry_twofish_gfni_avx512_blk1_64:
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
		call __twofish_gfni_avx512_enc_blk64;
		jmp .Lblk1_64_end;
	.Lblk1_64_dec:
		call __twofish_gfni_avx512_dec_blk64;

.Lblk1_64_end:
	store_output64_masked(%rsi, %r9d);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_blk1_64,.-_gcry_twofish_gfni_avx512_blk1_64;)

.align 16
.globl _gcry_twofish_gfni_avx512_ctr_enc
ELF(.type _gcry_twofish_gfni_avx512_ctr_enc,@function;)
_gcry_twofish_gfni_avx512_ctr_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv (big endian, 128bit)
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vbroadcasti64x2 .Lbswap128_mask rRIP, RT0;
	vbroadcasti64x2 .Lcounter4444_lo rRIP, RT1;
	vbroadcasti64x2 .Lcounter8888_lo rRIP, RT2;
	vbroadcasti64x2 .Lcounter16161616_lo rRIP, RT3;
	vbroadcasti64x2 .Lcounter32323232_lo rRIP, RT4;

	/* load IV and byteswap */
	vbroadcasti64x2 (%rcx), %zmm0;
	vpshufb RT0, %zmm0, %zmm0;

	/* construct IVs */
	vpaddw .Lcounter0123_lo rRIP, %zmm0, %zmm0; /* +0:+1:+2:+3 */
	vpaddw RT1, %zmm0, %zmm1;
	vpaddw RT2, %zmm0, %zmm2;
	vpaddw RT2, %zmm1, %zmm3;
	vpaddw RT3, %zmm0, %zmm4;
	vpaddw RT3, %zmm1, %zmm5;
	vpaddw RT3, %zmm2, %zmm6;
	vpaddw RT3, %zmm3, %zmm7;
	vpaddw RT4, %zmm0, %zmm8;
	vpaddw RT4, %zmm1, %zmm9;
	vpaddw RT4, %zmm2, %zmm10;
	vpaddw RT4, %zmm3, %zmm11;
	vpaddw RT4, %zmm4, %zmm12;
	vpaddw RT4, %zmm5, %zmm13;
	vpaddw RT4, %zmm6, %zmm14;
	vpaddw RT4, %zmm7, %zmm15;
	vpshufb RT0, %zmm0, %zmm0;
	vpshufb RT0, %zmm1, %zmm1;
	vpshufb RT0, %zmm2, %zmm2;
	vpshufb RT0, %zmm3, %zmm3;
	vpshufb RT0, %zmm4, %zmm4;
	vpshufb RT0, %zmm5, %zmm5;
	vpshufb RT0, %zmm6, %zmm6;
	vpshufb RT0, %zmm7, %zmm7;
	vpshufb RT0, %zmm8, %zmm8;
	vpshufb RT0, %zmm9, %zmm9;
	vpshufb RT0, %zmm10, %zmm10;
	vpshufb RT0, %zmm11, %zmm11;
	vpshufb RT0, %zmm12, %zmm12;
	vpshufb RT0, %zmm13, %zmm13;
	vpshufb RT0, %zmm14, %zmm14;
	vpshufb RT0, %zmm15, %zmm15;

	/* Update IV */
	addb $64, 15(%rcx);
	adcb $0, 14(%rcx);

	call __twofish_gfni_avx512_enc_blk64;

	xor_input64(%rdx);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ctr_enc,.-_gcry_twofish_gfni_avx512_ctr_enc;)

.align 16
.globl _gcry_twofish_gfni_avx512_cbc_dec
ELF(.type _gcry_twofish_gfni_avx512_cbc_dec,@function;)
_gcry_twofish_gfni_avx512_cbc_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	load_input64(%rdx);

	call __twofish_gfni_avx512_dec_blk64;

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
ELF(.size _gcry_twofish_gfni_avx512_cbc_dec,.-_gcry_twofish_gfni_avx512_cbc_dec;)

.align 16
.globl _gcry_twofish_gfni_avx512_cfb_dec
ELF(.type _gcry_twofish_gfni_avx512_cfb_dec,@function;)
_gcry_twofish_gfni_avx512_cfb_dec:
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

	call __twofish_gfni_avx512_enc_blk64;

	xor_input64(%rdx);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_cfb_dec,.-_gcry_twofish_gfni_avx512_cfb_dec;)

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
.globl _gcry_twofish_gfni_avx512_ocb_enc
ELF(.type _gcry_twofish_gfni_avx512_ocb_enc,@function;)
_gcry_twofish_gfni_avx512_ocb_enc:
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

	call __twofish_gfni_avx512_enc_blk64;

	xor_input64(%rsi);
	store_output64(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ocb_enc,.-_gcry_twofish_gfni_avx512_ocb_enc;)

.align 16
.globl _gcry_twofish_gfni_avx512_ocb_dec
ELF(.type _gcry_twofish_gfni_avx512_ocb_dec,@function;)
_gcry_twofish_gfni_avx512_ocb_dec:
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

	call __twofish_gfni_avx512_dec_blk64;

	xor_input64(%rsi);
	store_output64(%rsi);

	/* Checksum_i = Checksum_{i-1} xor P_i  */
	xor_fold64();
	vpxor (%r8), %xmm0, %xmm0;
	vmovdqu %xmm0, (%r8);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ocb_dec,.-_gcry_twofish_gfni_avx512_ocb_dec;)

.align 16
.globl _gcry_twofish_gfni_avx512_ocb_auth
ELF(.type _gcry_twofish_gfni_avx512_ocb_auth,@function;)
_gcry_twofish_gfni_avx512_ocb_auth:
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

	call __twofish_gfni_avx512_enc_blk64;

	xor_fold64();
	vpxor (%rcx), %xmm0, %xmm0;
	vmovdqu %xmm0, (%rcx);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ocb_auth,.-_gcry_twofish_gfni_avx512_ocb_auth;)

/**********************************************************************
  key setup
 **********************************************************************/

#define RQ0_0	%zmm24
#define RQ0_1	%zmm25
#define RQ0_2	%zmm26
#define RQ0_3	%zmm27
#define RQ1_0	%zmm28
#define RQ1_1	%zmm29
#define RQ1_2	%zmm30
#define RQ1_3	%zmm31

/* 256-entry lookup from table in four registers, result in 'x'. */
#define sk_lookup(x, t, kr, T) \
	vpmovb2m x, kr; \
	vmovdqa64 x, t; \
	vpermi2b T##_1, T##_0, x; \
	vpermi2b T##_3, T##_2, t; \
	vmovdqu8 t, x{kr};

/* zmm0..zmm3 hold 256 S-box lanes and zmm4 subkey lanes 0..63. */
#define sk_lookup5(T) \
	sk_lookup(%zmm0, %zmm5, %k1, T); \
	sk_lookup(%zmm1, %zmm6, %k2, T); \
	sk_lookup(%zmm2, %zmm7, %k1, T); \
	sk_lookup(%zmm3, %zmm8, %k2, T); \
	sk_lookup(%zmm4, %zmm9, %k1, T);

#define sk_init5(T) \
	vmovdqa64 T##_0, %zmm0; \
	vmovdqa64 T##_1, %zmm1; \
	vmovdqa64 T##_2, %zmm2; \
	vmovdqa64 T##_3, %zmm3; \
	vmovdqa64 T##_0, %zmm4;

/* XOR S-vector byte 'sn' and key bytes 'kn', replicated words in 's0'. */
#define sk_xor5(sn, kn) \
	vpxord (s0 + 4 * (sn))(CTX){1to16}, %zmm0, %zmm0; \
	vpxord (s0 + 4 * (sn))(CTX){1to16}, %zmm1, %zmm1; \
	vpxord (s0 + 4 * (sn))(CTX){1to16}, %zmm2, %zmm2; \
	vpxord (s0 + 4 * (sn))(CTX){1to16}, %zmm3, %zmm3; \
	vpxord (s0 + 64 + 4 * (kn))(CTX){1to16}, %zmm4, %zmm4;

#define sk_store5(b, y) \
	vmovdqu64 %zmm0, (qs + (b) * 256 + 0 * 64)(CTX); \
	vmovdqu64 %zmm1, (qs + (b) * 256 + 1 * 64)(CTX); \
	vmovdqu64 %zmm2, (qs + (b) * 256 + 2 * 64)(CTX); \
	vmovdqu64 %zmm3, (qs + (b) * 256 + 3 * 64)(CTX); \
	vmovdqa64 %zmm4, y;

/* Byte 'b' of h(), first q-permutation 'qf' given by table itself. */
#define sk_slice128(b, y, qf, qa, qb) \
	sk_init5(qf); \
	sk_xor5(0 * 4 + (b), 1 * 4 + (b)); \
	sk_lookup5(qa); \
	sk_xor5(1 * 4 + (b), 0 * 4 + (b)); \
	sk_lookup5(qb); \
	sk_store5(b, y);

#define sk_slice256(b, y, qf, qa, qb, qc, qd) \
	sk_init5(qf); \
	sk_xor5(0 * 4 + (b), 3 * 4 + (b)); \
	sk_lookup5(qa); \
	sk_xor5(1 * 4 + (b), 2 * 4 + (b)); \
	sk_lookup5(qb); \
	sk_xor5(2 * 4 + (b), 1 * 4 + (b)); \
	sk_lookup5(qc); \
	sk_xor5(3 * 4 + (b), 0 * 4 + (b)); \
	sk_lookup5(qd); \
	sk_store5(b, y);

/* Subkey pairs: rotate odd words by 8, PHT, rotate odd words by 9. */
#define sk_pht(x, t) \
	vprold $8, x, x{%k1}; \
	vpsrlq $32, x, t; \
	vpaddd t, x, x; \
	vpsllq $32, x, t; \
	vpaddd t, x, x; \
	vprold $9, x, x{%k1};

/* Sixteen words of MDS-folded S-box. */
#define sk_mds_out(o, x, idx, col, t) \
	vpermb x, idx, t; \
	vgf2p8mulb col, t, t; \
	vgf2p8affineqb $0, %zmm21, t, t; \
	vmovdqu64 t, (o)(CTX);

#define sk_mds_out4(b, n, x) \
	sk_mds_out(s0 + (b) * 1024 + ((n) * 4 + 0) * 64, x, %zmm16, %zmm22, %zmm4); \
	sk_mds_out(s0 + (b) * 1024 + ((n) * 4 + 1) * 64, x, %zmm17, %zmm22, %zmm5); \
	sk_mds_out(s0 + (b) * 1024 + ((n) * 4 + 2) * 64, x, %zmm18, %zmm22, %zmm6); \
	sk_mds_out(s0 + (b) * 1024 + ((n) * 4 + 3) * 64, x, %zmm19, %zmm22, %zmm7);

#define sk_mds_col(b, col) \
	vpbroadcastd col rRIP, %zmm22; \
	vmovdqu64 (qs + (b) * 256 + 0 * 64)(CTX), %zmm0; \
	vmovdqu64 (qs + (b) * 256 + 1 * 64)(CTX), %zmm1; \
	vmovdqu64 (qs + (b) * 256 + 2 * 64)(CTX), %zmm2; \
	vmovdqu64 (qs + (b) * 256 + 3 * 64)(CTX), %zmm3; \
	vgf2p8affineqb $0, %zmm20, %zmm0, %zmm0; \
	vgf2p8affineqb $0, %zmm20, %zmm1, %zmm1; \
	vgf2p8affineqb $0, %zmm20, %zmm2, %zmm2; \
	vgf2p8affineqb $0, %zmm20, %zmm3, %zmm3; \
	sk_mds_out4(b, 0, %zmm0); \
	sk_mds_out4(b, 1, %zmm1); \
	sk_mds_out4(b, 2, %zmm2); \
	sk_mds_out4(b, 3, %zmm3);

.align 16
.globl _gcry_twofish_gfni_avx512_setkey
ELF(.type _gcry_twofish_gfni_avx512_setkey,@function;)
_gcry_twofish_gfni_avx512_setkey:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: key
	 *	%edx: keylen (16 or 32)
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	cmpl $32, %edx;
	je .Lsetkey_load256;
	vmovdqu (%rsi), %xmm0;
	jmp .Lsetkey_loaded;
.Lsetkey_load256:
	vmovdqu (%rsi), %ymm0;
.Lsetkey_loaded:

	/* S-vector with RS matrix. */
	vpbroadcastq .Lsk_phi_14d rRIP, %zmm20;
	vpbroadcastq .Lsk_phinv_14d rRIP, %zmm21;
	vgf2p8affineqb $0, %zmm20, %zmm0, %zmm1;
	vmovdqa64 .Lsk_rs_idx0 rRIP, %zmm2;
	vmovdqa64 .Lsk_rs_idx1 rRIP, %zmm3;
	vpermb %zmm1, %zmm2, %zmm2;
	vpermb %zmm1, %zmm3, %zmm3;
	vgf2p8mulb .Lsk_rs_mul0 rRIP, %zmm2, %zmm2;
	vgf2p8mulb .Lsk_rs_mul1 rRIP, %zmm3, %zmm3;
	vpxorq %zmm3, %zmm2, %zmm2;
	vextracti64x4 $1, %zmm2, %ymm3;
	vpxor %ymm3, %ymm2, %ymm2;
	vextracti128 $1, %ymm2, %xmm3;
	vpxor %xmm3, %xmm2, %xmm2;
	vgf2p8affineqb $0, %xmm21, %xmm2, %xmm2;

	/* XOR inputs for sk_xor5, overwritten later by S-box tables. */
	vmovdqa64 .Lsk_bcast_idx rRIP, %zmm16;
	vmovdqa64 .Lsk_key_idx rRIP, %zmm3;
	vpermb %zmm2, %zmm16, %zmm2;
	vpermb %zmm0, %zmm3, %zmm3;
	vmovdqu64 %zmm2, (s0 + 0 * 64)(CTX);
	vmovdqu64 %zmm3, (s0 + 1 * 64)(CTX);

	vmovdqa64 (.Lsk_q0 + 0 * 64) rRIP, RQ0_0;
	vmovdqa64 (.Lsk_q0 + 1 * 64) rRIP, RQ0_1;
	vmovdqa64 (.Lsk_q0 + 2 * 64) rRIP, RQ0_2;
	vmovdqa64 (.Lsk_q0 + 3 * 64) rRIP, RQ0_3;
	vmovdqa64 (.Lsk_q1 + 0 * 64) rRIP, RQ1_0;
	vmovdqa64 (.Lsk_q1 + 1 * 64) rRIP, RQ1_1;
	vmovdqa64 (.Lsk_q1 + 2 * 64) rRIP, RQ1_2;
	vmovdqa64 (.Lsk_q1 + 3 * 64) rRIP, RQ1_3;

	cmpl $32, %edx;
	je .Lsetkey_slices256;
	sk_slice128(0, %zmm10, RQ0, RQ0, RQ1);
	sk_slice128(1, %zmm11, RQ1, RQ0, RQ0);
	sk_slice128(2, %zmm12, RQ0, RQ1, RQ1);
	sk_slice128(3, %zmm13, RQ1, RQ1, RQ0);
	jmp .Lsetkey_subkeys;
.Lsetkey_slices256:
	sk_slice256(0, %zmm10, RQ1, RQ1, RQ0, RQ0, RQ1);
	sk_slice256(1, %zmm11, RQ0, RQ1, RQ1, RQ0, RQ0);
	sk_slice256(2, %zmm12, RQ0, RQ0, RQ0, RQ1, RQ1);
	sk_slice256(3, %zmm13, RQ1, RQ0, RQ1, RQ1, RQ0);
.Lsetkey_subkeys:

	/* Subkeys, 'A' in even and 'B' in odd lanes 0..39. */
	vpbroadcastq .Lmul_5b rRIP, RM5B;
	vpbroadcastq .Lmul_ef rRIP, RMEF;
	mds_slices(%zmm10, %zmm11, %zmm12, %zmm13, %zmm0, %zmm1, %zmm2, %zmm3);
	vshufi64x2 $0x44, %zmm1, %zmm0, %zmm4;
	vshufi64x2 $0x44, %zmm3, %zmm2, %zmm5;
	vshufi64x2 $0xee, %zmm1, %zmm0, %zmm6;
	vshufi64x2 $0xee, %zmm3, %zmm2, %zmm7;
	vmovdqa64 .Ltout_0 rRIP, %zmm0;
	vmovdqa64 .Ltout_1 rRIP, %zmm1;
	vmovdqa64 .Ltout_0 rRIP, %zmm2;
	vpermi2b %zmm5, %zmm4, %zmm0;
	vpermi2b %zmm5, %zmm4, %zmm1;
	vpermi2b %zmm7, %zmm6, %zmm2;
	movl $0xaaaa, %eax;
	kmovw %eax, %k1;
	sk_pht(%zmm0, %zmm4);
	sk_pht(%zmm1, %zmm5);
	sk_pht(%zmm2, %zmm6);
	vmovdqu64 %zmm0, (w + 0 * 64)(CTX);
	vmovdqu64 %zmm1, (w + 1 * 64)(CTX);
	vmovdqu %ymm2, (w + 2 * 64)(CTX);

	/* MDS-folded S-boxes. */
	vpbroadcastq .Lsk_phi_169 rRIP, %zmm20;
	vpbroadcastq .Lsk_phinv_169 rRIP, %zmm21;
	vpbroadcastd .Lsk_add16 rRIP, %zmm22;
	vpaddb %zmm22, %zmm16, %zmm17;
	vpaddb %zmm22, %zmm17, %zmm18;
	vpaddb %zmm22, %zmm18, %zmm19;
	sk_mds_col(0, .Lsk_mds_col0);
	sk_mds_col(1, .Lsk_mds_col1);
	sk_mds_col(2, .Lsk_mds_col2);
	sk_mds_col(3, .Lsk_mds_col3);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_setkey,.-_gcry_twofish_gfni_avx512_setkey;)

SECTION_RODATA

.align 64
ELF(.type _gcry_twofish_gfni_avx512_consts,@object)
_gcry_twofish_gfni_avx512_consts:

/* Byte-slice index for vpermi2b: four 16-byte chunks of byte 'b0' of the
 * first source, 'b0' of second source, 'b1' of first source and 'b1' of
 * second source. */
.Ltin_a01:
	.byte 0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60
	.byte 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124
	.byte 1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61
	.byte 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125
.Ltin_a23:
	.byte 2, 6, 10, 14, 18, 22, 26, 30, 34, 38, 42, 46, 50, 54, 58, 62
	.byte 66, 70, 74, 78, 82, 86, 90, 94, 98, 102, 106, 110, 114, 118, 122, 126
	.byte 3, 7, 11, 15, 19, 23, 27, 31, 35, 39, 43, 47, 51, 55, 59, 63
	.byte 67, 71, 75, 79, 83, 87, 91, 95, 99, 103, 107, 111, 115, 119, 123, 127
.Ltin_b30:
	.byte 3, 7, 11, 15, 19, 23, 27, 31, 35, 39, 43, 47, 51, 55, 59, 63
	.byte 67, 71, 75, 79, 83, 87, 91, 95, 99, 103, 107, 111, 115, 119, 123, 127
	.byte 0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60
	.byte 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124
.Ltin_b12:
	.byte 1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61
	.byte 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125
	.byte 2, 6, 10, 14, 18, 22, 26, 30, 34, 38, 42, 46, 50, 54, 58, 62
	.byte 66, 70, 74, 78, 82, 86, 90, 94, 98, 102, 106, 110, 114, 118, 122, 126

/* Inverse of byte-slicing, for first (tout_0) and second (tout_1) 16
 * words. */
.Ltout_0:
	.byte 0, 32, 64, 96, 1, 33, 65, 97, 2, 34, 66, 98, 3, 35, 67, 99
	.byte 4, 36, 68, 100, 5, 37, 69, 101, 6, 38, 70, 102, 7, 39, 71, 103
	.byte 8, 40, 72, 104, 9, 41, 73, 105, 10, 42, 74, 106, 11, 43, 75, 107
	.byte 12, 44, 76, 108, 13, 45, 77, 109, 14, 46, 78, 110, 15, 47, 79, 111
.Ltout_1:
	.byte 16, 48, 80, 112, 17, 49, 81, 113, 18, 50, 82, 114, 19, 51, 83, 115
	.byte 20, 52, 84, 116, 21, 53, 85, 117, 22, 54, 86, 118, 23, 55, 87, 119
	.byte 24, 56, 88, 120, 25, 57, 89, 121, 26, 58, 90, 122, 27, 59, 91, 123
	.byte 28, 60, 92, 124, 29, 61, 93, 125, 30, 62, 94, 126, 31, 63, 95, 127

/* Byte-replicating index of sixteen words. */
.Lsk_bcast_idx:
	.byte 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3
	.byte 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7
	.byte 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11
	.byte 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15

/* Key bytes of even and odd subkey lanes for each key layer and slice. */
.Lsk_key_idx:
	.byte 0, 4, 0, 4, 1, 5, 1, 5, 2, 6, 2, 6, 3, 7, 3, 7
	.byte 8, 12, 8, 12, 9, 13, 9, 13, 10, 14, 10, 14, 11, 15, 11, 15
	.byte 16, 20, 16, 20, 17, 21, 17, 21, 18, 22, 18, 22, 19, 23, 19, 23
	.byte 24, 28, 24, 28, 25, 29, 25, 29, 26, 30, 26, 30, 27, 31, 27, 31

/* RS matrix: key byte and RS coefficient for each 'column * 16 + S-vector
 * byte', columns 0..3 and 4..7. */
.Lsk_rs_idx0:
	.byte 0, 0, 0, 0, 8, 8, 8, 8, 16, 16, 16, 16, 24, 24, 24, 24
	.byte 1, 1, 1, 1, 9, 9, 9, 9, 17, 17, 17, 17, 25, 25, 25, 25
	.byte 2, 2, 2, 2, 10, 10, 10, 10, 18, 18, 18, 18, 26, 26, 26, 26
	.byte 3, 3, 3, 3, 11, 11, 11, 11, 19, 19, 19, 19, 27, 27, 27, 27
.Lsk_rs_idx1:
	.byte 4, 4, 4, 4, 12, 12, 12, 12, 20, 20, 20, 20, 28, 28, 28, 28
	.byte 5, 5, 5, 5, 13, 13, 13, 13, 21, 21, 21, 21, 29, 29, 29, 29
	.byte 6, 6, 6, 6, 14, 14, 14, 14, 22, 22, 22, 22, 30, 30, 30, 30
	.byte 7, 7, 7, 7, 15, 15, 15, 15, 23, 23, 23, 23, 31, 31, 31, 31
.Lsk_rs_mul0:
	.byte 0x01, 0xb3, 0x46, 0xb3, 0x01, 0xb3, 0x46, 0xb3, 0x01, 0xb3, 0x46, 0xb3, 0x01, 0xb3, 0x46, 0xb3
	.byte 0xb3, 0xe9, 0x0d, 0xae, 0xb3, 0xe9, 0x0d, 0xae, 0xb3, 0xe9, 0x0d, 0xae, 0xb3, 0xe9, 0x0d, 0xae
	.byte 0xae, 0x38, 0x18, 0x86, 0xae, 0x38, 0x18, 0x86, 0xae, 0x38, 0x18, 0x86, 0xae, 0x38, 0x18, 0x86
	.byte 0x86, 0x5b, 0xd7, 0xed, 0x86, 0x5b, 0xd7, 0xed, 0x86, 0x5b, 0xd7, 0xed, 0x86, 0x5b, 0xd7, 0xed
.Lsk_rs_mul1:
	.byte 0xed, 0xfa, 0x50, 0xab, 0xed, 0xfa, 0x50, 0xab, 0xed, 0xfa, 0x50, 0xab, 0xed, 0xfa, 0x50, 0xab
	.byte 0xab, 0x2f, 0x4e, 0x92, 0xab, 0x2f, 0x4e, 0x92, 0xab, 0x2f, 0x4e, 0x92, 0xab, 0x2f, 0x4e, 0x92
	.byte 0x92, 0x61, 0xcf, 0x84, 0x92, 0x61, 0xcf, 0x84, 0x92, 0x61, 0xcf, 0x84, 0x92, 0x61, 0xcf, 0x84
	.byte 0x84, 0x1a, 0x02, 0x47, 0x84, 0x1a, 0x02, 0x47, 0x84, 0x1a, 0x02, 0x47, 0x84, 0x1a, 0x02, 0x47

.Lsk_q0:
	.byte 0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76, 0x9a, 0x92, 0x80, 0x78, 0xe4, 0xdd, 0xd1, 0x38
	.byte 0x0d, 0xc6, 0x35, 0x98, 0x18, 0xf7, 0xec, 0x6c, 0x43, 0x75, 0x37, 0x26, 0xfa, 0x13, 0x94, 0x48
	.byte 0xf2, 0xd0, 0x8b, 0x30, 0x84, 0x54, 0xdf, 0x23, 0x19, 0x5b, 0x3d, 0x59, 0xf3, 0xae, 0xa2, 0x82
	.byte 0x63, 0x01, 0x83, 0x2e, 0xd9, 0x51, 0x9b, 0x7c, 0xa6, 0xeb, 0xa5, 0xbe, 0x16, 0x0c, 0xe3, 0x61
	.byte 0xc0, 0x8c, 0x3a, 0xf5, 0x73, 0x2c, 0x25, 0x0b, 0xbb, 0x4e, 0x89, 0x6b, 0x53, 0x6a, 0xb4, 0xf1
	.byte 0xe1, 0xe6, 0xbd, 0x45, 0xe2, 0xf4, 0xb6, 0x66, 0xcc, 0x95, 0x03, 0x56, 0xd4, 0x1c, 0x1e, 0xd7
	.byte 0xfb, 0xc3, 0x8e, 0xb5, 0xe9, 0xcf, 0xbf, 0xba, 0xea, 0x77, 0x39, 0xaf, 0x33, 0xc9, 0x62, 0x71
	.byte 0x81, 0x79, 0x09, 0xad, 0x24, 0xcd, 0xf9, 0xd8, 0xe5, 0xc5, 0xb9, 0x4d, 0x44, 0x08, 0x86, 0xe7
	.byte 0xa1, 0x1d, 0xaa, 0xed, 0x06, 0x70, 0xb2, 0xd2, 0x41, 0x7b, 0xa0, 0x11, 0x31, 0xc2, 0x27, 0x90
	.byte 0x20, 0xf6, 0x60, 0xff, 0x96, 0x5c, 0xb1, 0xab, 0x9e, 0x9c, 0x52, 0x1b, 0x5f, 0x93, 0x0a, 0xef
	.byte 0x91, 0x85, 0x49, 0xee, 0x2d, 0x4f, 0x8f, 0x3b, 0x47, 0x87, 0x6d, 0x46, 0xd6, 0x3e, 0x69, 0x64
	.byte 0x2a, 0xce, 0xcb, 0x2f, 0xfc, 0x97, 0x05, 0x7a, 0xac, 0x7f, 0xd5, 0x1a, 0x4b, 0x0e, 0xa7, 0x5a
	.byte 0x28, 0x14, 0x3f, 0x29, 0x88, 0x3c, 0x4c, 0x02, 0xb8, 0xda, 0xb0, 0x17, 0x55, 0x1f, 0x8a, 0x7d
	.byte 0x57, 0xc7, 0x8d, 0x74, 0xb7, 0xc4, 0x9f, 0x72, 0x7e, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34
	.byte 0x6e, 0x50, 0xde, 0x68, 0x65, 0xbc, 0xdb, 0xf8, 0xc8, 0xa8, 0x2b, 0x40, 0xdc, 0xfe, 0x32, 0xa4
	.byte 0xca, 0x10, 0x21, 0xf0, 0xd3, 0x5d, 0x0f, 0x00, 0x6f, 0x9d, 0x36, 0x42, 0x4a, 0x5e, 0xc1, 0xe0

.Lsk_q1:
	.byte 0x75, 0xf3, 0xc6, 0xf4, 0xdb, 0x7b, 0xfb, 0xc8, 0x4a, 0xd3, 0xe6, 0x6b, 0x45, 0x7d, 0xe8, 0x4b
	.byte 0xd6, 0x32, 0xd8, 0xfd, 0x37, 0x71, 0xf1, 0xe1, 0x30, 0x0f, 0xf8, 0x1b, 0x87, 0xfa, 0x06, 0x3f
	.byte 0x5e, 0xba, 0xae, 0x5b, 0x8a, 0x00, 0xbc, 0x9d, 0x6d, 0xc1, 0xb1, 0x0e, 0x80, 0x5d, 0xd2, 0xd5
	.byte 0xa0, 0x84, 0x07, 0x14, 0xb5, 0x90, 0x2c, 0xa3, 0xb2, 0x73, 0x4c, 0x54, 0x92, 0x74, 0x36, 0x51
	.byte 0x38, 0xb0, 0xbd, 0x5a, 0xfc, 0x60, 0x62, 0x96, 0x6c, 0x42, 0xf7, 0x10, 0x7c, 0x28, 0x27, 0x8c
	.byte 0x13, 0x95, 0x9c, 0xc7, 0x24, 0x46, 0x3b, 0x70, 0xca, 0xe3, 0x85, 0xcb, 0x11, 0xd0, 0x93, 0xb8
	.byte 0xa6, 0x83, 0x20, 0xff, 0x9f, 0x77, 0xc3, 0xcc, 0x03, 0x6f, 0x08, 0xbf, 0x40, 0xe7, 0x2b, 0xe2
	.byte 0x79, 0x0c, 0xaa, 0x82, 0x41, 0x3a, 0xea, 0xb9, 0xe4, 0x9a, 0xa4, 0x97, 0x7e, 0xda, 0x7a, 0x17
	.byte 0x66, 0x94, 0xa1, 0x1d, 0x3d, 0xf0, 0xde, 0xb3, 0x0b, 0x72, 0xa7, 0x1c, 0xef, 0xd1, 0x53, 0x3e
	.byte 0x8f, 0x33, 0x26, 0x5f, 0xec, 0x76, 0x2a, 0x49, 0x81, 0x88, 0xee, 0x21, 0xc4, 0x1a, 0xeb, 0xd9
	.byte 0xc5, 0x39, 0x99, 0xcd, 0xad, 0x31, 0x8b, 0x01, 0x18, 0x23, 0xdd, 0x1f, 0x4e, 0x2d, 0xf9, 0x48
	.byte 0x4f, 0xf2, 0x65, 0x8e, 0x78, 0x5c, 0x58, 0x19, 0x8d, 0xe5, 0x98, 0x57, 0x67, 0x7f, 0x05, 0x64
	.byte 0xaf, 0x63, 0xb6, 0xfe, 0xf5, 0xb7, 0x3c, 0xa5, 0xce, 0xe9, 0x68, 0x44, 0xe0, 0x4d, 0x43, 0x69
	.byte 0x29, 0x2e, 0xac, 0x15, 0x59, 0xa8, 0x0a, 0x9e, 0x6e, 0x47, 0xdf, 0x34, 0x35, 0x6a, 0xcf, 0xdc
	.byte 0x22, 0xc9, 0xc0, 0x9b, 0x89, 0xd4, 0xed, 0xab, 0x12, 0xa2, 0x0d, 0x52, 0xbb, 0x02, 0x2f, 0xa9
	.byte 0xd7, 0x61, 0x1e, 0xb4, 0x50, 0x04, 0xf6, 0xc2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xbe, 0x91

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

/* GF2P8AFFINEQB matrices for multiplication by constant in GF(2^8) with
 * Twofish MDS polynomial x^8 + x^6 + x^5 + x^3 + 1. */
.Lmul_5b:
	.quad 0x050b162953a24182
.Lmul_ef:
	.quad 0x070f1f3972e3c183

/* GF2P8AFFINEQB matrices of isomorphisms between GF(2^8) of RS
 * (x^8 + x^6 + x^3 + x^2 + 1) or MDS (x^8 + x^6 + x^5 + x^3 + 1) and of
 * GF2P8MULB (x^8 + x^4 + x^3 + x + 1). */
.Lsk_phi_14d:
	.quad 0x0dae86dcbcfca25c
.Lsk_phinv_14d:
	.quad 0x43e06c2ef2283088
.Lsk_phi_169:
	.quad 0xcdd61cd46ec09888
.Lsk_phinv_169:
	.quad 0xe50ae82cc0528cac

/* MDS columns in field of GF2P8MULB. */
.Lsk_mds_col0:
	.long 0x1919b301
.Lsk_mds_col1:
	.long 0x01b31919
.Lsk_mds_col2:
	.long 0x190119b3
.Lsk_mds_col3:
	.long 0xb31901b3

.Lsk_add16:
	.long 0x10101010

ELF(.size _gcry_twofish_gfni_avx512_consts,.-_gcry_twofish_gfni_avx512_consts)

#endif /*defined(USE_TWOFISH) && defined(ENABLE_GFNI_SUPPORT) && ...*/
#endif /*__x86_64*/
