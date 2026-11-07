/* twofish-gfni-avx512-amd64.S  -  GFNI/AVX512 assembly implementation of
 *                                 Twofish cipher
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

#ifdef __x86_64
#include <config.h>
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
    defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && defined(USE_TWOFISH) && \
    defined(ENABLE_AVX512_SUPPORT) && defined(ENABLE_GFNI_SUPPORT)

#include "asm-common-amd64.h"

.text

/* structure of TWOFISH_context: */
#define s0	0
#define s1	((s0) + 4 * 256)
#define s2	((s1) + 4 * 256)
#define s3	((s2) + 4 * 256)
#define w	((s3) + 4 * 256)
#define k	((w) + 4 * 8)
#define gs	((k) + 4 * 32)

/* register macros */
#define CTX	%rdi

#define RROUND  %r10
#define RROUNDd %r10d

#define RA0y	%ymm8
#define RB0y	%ymm9
#define RC0y	%ymm10
#define RD0y	%ymm11
#define RA1y	%ymm12
#define RB1y	%ymm13
#define RC1y	%ymm14
#define RD1y	%ymm15

#define RA0z	%zmm8
#define RB0z	%zmm9
#define RC0z	%zmm10
#define RD0z	%zmm11
#define RA1z	%zmm12
#define RB1z	%zmm13
#define RC1z	%zmm14
#define RD1z	%zmm15

/* temp regs */
#define RX0x	%xmm0
#define RY0x	%xmm1
#define RX1x	%xmm2
#define RY1x	%xmm3
#define RT0x	%xmm4
#define RT1x	%xmm5
#define RT2x	%xmm6
#define RT3x	%xmm7

#define RX0y	%ymm0
#define RY0y	%ymm1
#define RX1y	%ymm2
#define RY1y	%ymm3
#define RT0y	%ymm4
#define RT1y	%ymm5
#define RT2y	%ymm6
#define RT3y	%ymm7

#define RX0z	%zmm0
#define RY0z	%zmm1
#define RX1z	%zmm2
#define RY1z	%zmm3
#define RT0z	%zmm4
#define RT1z	%zmm5
#define RT2z	%zmm6
#define RT3z	%zmm7

#define RTMP0x	RX0x
#define RTMP1x	RT0x
#define RTMP2x	RT1x
#define RTMP3x	RT2x
#define RTMP4x	RX1x

#define RTMP0y	RX0y
#define RTMP1y	RT0y
#define RTMP2y	RT1y
#define RTMP3y	RT2y
#define RTMP4y	RX1y

#define RTMP0z	RX0z
#define RTMP1z	RT0z
#define RTMP2z	RT1z
#define RTMP3z	RT2z
#define RTMP4z	RX1z

#define PTR_CONST %rax
#define CONST(label) (label - _gcry_twofish_gfni_avx512_consts)(PTR_CONST)

/* helper macros */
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
	vzeroall; \
	clear_zmm16_zmm31()

/**********************************************************************
  GFNI/AVX512 Twofish
 **********************************************************************/

/* vpermi2b lookup constant registers */
#define G_S0_HI0 %zmm16
#define G_S0_HI1 %zmm17
#define G_S0_LO0 %zmm18
#define G_S0_LO1 %zmm19
#define G_S1_HI0 %zmm20
#define G_S1_HI1 %zmm21
#define G_S1_LO0 %zmm22
#define G_S1_LO1 %zmm23
#define G_S2_HI0 %zmm24
#define G_S2_HI1 %zmm25
#define G_S2_LO0 %zmm26
#define G_S2_LO1 %zmm27
#define G_S3_HI0 %zmm28
#define G_S3_HI1 %zmm29
#define G_S3_LO0 %zmm30
#define G_S3_LO1 %zmm31

/* entries i*64..i*64+63 of S-box byte selected by RT1z from 32-bit table */
#define extract_g_lookup64(stable, out, i) \
	vmovdqu64 ((stable) + (i) * 256)(CTX), out; \
	vpermt2b ((stable) + (i) * 256 + 64)(CTX), RT1z, out; \
	vmovdqu64 ((stable) + (i) * 256 + 128)(CTX), RT0z; \
	vpermt2b ((stable) + (i) * 256 + 192)(CTX), RT1z, RT0z; \
	vinserti64x4 $1, RT0y, out, out;

#define extract_g_lookup(stable, sbox) \
	extract_g_lookup64(stable, sbox ## _LO0, 0); \
	extract_g_lookup64(stable, sbox ## _LO1, 1); \
	extract_g_lookup64(stable, sbox ## _HI0, 2); \
	extract_g_lookup64(stable, sbox ## _HI1, 3);

/* load vpermi2b lookup constants from 4KiB lookup tables */
#define extract_g_lookups() \
	vpcmpeqd RT2y, RT2y, RT2y; \
	vmovdqa .Lg_s_extract_idx rRIP, RT1y; \
	extract_g_lookup(s0, G_S0); /* byte 0 */ \
	vpsubb RT2y, RT1y, RT1y; \
	extract_g_lookup(s3, G_S3); /* byte 1 */ \
	vpsubb RT2y, RT1y, RT1y; \
	extract_g_lookup(s2, G_S2); /* byte 2 */ \
	vpsubb RT2y, RT1y, RT1y; \
	extract_g_lookup(s1, G_S1); /* byte 3 */

#define store_g_lookups() \
	vmovdqu64 G_S0_HI0, 0 * 64 + gs(CTX); \
	vmovdqu64 G_S0_HI1, 1 * 64 + gs(CTX); \
	vmovdqu64 G_S0_LO0, 2 * 64 + gs(CTX); \
	vmovdqu64 G_S0_LO1, 3 * 64 + gs(CTX); \
	vmovdqu64 G_S1_HI0, 4 * 64 + gs(CTX); \
	vmovdqu64 G_S1_HI1, 5 * 64 + gs(CTX); \
	vmovdqu64 G_S1_LO0, 6 * 64 + gs(CTX); \
	vmovdqu64 G_S1_LO1, 7 * 64 + gs(CTX); \
	vmovdqu64 G_S2_HI0, 8 * 64 + gs(CTX); \
	vmovdqu64 G_S2_HI1, 9 * 64 + gs(CTX); \
	vmovdqu64 G_S2_LO0, 10 * 64 + gs(CTX); \
	vmovdqu64 G_S2_LO1, 11 * 64 + gs(CTX); \
	vmovdqu64 G_S3_HI0, 12 * 64 + gs(CTX); \
	vmovdqu64 G_S3_HI1, 13 * 64 + gs(CTX); \
	vmovdqu64 G_S3_LO0, 14 * 64 + gs(CTX); \
	vmovdqu64 G_S3_LO1, 15 * 64 + gs(CTX);

#define load_g_lookups() \
	vmovdqu64 0 * 64 + gs(CTX), G_S0_HI0; \
	vmovdqu64 1 * 64 + gs(CTX), G_S0_HI1; \
	vmovdqu64 2 * 64 + gs(CTX), G_S0_LO0; \
	vmovdqu64 3 * 64 + gs(CTX), G_S0_LO1; \
	vmovdqu64 4 * 64 + gs(CTX), G_S1_HI0; \
	vmovdqu64 5 * 64 + gs(CTX), G_S1_HI1; \
	vmovdqu64 6 * 64 + gs(CTX), G_S1_LO0; \
	vmovdqu64 7 * 64 + gs(CTX), G_S1_LO1; \
	vmovdqu64 8 * 64 + gs(CTX), G_S2_HI0; \
	vmovdqu64 9 * 64 + gs(CTX), G_S2_HI1; \
	vmovdqu64 10 * 64 + gs(CTX), G_S2_LO0; \
	vmovdqu64 11 * 64 + gs(CTX), G_S2_LO1; \
	vmovdqu64 12 * 64 + gs(CTX), G_S3_HI0; \
	vmovdqu64 13 * 64 + gs(CTX), G_S3_HI1; \
	vmovdqu64 14 * 64 + gs(CTX), G_S3_LO0; \
	vmovdqu64 15 * 64 + gs(CTX), G_S3_LO1;

/* y0 = x0 ^ EF*x1 ^ 5B*(x2 ^ x3)
   y1 = x3 ^ 5B*x0 ^ EF*(x1 ^ x2)
   y2 = x2 ^ 5B*x1 ^ EF*(x0 ^ x3)
   y3 = x1 ^ 5B*x3 ^ EF*(x0 ^ x2)
   out: y0..y3 in t0, t1, x2, t2; x0, x3 clobbered */
#define g_mds(x0, x1, x2, x3, t0, t1, t2, bm_bcast) \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_ef){bm_bcast}, x1, t1; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_5b){bm_bcast}, x0, t2; \
	vpxord x3, x2, t0; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_5b){bm_bcast}, t0, t0; \
	vpternlogd $0x96, x0, t1, t0; \
	vpxord x2, x1, t1; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_ef){bm_bcast}, t1, t1; \
	vpternlogd $0x96, x3, t2, t1; \
	vpxord x2, x0, t2; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_ef){bm_bcast}, t2, t2; \
	vpxord x3, x0, x0; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_ef){bm_bcast}, x0, x0; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_5b){bm_bcast}, x3, x3; \
	vpternlogd $0x96, x1, x3, t2; \
	vgf2p8affineqb $0, CONST(.Lg_mds_mul_5b){bm_bcast}, x1, x3; \
	vpternlogd $0x96, x0, x3, x2;

/**********************************************************************
  16-way GFNI/AVX512/YMM Twofish
 **********************************************************************/

#define init_round_constants() \
	leaq _gcry_twofish_gfni_avx512_consts rRIP, PTR_CONST; \
	load_g_lookups()

/* words a0, a1, rol8(b0), rol8(b1) -> byte slices x0, x1, y0, y1;
   a and b preserved */
#define in_byte_transpose_4x4_16(a, b, x, y) \
	vbroadcasti128 CONST(.Lg_s_mds_shuf), RT0y; \
	vbroadcasti128 CONST(.Lg_s_mds_shuf_rol8), RT1y; \
	vpshufb RT0y, a ## 0y, x ## 0y; \
	vpshufb RT0y, a ## 1y, x ## 1y; \
	vpshufb RT1y, b ## 0y, y ## 0y; \
	vpshufb RT1y, b ## 1y, y ## 1y; \
	transpose_4x4(x ## 0y, x ## 1y, y ## 0y, y ## 1y, RT0y, RT1y);

/* byte slices i0..i3 -> words x0, x1, y0, y1; i clobbered, t0/t1 temps;
   output k may alias only input k */
#define out_byte_transpose_4x4_16(i0, i1, i2, i3, t0, t1, x, y) \
	transpose_4x4(i0, i1, i2, i3, t0, t1); \
	vbroadcasti128 CONST(.Lg_s_mds_shuf), y ## 1y; \
	vpshufb y ## 1y, i0, x ## 0y; \
	vpshufb y ## 1y, i1, x ## 1y; \
	vpshufb y ## 1y, i2, y ## 0y; \
	vpshufb y ## 1y, i3, y ## 1y;

#define g_s_pblendvb_16(in_out, in_out_z, sbox) \
	vmovdqa in_out, RT0y; \
	vmovdqa in_out, RT1y; \
	vpermi2b sbox ## _HI1, sbox ## _HI0, RT0z; \
	vpermi2b sbox ## _LO1, sbox ## _LO0, in_out_z; \
	vpblendvb RT1y, RT0y, in_out, in_out;

#define g_s_evex_16(in_out, in_out_z, sbox) \
	vpbroadcastd CONST(.Lneg_one), RT2y; \
	vmovdqa in_out, RT0y; \
	vpshufb in_out, RT2y, RT1y; \
	vpermi2b sbox ## _HI1, sbox ## _HI0, RT0z; \
	vpermi2b sbox ## _LO1, sbox ## _LO0, in_out_z; \
	vpternlogd $0xe2, RT0y, RT1y, in_out;

#define g_s_gfni_16(in_out, in_out_z, sbox) \
	vmovdqa in_out, RT0y; \
	vgf2p8affineqb $0, CONST(.Lg_s_bit7_bcast){1to4}, in_out, RT1y; \
	vpermi2b sbox ## _HI1, sbox ## _HI0, RT0z; \
	vpermi2b sbox ## _LO1, sbox ## _LO0, in_out_z; \
	vpternlogd $0xb8, RT0y, RT1y, in_out;

#define g_s_16(in_out, in_out_z, sbox) \
	g_s_pblendvb_16(in_out, in_out_z, sbox)

#define g_s_mds_16(a, b, x, y) \
	in_byte_transpose_4x4_16(a, b, x, y); \
	g_s_16(x ## 1y, x ## 1z, G_S1); \
	g_s_16(x ## 0y, x ## 0z, G_S0); \
	g_s_16(y ## 1y, y ## 1z, G_S3); \
	g_s_16(y ## 0y, y ## 0z, G_S2); \
	g_mds(x ## 0y, x ## 1y, y ## 0y, y ## 1y, RT0y, RT1y, RT2y, 1to4); \
	out_byte_transpose_4x4_16(RT0y, RT1y, y ## 0y, RT2y, x ## 1y, y ## 1y, x, y)

#define encrypt_round_end16(a, b, c, d, nk, r) \
	vpaddd RY0y, RX0y, RX0y; \
	vpaddd RX0y, RY0y, RY0y; \
	vpaddd (nk)+k(CTX,r){1to8}, RX0y, RX0y; \
	vpaddd 4+(nk)+k(CTX,r){1to8}, RY0y, RY0y; \
	\
	vpxor RY0y, d ## 0y, d ## 0y; \
	\
	vpxor RX0y, c ## 0y, c ## 0y; \
	vprord $1, c ## 0y, c ## 0y; \
	\
		vpaddd RY1y, RX1y, RX1y; \
		vpaddd RX1y, RY1y, RY1y; \
		vpaddd (nk)+k(CTX,r){1to8}, RX1y, RX1y; \
		vpaddd 4+(nk)+k(CTX,r){1to8}, RY1y, RY1y; \
		\
		vpxor RY1y, d ## 1y, d ## 1y; \
		\
		vpxor RX1y, c ## 1y, c ## 1y; \
		vprord $1, c ## 1y, c ## 1y; \

#define encrypt_round16(a, b, c, d, nk, r) \
	g_s_mds_16(a, b, RX, RY); \
	\
	vprold $1, b ## 0y, b ## 0y; \
	\
		vprold $1, b ## 1y, b ## 1y; \
	\
	encrypt_round_end16(a, b, c, d, nk, r);

#define encrypt_round_first16(a, b, c, d, nk, r) \
	vprold $1, d ## 0y, d ## 0y; \
	\
		vprold $1, d ## 1y, d ## 1y; \
	\
	encrypt_round16(a, b, c, d, nk, r);

#define encrypt_round_last16(a, b, c, d, nk, r) \
	g_s_mds_16(a, b, RX, RY); \
	\
	encrypt_round_end16(a, b, c, d, nk, r);

#define decrypt_round_end16(a, b, c, d, nk, r) \
	vpaddd RY0y, RX0y, RX0y; \
	vpaddd RX0y, RY0y, RY0y; \
	vpaddd (nk)+k(CTX,r){1to8}, RX0y, RX0y; \
	vpaddd 4+(nk)+k(CTX,r){1to8}, RY0y, RY0y; \
	\
	vpxor RX0y, c ## 0y, c ## 0y; \
	\
	vpxor RY0y, d ## 0y, d ## 0y; \
	vprord $1, d ## 0y, d ## 0y; \
	\
		vpaddd RY1y, RX1y, RX1y; \
		vpaddd RX1y, RY1y, RY1y; \
		vpaddd (nk)+k(CTX,r){1to8}, RX1y, RX1y; \
		vpaddd 4+(nk)+k(CTX,r){1to8}, RY1y, RY1y; \
		\
		vpxor RX1y, c ## 1y, c ## 1y; \
		\
		vpxor RY1y, d ## 1y, d ## 1y; \
		vprord $1, d ## 1y, d ## 1y;

#define decrypt_round16(a, b, c, d, nk, r) \
	g_s_mds_16(a, b, RX, RY); \
	\
	vprold $1, a ## 0y, a ## 0y; \
	\
		vprold $1, a ## 1y, a ## 1y; \
	\
	decrypt_round_end16(a, b, c, d, nk, r);

#define decrypt_round_first16(a, b, c, d, nk, r) \
	vprold $1, c ## 0y, c ## 0y; \
	\
		vprold $1, c ## 1y, c ## 1y; \
	\
	decrypt_round16(a, b, c, d, nk, r)

#define decrypt_round_last16(a, b, c, d, nk, r) \
	g_s_mds_16(a, b, RX, RY); \
	\
	decrypt_round_end16(a, b, c, d, nk, r);

#define transpose_4x4(x0,x1,x2,x3,t1,t2) \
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

#define inpack_enc8(a,b,c,d) \
	vpxord 4*0+w(CTX){1to8}, a, a; \
	vpxord 4*1+w(CTX){1to8}, b, b; \
	vpxord 4*2+w(CTX){1to8}, c, c; \
	vpxord 4*3+w(CTX){1to8}, d, d;

#define outunpack_enc8(a,b,c,d) \
	vpxord 4*4+w(CTX){1to8}, c, RX0y; \
	vpxord 4*5+w(CTX){1to8}, d, RY0y; \
	vpxord 4*6+w(CTX){1to8}, a, c; \
	vpxord 4*7+w(CTX){1to8}, b, d; \
	\
	vmovdqa RX0y, a; \
	vmovdqa RY0y, b;

#define inpack_dec8(a,b,c,d) \
	vpxord 4*4+w(CTX){1to8}, a, RX0y; \
	vpxord 4*5+w(CTX){1to8}, b, RY0y; \
	vpxord 4*6+w(CTX){1to8}, c, a; \
	vpxord 4*7+w(CTX){1to8}, d, b; \
	\
	vmovdqa RX0y, c; \
	vmovdqa RY0y, d;

#define outunpack_dec8(a,b,c,d) \
	vpxord 4*0+w(CTX){1to8}, a, a; \
	vpxord 4*1+w(CTX){1to8}, b, b; \
	vpxord 4*2+w(CTX){1to8}, c, c; \
	vpxord 4*3+w(CTX){1to8}, d, d;

#define transpose4x4_16(a,b,c,d) \
	transpose_4x4(a ## 0y, b ## 0y, c ## 0y, d ## 0y, RX0y, RY0y); \
	transpose_4x4(a ## 1y, b ## 1y, c ## 1y, d ## 1y, RX0y, RY0y);

#define inpack_enc16(a,b,c,d) \
	inpack_enc8(a ## 0y, b ## 0y, c ## 0y, d ## 0y); \
	inpack_enc8(a ## 1y, b ## 1y, c ## 1y, d ## 1y);

#define outunpack_enc16(a,b,c,d) \
	outunpack_enc8(a ## 0y, b ## 0y, c ## 0y, d ## 0y); \
	outunpack_enc8(a ## 1y, b ## 1y, c ## 1y, d ## 1y);

#define inpack_dec16(a,b,c,d) \
	inpack_dec8(a ## 0y, b ## 0y, c ## 0y, d ## 0y); \
	inpack_dec8(a ## 1y, b ## 1y, c ## 1y, d ## 1y);

#define outunpack_dec16(a,b,c,d) \
	outunpack_dec8(a ## 0y, b ## 0y, c ## 0y, d ## 0y); \
	outunpack_dec8(a ## 1y, b ## 1y, c ## 1y, d ## 1y);

.align 16
ELF(.type __twofish_enc_blk16,@function;)
__twofish_enc_blk16:
	/* input:
	 *	%rdi: ctx, CTX
	 *	RA0y, RB0y, RC0y, RD0y, RA1y, RB1y, RC1y, RD1y: sixteen parallel
	 *							plaintext blocks
	 * output:
	 *	RA0y, RB0y, RC0y, RD0y, RA1y, RB1y, RC1y, RD1y: sixteen parallel
	 *							ciphertext blocks
	 */
	CFI_STARTPROC();

	init_round_constants();

	transpose4x4_16(RA, RB, RC, RD);
	inpack_enc16(RA, RB, RC, RD);

	xorl RROUNDd, RROUNDd;

	encrypt_round_first16(RA, RB, RC, RD, 0, RROUND);

.align 16
.Loop_enc16:
	encrypt_round16(RC, RD, RA, RB, 8, RROUND);
	encrypt_round16(RA, RB, RC, RD, 16, RROUND);
	leal 16(RROUNDd), RROUNDd;
	cmpl $8*14, RROUNDd;
	jb .Loop_enc16;

	encrypt_round_last16(RC, RD, RA, RB, 8, RROUND);

	outunpack_enc16(RA, RB, RC, RD);
	transpose4x4_16(RA, RB, RC, RD);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_enc_blk16,.-__twofish_enc_blk16;)

.align 16
ELF(.type __twofish_dec_blk16,@function;)
__twofish_dec_blk16:
	/* input:
	 *	%rdi: ctx, CTX
	 *	RA0y, RB0y, RC0y, RD0y, RA1y, RB1y, RC1y, RD1y: sixteen parallel
	 *							ciphertext blocks
	 * output:
	 *	RA0y, RB0y, RC0y, RD0y, RA1y, RB1y, RC1y, RD1y: sixteen parallel
	 *							plaintext blocks
	 */
	CFI_STARTPROC();

	init_round_constants();

	transpose4x4_16(RA, RB, RC, RD);
	inpack_dec16(RA, RB, RC, RD);

	movl $14*8, RROUNDd;

	decrypt_round_first16(RC, RD, RA, RB, 8, RROUND);

.align 16
.Loop_dec16:
	decrypt_round16(RA, RB, RC, RD, 0, RROUND);
	decrypt_round16(RC, RD, RA, RB, -8, RROUND);
	subl $16, RROUNDd;
	jnz .Loop_dec16;

	decrypt_round_last16(RA, RB, RC, RD, 0, RROUND);

	outunpack_dec16(RA, RB, RC, RD);
	transpose4x4_16(RA, RB, RC, RD);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_dec_blk16,.-__twofish_dec_blk16;)

.align 16
.globl _gcry_twofish_gfni_avx512_blk1_16
ELF(.type   _gcry_twofish_gfni_avx512_blk1_16,@function;)
_gcry_twofish_gfni_avx512_blk1_16:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%ecx: num blocks (1..16)
	 *	%r8d: encrypt
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	cmpl $16, %ecx;
	jae .Lblk16_load_all;

#define LOAD_INPUT(offset, yreg) \
	vmovdqu64 (offset) * 32(%rdx), yreg{%k2}{z}; \
	kshiftrq $(4 * ((offset) + 1)), %k1, %k2; \
	kortestq %k2, %k2; \
	jz .Lblk16_load_input_done;

	clear_vec4(RA0y, RB0y, RC0y, RD0y);
	clear_vec4(RA1y, RB1y, RC1y, RD1y);

	movl $1, %r9d;
	shll %cl, %r9d;
	shlq %cl, %r9;
	subq $1, %r9;
	kmovq %r9, %k1;
	kmovq %k1, %k2;

	LOAD_INPUT(0, RA0y);
	LOAD_INPUT(1, RB0y);
	LOAD_INPUT(2, RC0y);
	LOAD_INPUT(3, RD0y);
	LOAD_INPUT(4, RA1y);
	LOAD_INPUT(5, RB1y);
	LOAD_INPUT(6, RC1y);
	vmovdqu64 (7 * 32)(%rdx), RD1y{%k2}{z};
	jmp .Lblk16_load_input_done;
#undef LOAD_INPUT

.align 16
.Lblk16_load_all:
	vmovdqu (0 * 32)(%rdx), RA0y;
	vmovdqu (1 * 32)(%rdx), RB0y;
	vmovdqu (2 * 32)(%rdx), RC0y;
	vmovdqu (3 * 32)(%rdx), RD0y;
	vmovdqu (4 * 32)(%rdx), RA1y;
	vmovdqu (5 * 32)(%rdx), RB1y;
	vmovdqu (6 * 32)(%rdx), RC1y;
	vmovdqu (7 * 32)(%rdx), RD1y;
.Lblk16_load_input_done:

	testl %r8d, %r8d;
	jz .Lblk16_dec;
		call __twofish_enc_blk16;
		jmp .Lblk16_end;
	.align 16
	.Lblk16_dec:
		call __twofish_dec_blk16;

.align 16
.Lblk16_end:

	cmpl $16, %ecx;
	jae .Lblk16_store_all;

#define STORE_OUTPUT(offset, yreg) \
	vmovdqu64 yreg, (offset) * 32(%rsi){%k2}; \
	kshiftrq $(4 * ((offset) + 1)), %k1, %k2; \
	kortestq %k2, %k2; \
	jz .Lblk16_store_output_done;

	kmovq %k1, %k2;

	STORE_OUTPUT(0, RA0y);
	STORE_OUTPUT(1, RB0y);
	STORE_OUTPUT(2, RC0y);
	STORE_OUTPUT(3, RD0y);
	STORE_OUTPUT(4, RA1y);
	STORE_OUTPUT(5, RB1y);
	STORE_OUTPUT(6, RC1y);
	vmovdqu64 RD1y, (7 * 32)(%rsi){%k2};
	jmp .Lblk16_store_output_done;
#undef STORE_OUTPUT

.align 16
.Lblk16_store_all:
	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);
.Lblk16_store_output_done:

	kxorq %k1, %k1, %k1;
	kxorq %k2, %k2, %k2;
	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_blk1_16,.-_gcry_twofish_gfni_avx512_blk1_16;)

.align 16
.globl _gcry_twofish_gfni_avx512_ctr_enc
ELF(.type   _gcry_twofish_gfni_avx512_ctr_enc,@function;)
_gcry_twofish_gfni_avx512_ctr_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%rcx: iv (big endian, 128bit)
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vbroadcasti128 .Lbswap128_mask rRIP, RTMP3y;
	vpcmpeqd RT3y, RT3y, RT3y;
	vpsrldq $14, RT3y, RT3y;   /* ab: -1:0 ; cd: -1:0 */
	vpaddw RT3y, RT3y, RTMP2y; /* ab: -2:0 ; cd: -2:0 */

	/* load IV and byteswap */
	vmovdqu (%rcx), RTMP4x;
	vpshufb RTMP3x, RTMP4x, RTMP4x;
	vmovdqa RTMP4x, RTMP0x;
	vpsubw RT3x, RTMP4x, RTMP4x;
	vinserti128 $1, RTMP4x, RTMP0y, RTMP0y;
	vpshufb RTMP3y, RTMP0y, RA0y; /* +1 ; +0 */

	/* Update IV */
	addb $16, 15(%rcx);
	adcb $0, 14(%rcx);

	/* construct IVs */
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +3 ; +2 */
	vpshufb RTMP3y, RTMP0y, RB0y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +5 ; +4 */
	vpshufb RTMP3y, RTMP0y, RC0y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +7 ; +6 */
	vpshufb RTMP3y, RTMP0y, RD0y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +9 ; +8 */
	vpshufb RTMP3y, RTMP0y, RA1y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +11 ; +10 */
	vpshufb RTMP3y, RTMP0y, RB1y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +13 ; +12 */
	vpshufb RTMP3y, RTMP0y, RC1y;
	vpsubw RTMP2y, RTMP0y, RTMP0y; /* +15 ; +14 */
	vpshufb RTMP3y, RTMP0y, RD1y;

	call __twofish_enc_blk16;

	vpxor (0 * 32)(%rdx), RA0y, RA0y;
	vpxor (1 * 32)(%rdx), RB0y, RB0y;
	vpxor (2 * 32)(%rdx), RC0y, RC0y;
	vpxor (3 * 32)(%rdx), RD0y, RD0y;
	vpxor (4 * 32)(%rdx), RA1y, RA1y;
	vpxor (5 * 32)(%rdx), RB1y, RB1y;
	vpxor (6 * 32)(%rdx), RC1y, RC1y;
	vpxor (7 * 32)(%rdx), RD1y, RD1y;

	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ctr_enc,.-_gcry_twofish_gfni_avx512_ctr_enc;)

.align 16
.globl _gcry_twofish_gfni_avx512_cbc_dec
ELF(.type   _gcry_twofish_gfni_avx512_cbc_dec,@function;)
_gcry_twofish_gfni_avx512_cbc_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vmovdqu (0 * 32)(%rdx), RA0y;
	vmovdqu (1 * 32)(%rdx), RB0y;
	vmovdqu (2 * 32)(%rdx), RC0y;
	vmovdqu (3 * 32)(%rdx), RD0y;
	vmovdqu (4 * 32)(%rdx), RA1y;
	vmovdqu (5 * 32)(%rdx), RB1y;
	vmovdqu (6 * 32)(%rdx), RC1y;
	vmovdqu (7 * 32)(%rdx), RD1y;

	call __twofish_dec_blk16;

	vmovdqu (%rcx), RT3x;
	vinserti128 $1, (%rdx), RT3y, RT3y;
	vpxor RT3y, RA0y, RA0y;
	vpxor (0 * 32 + 16)(%rdx), RB0y, RB0y;
	vpxor (1 * 32 + 16)(%rdx), RC0y, RC0y;
	vpxor (2 * 32 + 16)(%rdx), RD0y, RD0y;
	vpxor (3 * 32 + 16)(%rdx), RA1y, RA1y;
	vpxor (4 * 32 + 16)(%rdx), RB1y, RB1y;
	vpxor (5 * 32 + 16)(%rdx), RC1y, RC1y;
	vpxor (6 * 32 + 16)(%rdx), RD1y, RD1y;
	vmovdqu (7 * 32 + 16)(%rdx), RT3x;
	vmovdqu RT3x, (%rcx); /* store new IV */

	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_cbc_dec,.-_gcry_twofish_gfni_avx512_cbc_dec;)

.align 16
.globl _gcry_twofish_gfni_avx512_cfb_dec
ELF(.type   _gcry_twofish_gfni_avx512_cfb_dec,@function;)
_gcry_twofish_gfni_avx512_cfb_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	/* Load input */
	vmovdqu (%rcx), RT3x;
	vinserti128 $1, (%rdx), RT3y, RA0y;
	vmovdqu (0 * 32 + 16)(%rdx), RB0y;
	vmovdqu (1 * 32 + 16)(%rdx), RC0y;
	vmovdqu (2 * 32 + 16)(%rdx), RD0y;
	vmovdqu (3 * 32 + 16)(%rdx), RA1y;
	vmovdqu (4 * 32 + 16)(%rdx), RB1y;
	vmovdqu (5 * 32 + 16)(%rdx), RC1y;
	vmovdqu (6 * 32 + 16)(%rdx), RD1y;

	/* Update IV */
	vmovdqu (7 * 32 + 16)(%rdx), RT3x;
	vmovdqu RT3x, (%rcx);

	call __twofish_enc_blk16;

	vpxor (0 * 32)(%rdx), RA0y, RA0y;
	vpxor (1 * 32)(%rdx), RB0y, RB0y;
	vpxor (2 * 32)(%rdx), RC0y, RC0y;
	vpxor (3 * 32)(%rdx), RD0y, RD0y;
	vpxor (4 * 32)(%rdx), RA1y, RA1y;
	vpxor (5 * 32)(%rdx), RB1y, RB1y;
	vpxor (6 * 32)(%rdx), RC1y, RC1y;
	vpxor (7 * 32)(%rdx), RD1y, RD1y;

	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_cfb_dec,.-_gcry_twofish_gfni_avx512_cfb_dec;)

.align 16
.globl _gcry_twofish_gfni_avx512_ocb_enc
ELF(.type _gcry_twofish_gfni_avx512_ocb_enc,@function;)

_gcry_twofish_gfni_avx512_ocb_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[16])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	pushq %r12;
	CFI_PUSH(%r12);
	pushq %r13;
	CFI_PUSH(%r13);

	vmovdqu (%rcx), RTMP0x;
	vmovdqu (%r8), RTMP1x;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Checksum_i = Checksum_{i-1} xor P_i  */
	/* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu (n * 32)(%rdx), yreg; \
	  vpxor (l0reg), RTMP0x, RT3x; \
	  vpxor (l1reg), RT3x, RTMP0x; \
	  vinserti128 $1, RTMP0x, RT3y, RT3y; \
	  vpxor yreg, RTMP1y, RTMP1y; \
	  vpxor yreg, RT3y, yreg; \
	  vmovdqu RT3y, (n * 32)(%rsi);

	movq (0 * 8)(%r9), %r10;
	movq (1 * 8)(%r9), %r11;
	movq (2 * 8)(%r9), %r12;
	movq (3 * 8)(%r9), %r13;
	OCB_INPUT(0, %r10, %r11, RA0y);
	OCB_INPUT(1, %r12, %r13, RB0y);
	movq (4 * 8)(%r9), %r10;
	movq (5 * 8)(%r9), %r11;
	movq (6 * 8)(%r9), %r12;
	movq (7 * 8)(%r9), %r13;
	OCB_INPUT(2, %r10, %r11, RC0y);
	OCB_INPUT(3, %r12, %r13, RD0y);
	movq (8 * 8)(%r9), %r10;
	movq (9 * 8)(%r9), %r11;
	movq (10 * 8)(%r9), %r12;
	movq (11 * 8)(%r9), %r13;
	OCB_INPUT(4, %r10, %r11, RA1y);
	OCB_INPUT(5, %r12, %r13, RB1y);
	movq (12 * 8)(%r9), %r10;
	movq (13 * 8)(%r9), %r11;
	movq (14 * 8)(%r9), %r12;
	movq (15 * 8)(%r9), %r13;
	OCB_INPUT(6, %r10, %r11, RC1y);
	OCB_INPUT(7, %r12, %r13, RD1y);
#undef OCB_INPUT

	vextracti128 $1, RTMP1y, RT3x;
	vmovdqu RTMP0x, (%rcx);
	vpxor RT3x, RTMP1x, RTMP1x;
	vmovdqu RTMP1x, (%r8);

	call __twofish_enc_blk16;

	vpxor (0 * 32)(%rsi), RA0y, RA0y;
	vpxor (1 * 32)(%rsi), RB0y, RB0y;
	vpxor (2 * 32)(%rsi), RC0y, RC0y;
	vpxor (3 * 32)(%rsi), RD0y, RD0y;
	vpxor (4 * 32)(%rsi), RA1y, RA1y;
	vpxor (5 * 32)(%rsi), RB1y, RB1y;
	vpxor (6 * 32)(%rsi), RC1y, RC1y;
	vpxor (7 * 32)(%rsi), RD1y, RD1y;

	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);

	popq %r13;
	CFI_POP(%r13);
	popq %r12;
	CFI_POP(%r12);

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
	 *	%rsi: dst (16 blocks)
	 *	%rdx: src (16 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[16])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	pushq %r12;
	CFI_PUSH(%r12);
	pushq %r13;
	CFI_PUSH(%r13);

	vmovdqu (%rcx), RTMP0x;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu (n * 32)(%rdx), yreg; \
	  vpxor (l0reg), RTMP0x, RT3x; \
	  vpxor (l1reg), RT3x, RTMP0x; \
	  vinserti128 $1, RTMP0x, RT3y, RT3y; \
	  vpxor yreg, RT3y, yreg; \
	  vmovdqu RT3y, (n * 32)(%rsi);

	movq (0 * 8)(%r9), %r10;
	movq (1 * 8)(%r9), %r11;
	movq (2 * 8)(%r9), %r12;
	movq (3 * 8)(%r9), %r13;
	OCB_INPUT(0, %r10, %r11, RA0y);
	OCB_INPUT(1, %r12, %r13, RB0y);
	movq (4 * 8)(%r9), %r10;
	movq (5 * 8)(%r9), %r11;
	movq (6 * 8)(%r9), %r12;
	movq (7 * 8)(%r9), %r13;
	OCB_INPUT(2, %r10, %r11, RC0y);
	OCB_INPUT(3, %r12, %r13, RD0y);
	movq (8 * 8)(%r9), %r10;
	movq (9 * 8)(%r9), %r11;
	movq (10 * 8)(%r9), %r12;
	movq (11 * 8)(%r9), %r13;
	OCB_INPUT(4, %r10, %r11, RA1y);
	OCB_INPUT(5, %r12, %r13, RB1y);
	movq (12 * 8)(%r9), %r10;
	movq (13 * 8)(%r9), %r11;
	movq (14 * 8)(%r9), %r12;
	movq (15 * 8)(%r9), %r13;
	OCB_INPUT(6, %r10, %r11, RC1y);
	OCB_INPUT(7, %r12, %r13, RD1y);
#undef OCB_INPUT

	vmovdqu RTMP0x, (%rcx);
	movq %r8, %rcx;

	call __twofish_dec_blk16;

	vmovdqu (%rcx), RTMP1x;

	vpxor (0 * 32)(%rsi), RA0y, RA0y;
	vpxor (1 * 32)(%rsi), RB0y, RB0y;
	vpxor (2 * 32)(%rsi), RC0y, RC0y;
	vpxor (3 * 32)(%rsi), RD0y, RD0y;
	vpxor (4 * 32)(%rsi), RA1y, RA1y;
	vpxor (5 * 32)(%rsi), RB1y, RB1y;
	vpxor (6 * 32)(%rsi), RC1y, RC1y;
	vpxor (7 * 32)(%rsi), RD1y, RD1y;

	/* Checksum_i = Checksum_{i-1} xor P_i  */

	vmovdqu RA0y, (0 * 32)(%rsi);
	vmovdqu RB0y, (1 * 32)(%rsi);
	vmovdqu RC0y, (2 * 32)(%rsi);
	vmovdqu RD0y, (3 * 32)(%rsi);
	vmovdqu RA1y, (4 * 32)(%rsi);
	vmovdqu RB1y, (5 * 32)(%rsi);
	vmovdqu RC1y, (6 * 32)(%rsi);
	vmovdqu RD1y, (7 * 32)(%rsi);
	vpternlogq $0x96, RA0y, RB0y, RC0y;
	vpternlogq $0x96, RD0y, RA1y, RB1y;
	vpternlogq $0x96, RC1y, RD1y, RTMP1y;
	vpternlogq $0x96, RC0y, RB1y, RTMP1y;

	vextracti128 $1, RTMP1y, RT3x;
	vpxor RT3x, RTMP1x, RTMP1x;
	vmovdqu RTMP1x, (%rcx);

	popq %r13;
	CFI_POP(%r13);
	popq %r12;
	CFI_POP(%r12);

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
	 *	%rsi: abuf (16 blocks)
	 *	%rdx: offset
	 *	%rcx: checksum
	 *	%r8 : L pointers (void *L[16])
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	pushq %r12;
	CFI_PUSH(%r12);
	pushq %r13;
	CFI_PUSH(%r13);

	vmovdqu (%rdx), RTMP0x;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Sum_i = Sum_{i-1} xor ENCIPHER(K, A_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu (n * 32)(%rsi), yreg; \
	  vpxor (l0reg), RTMP0x, RT3x; \
	  vpxor (l1reg), RT3x, RTMP0x; \
	  vinserti128 $1, RTMP0x, RT3y, RT3y; \
	  vpxor yreg, RT3y, yreg;

	movq (0 * 8)(%r8), %r10;
	movq (1 * 8)(%r8), %r11;
	movq (2 * 8)(%r8), %r12;
	movq (3 * 8)(%r8), %r13;
	OCB_INPUT(0, %r10, %r11, RA0y);
	OCB_INPUT(1, %r12, %r13, RB0y);
	movq (4 * 8)(%r8), %r10;
	movq (5 * 8)(%r8), %r11;
	movq (6 * 8)(%r8), %r12;
	movq (7 * 8)(%r8), %r13;
	OCB_INPUT(2, %r10, %r11, RC0y);
	OCB_INPUT(3, %r12, %r13, RD0y);
	movq (8 * 8)(%r8), %r10;
	movq (9 * 8)(%r8), %r11;
	movq (10 * 8)(%r8), %r12;
	movq (11 * 8)(%r8), %r13;
	OCB_INPUT(4, %r10, %r11, RA1y);
	OCB_INPUT(5, %r12, %r13, RB1y);
	movq (12 * 8)(%r8), %r10;
	movq (13 * 8)(%r8), %r11;
	movq (14 * 8)(%r8), %r12;
	movq (15 * 8)(%r8), %r13;
	OCB_INPUT(6, %r10, %r11, RC1y);
	OCB_INPUT(7, %r12, %r13, RD1y);
#undef OCB_INPUT

	vmovdqu RTMP0x, (%rdx);

	call __twofish_enc_blk16;

	vpternlogq $0x96, RA0y, RB0y, RC0y;
	vpternlogq $0x96, RD0y, RA1y, RB1y;
	vpternlogq $0x96, RC1y, RD1y, RC0y;
	vpxor RB1y, RC0y, RTMP1y;

	vextracti128 $1, RTMP1y, RT3x;
	vpternlogq $0x96, (%rcx), RT3x, RTMP1x;
	vmovdqu RTMP1x, (%rcx);

	popq %r13;
	CFI_POP(%r13);
	popq %r12;
	CFI_POP(%r12);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_ocb_auth,.-_gcry_twofish_gfni_avx512_ocb_auth;)

.align 16
.globl _gcry_twofish_gfni_avx512_setup_key
ELF(.type _gcry_twofish_gfni_avx512_setup_key,@function;)

_gcry_twofish_gfni_avx512_setup_key:
	/* input:
	 *	%rdi: ctx, CTX
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	extract_g_lookups();
	store_g_lookups();

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_gfni_avx512_setup_key,.-_gcry_twofish_gfni_avx512_setup_key;)

SECTION_RODATA

.align 32

ELF(.type _gcry_twofish_gfni_avx512_consts,@object)
_gcry_twofish_gfni_avx512_consts:

/* every 4th byte of 128-byte table pair */
.Lg_s_extract_idx:
	.byte 0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60
	.byte 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124

/* 4x4 byte transpose within dword groups; self-inverse */
.Lg_s_mds_shuf:
	.byte 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15
/* same with rol8 on input words */
.Lg_s_mds_shuf_rol8:
	.byte 3, 7, 11, 15, 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14

/* For CTR-mode IV byteswap */
.Lbswap128_mask:
	.byte 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0

/* GF(2^8) mod 0x169 multiply-by-constant matrices for MDS */
.Lg_mds_mul_5b:
	.quad 0x050b162953a24182
.Lg_mds_mul_ef:
	.quad 0x070f1f3972e3c183

/* broadcast bit 7 to all bits of byte */
.Lg_s_bit7_bcast:
	.quad 0x8080808080808080

.Lneg_one:
	.long -1

ELF(.size _gcry_twofish_gfni_avx512_consts,.-_gcry_twofish_gfni_avx512_consts;)

#endif /* defined(USE_TWOFISH) && defined(ENABLE_AVX512_SUPPORT) &&
          defined(ENABLE_GFNI_SUPPORT) */
#endif /*__x86_64*/
