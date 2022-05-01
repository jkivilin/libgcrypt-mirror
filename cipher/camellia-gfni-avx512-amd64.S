/* camellia-gfni-avx512-amd64.h - GFNI/AVX512 implementation of Camellia
 *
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
 */

#include <config.h>

#ifdef __x86_64
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT)

#include "asm-common-amd64.h"

#define CAMELLIA_TABLE_BYTE_LEN 272

/* struct CAMELLIA_context: */
#define key_table 0
#define key_bitlength CAMELLIA_TABLE_BYTE_LEN

/* register macros */
#define CTX %rdi
#define RIO %r8

/**********************************************************************
  helper macros
 **********************************************************************/

#define zmm0_x xmm0
#define zmm1_x xmm1
#define zmm2_x xmm2
#define zmm3_x xmm3
#define zmm4_x xmm4
#define zmm5_x xmm5
#define zmm6_x xmm6
#define zmm7_x xmm7
#define zmm8_x xmm8
#define zmm9_x xmm9
#define zmm10_x xmm10
#define zmm11_x xmm11
#define zmm12_x xmm12
#define zmm13_x xmm13
#define zmm14_x xmm14
#define zmm15_x xmm15

#define zmm0_y ymm0
#define zmm1_y ymm1
#define zmm2_y ymm2
#define zmm3_y ymm3
#define zmm4_y ymm4
#define zmm5_y ymm5
#define zmm6_y ymm6
#define zmm7_y ymm7
#define zmm8_y ymm8
#define zmm9_y ymm9
#define zmm10_y ymm10
#define zmm11_y ymm11
#define zmm12_y ymm12
#define zmm13_y ymm13
#define zmm14_y ymm14
#define zmm15_y ymm15

/**********************************************************************
  GFNI helper macros and constants
 **********************************************************************/

#define BV8(a0,a1,a2,a3,a4,a5,a6,a7) \
	( (((a0) & 1) << 0) | \
	  (((a1) & 1) << 1) | \
	  (((a2) & 1) << 2) | \
	  (((a3) & 1) << 3) | \
	  (((a4) & 1) << 4) | \
	  (((a5) & 1) << 5) | \
	  (((a6) & 1) << 6) | \
	  (((a7) & 1) << 7) )

#define BM8X8(l0,l1,l2,l3,l4,l5,l6,l7) \
	( ((l7) << (0 * 8)) | \
	  ((l6) << (1 * 8)) | \
	  ((l5) << (2 * 8)) | \
	  ((l4) << (3 * 8)) | \
	  ((l3) << (4 * 8)) | \
	  ((l2) << (5 * 8)) | \
	  ((l1) << (6 * 8)) | \
	  ((l0) << (7 * 8)) )

/* Pre-filters and post-filters constants for Camellia sboxes s1, s2, s3 and s4.
 *   See http://urn.fi/URN:NBN:fi:oulu-201305311409, pages 43-48.
 *
 * Pre-filters are directly from above source, "θ₁"/"θ₄". Post-filters are
 * combination of function "A" (AES SubBytes affine transformation) and
 * "ψ₁"/"ψ₂"/"ψ₃".
 */

/* Constant from "θ₁(x)" and "θ₄(x)" functions. */
#define pre_filter_constant_s1234 BV8(1, 0, 1, 0, 0, 0, 1, 0)

/* Constant from "ψ₁(A(x))" function: */
#define post_filter_constant_s14  BV8(0, 1, 1, 1, 0, 1, 1, 0)

/* Constant from "ψ₂(A(x))" function: */
#define post_filter_constant_s2   BV8(0, 0, 1, 1, 1, 0, 1, 1)

/* Constant from "ψ₃(A(x))" function: */
#define post_filter_constant_s3   BV8(1, 1, 1, 0, 1, 1, 0, 0)

/**********************************************************************
  64-way parallel camellia
 **********************************************************************/

/* roundsm64 (GFNI/AVX512 version)
 * IN:
 *   x0..x7: byte-sliced AB state
 *   mem_cd: register pointer storing CD state
 *   key: index for key material
 * OUT:
 *   x0..x7: new byte-sliced CD state
 */
#define roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, t0, t1, t2, t3, t4, t5, \
		  t6, t7, mem_cd, key) \
	/* \
	 * S-function with AES subbytes \
	 */ \
	vpbroadcastq .Lpre_filter_bitmatrix_s123 rRIP, t5; \
	vpbroadcastq .Lpre_filter_bitmatrix_s4 rRIP, t2; \
	vpbroadcastq .Lpost_filter_bitmatrix_s14 rRIP, t4; \
	vpbroadcastq .Lpost_filter_bitmatrix_s2 rRIP, t3; \
	vpbroadcastq .Lpost_filter_bitmatrix_s3 rRIP, t6; \
	vpxorq t7##_x, t7##_x, t7##_x; \
	vpbroadcastq key, t0; /* higher 64-bit duplicate ignored */ \
	\
	/* prefilter sboxes */ \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x0, x0; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x7, x7; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t2, x3, x3; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t2, x6, x6; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x2, x2; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x5, x5; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x1, x1; \
	vgf2p8affineqb $(pre_filter_constant_s1234), t5, x4, x4; \
	\
	/* sbox GF8 inverse + postfilter sboxes 1 and 4 */ \
	vgf2p8affineinvqb $(post_filter_constant_s14), t4, x0, x0; \
	vgf2p8affineinvqb $(post_filter_constant_s14), t4, x7, x7; \
	vgf2p8affineinvqb $(post_filter_constant_s14), t4, x3, x3; \
	vgf2p8affineinvqb $(post_filter_constant_s14), t4, x6, x6; \
	\
	/* sbox GF8 inverse + postfilter sbox 3 */ \
	vgf2p8affineinvqb $(post_filter_constant_s3), t6, x2, x2; \
	vgf2p8affineinvqb $(post_filter_constant_s3), t6, x5, x5; \
	\
	/* sbox GF8 inverse + postfilter sbox 2 */ \
	vgf2p8affineinvqb $(post_filter_constant_s2), t3, x1, x1; \
	vgf2p8affineinvqb $(post_filter_constant_s2), t3, x4, x4; \
	\
	vpsrldq $1, t0, t1; \
	vpsrldq $2, t0, t2; \
	vpshufb t7, t1, t1; \
	vpsrldq $3, t0, t3; \
	\
	/* P-function */ \
	vpxorq x5, x0, x0; \
	vpxorq x6, x1, x1; \
	vpxorq x7, x2, x2; \
	vpxorq x4, x3, x3; \
	\
	vpshufb t7, t2, t2; \
	vpsrldq $4, t0, t4; \
	vpshufb t7, t3, t3; \
	vpsrldq $5, t0, t5; \
	vpshufb t7, t4, t4; \
	\
	vpxorq x2, x4, x4; \
	vpxorq x3, x5, x5; \
	vpxorq x0, x6, x6; \
	vpxorq x1, x7, x7; \
	\
	vpsrldq $6, t0, t6; \
	vpshufb t7, t5, t5; \
	vpshufb t7, t6, t6; \
	\
	vpxorq x7, x0, x0; \
	vpxorq x4, x1, x1; \
	vpxorq x5, x2, x2; \
	vpxorq x6, x3, x3; \
	\
	vpxorq x3, x4, x4; \
	vpxorq x0, x5, x5; \
	vpxorq x1, x6, x6; \
	vpxorq x2, x7, x7; /* note: high and low parts swapped */ \
	\
	/* Add key material and result to CD (x becomes new CD) */ \
	\
	vpxorq t6, x1, x1; \
	vpxorq 5 * 32(mem_cd), x1, x1; \
	\
	vpsrldq $7, t0, t6; \
	vpshufb t7, t0, t0; \
	vpshufb t7, t6, t7; \
	\
	vpxorq t7, x0, x0; \
	vpxorq 4 * 32(mem_cd), x0, x0; \
	\
	vpxorq t5, x2, x2; \
	vpxorq 6 * 32(mem_cd), x2, x2; \
	\
	vpxorq t4, x3, x3; \
	vpxorq 7 * 32(mem_cd), x3, x3; \
	\
	vpxorq t3, x4, x4; \
	vpxorq 0 * 32(mem_cd), x4, x4; \
	\
	vpxorq t2, x5, x5; \
	vpxorq 1 * 32(mem_cd), x5, x5; \
	\
	vpxorq t1, x6, x6; \
	vpxorq 2 * 32(mem_cd), x6, x6; \
	\
	vpxorq t0, x7, x7; \
	vpxorq 3 * 32(mem_cd), x7, x7;

/*
 * IN/OUT:
 *  x0..x7: byte-sliced AB state preloaded
 *  mem_ab: byte-sliced AB state in memory
 *  mem_cb: byte-sliced CD state in memory
 */
#define two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i, dir, store_ab) \
	roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		  y6, y7, mem_cd, (key_table + (i) * 8)(CTX)); \
	\
	vmovdqu64 x0, 4 * 64(mem_cd); \
	vmovdqu64 x1, 5 * 64(mem_cd); \
	vmovdqu64 x2, 6 * 64(mem_cd); \
	vmovdqu64 x3, 7 * 64(mem_cd); \
	vmovdqu64 x4, 0 * 64(mem_cd); \
	vmovdqu64 x5, 1 * 64(mem_cd); \
	vmovdqu64 x6, 2 * 64(mem_cd); \
	vmovdqu64 x7, 3 * 64(mem_cd); \
	\
	roundsm64(x4, x5, x6, x7, x0, x1, x2, x3, y0, y1, y2, y3, y4, y5, \
		  y6, y7, mem_ab, (key_table + ((i) + (dir)) * 8)(CTX)); \
	\
	store_ab(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab);

#define dummy_store(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab) /* do nothing */

#define store_ab_state(x0, x1, x2, x3, x4, x5, x6, x7, mem_ab) \
	/* Store new AB state */ \
	vmovdqu64 x4, 4 * 64(mem_ab); \
	vmovdqu64 x5, 5 * 64(mem_ab); \
	vmovdqu64 x6, 6 * 64(mem_ab); \
	vmovdqu64 x7, 7 * 64(mem_ab); \
	vmovdqu64 x0, 0 * 64(mem_ab); \
	vmovdqu64 x1, 1 * 64(mem_ab); \
	vmovdqu64 x2, 2 * 64(mem_ab); \
	vmovdqu64 x3, 3 * 64(mem_ab);

#define enc_rounds64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i) \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 2, 1, store_ab_state); \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 4, 1, store_ab_state); \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 6, 1, dummy_store);

#define dec_rounds64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, i) \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 7, -1, store_ab_state); \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 5, -1, store_ab_state); \
	two_roundsm64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd, (i) + 3, -1, dummy_store);

/*
 * IN:
 *  v0..3: byte-sliced 32-bit integers
 * OUT:
 *  v0..3: (IN <<< 1)
 */
#define rol32_1_64(v0, v1, v2, v3, t0, t1, t2, zero) \
	vpcmpgtb v0, zero, t0; \
	vpaddb v0, v0, v0; \
	vpabsb t0, t0; \
	\
	vpcmpgtb v1, zero, t1; \
	vpaddb v1, v1, v1; \
	vpabsb t1, t1; \
	\
	vpcmpgtb v2, zero, t2; \
	vpaddb v2, v2, v2; \
	vpabsb t2, t2; \
	\
	vporq t0, v1, v1; \
	\
	vpcmpgtb v3, zero, t0; \
	vpaddb v3, v3, v3; \
	vpabsb t0, t0; \
	\
	vporq t1, v2, v2; \
	vporq t2, v3, v3; \
	vporq t0, v0, v0;

/*
 * IN:
 *   r: byte-sliced AB state in memory
 *   l: byte-sliced CD state in memory
 * OUT:
 *   x0..x7: new byte-sliced CD state
 */
#define fls64(l, l0, l1, l2, l3, l4, l5, l6, l7, r, t0, t1, t2, t3, tt0, \
	      tt1, tt2, tt3, kll, klr, krl, krr) \
	/* \
	 * t0 = kll; \
	 * t0 &= ll; \
	 * lr ^= rol32(t0, 1); \
	 */ \
	vpbroadcastd kll, t0; /* only lowest 32-bit used */ \
	vpxorq tt0, tt0, tt0; \
	vpshufb tt0, t0, t3; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t2; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t1; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t0; \
	\
	vpandq l0, t0, t0; \
	vpandq l1, t1, t1; \
	vpandq l2, t2, t2; \
	vpandq l3, t3, t3; \
	\
	rol32_1_64(t3, t2, t1, t0, tt1, tt2, tt3, tt0); \
	\
	vpxorq l4, t0, l4; \
	vpbroadcastd krr, t0; /* only lowest 32-bit used */ \
	vmovdqu64 l4, 4 * 64(l); \
	vpxorq l5, t1, l5; \
	vmovdqu64 l5, 5 * 64(l); \
	vpxorq l6, t2, l6; \
	vmovdqu64 l6, 6 * 64(l); \
	vpxorq l7, t3, l7; \
	vmovdqu64 l7, 7 * 64(l); \
	\
	/* \
	 * t2 = krr; \
	 * t2 |= rr; \
	 * rl ^= t2; \
	 */ \
	\
	vpshufb tt0, t0, t3; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t2; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t1; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t0; \
	\
	vporq 4 * 64(r), t0, t0; \
	vporq 5 * 64(r), t1, t1; \
	vporq 6 * 64(r), t2, t2; \
	vporq 7 * 64(r), t3, t3; \
	\
	vpxorq 0 * 64(r), t0, t0; \
	vpxorq 1 * 64(r), t1, t1; \
	vpxorq 2 * 64(r), t2, t2; \
	vpxorq 3 * 64(r), t3, t3; \
	vmovdqu64 t0, 0 * 64(r); \
	vpbroadcastd krl, t0; /* only lowest 32-bit used */ \
	vmovdqu64 t1, 1 * 64(r); \
	vmovdqu64 t2, 2 * 64(r); \
	vmovdqu64 t3, 3 * 64(r); \
	\
	/* \
	 * t2 = krl; \
	 * t2 &= rl; \
	 * rr ^= rol32(t2, 1); \
	 */ \
	vpshufb tt0, t0, t3; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t2; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t1; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t0; \
	\
	vpandq 0 * 64(r), t0, t0; \
	vpandq 1 * 64(r), t1, t1; \
	vpandq 2 * 64(r), t2, t2; \
	vpandq 3 * 64(r), t3, t3; \
	\
	rol32_1_64(t3, t2, t1, t0, tt1, tt2, tt3, tt0); \
	\
	vpxorq 4 * 64(r), t0, t0; \
	vpxorq 5 * 64(r), t1, t1; \
	vpxorq 6 * 64(r), t2, t2; \
	vpxorq 7 * 64(r), t3, t3; \
	vmovdqu64 t0, 4 * 64(r); \
	vpbroadcastd klr, t0; /* only lowest 32-bit used */ \
	vmovdqu64 t1, 5 * 64(r); \
	vmovdqu64 t2, 6 * 64(r); \
	vmovdqu64 t3, 7 * 64(r); \
	\
	/* \
	 * t0 = klr; \
	 * t0 |= lr; \
	 * ll ^= t0; \
	 */ \
	\
	vpshufb tt0, t0, t3; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t2; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t1; \
	vpsrldq $1, t0, t0; \
	vpshufb tt0, t0, t0; \
	\
	vporq l4, t0, t0; \
	vporq l5, t1, t1; \
	vporq l6, t2, t2; \
	vporq l7, t3, t3; \
	\
	vpxorq l0, t0, l0; \
	vmovdqu64 l0, 0 * 64(l); \
	vpxorq l1, t1, l1; \
	vmovdqu64 l1, 1 * 64(l); \
	vpxorq l2, t2, l2; \
	vmovdqu64 l2, 2 * 64(l); \
	vpxorq l3, t3, l3; \
	vmovdqu64 l3, 3 * 64(l);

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

#define byteslice_16x16b_fast(a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, \
			      a3, b3, c3, d3, st0, st1) \
	vmovdqu64 d2, st0; \
	vmovdqu64 d3, st1; \
	transpose_4x4(a0, a1, a2, a3, d2, d3); \
	transpose_4x4(b0, b1, b2, b3, d2, d3); \
	vmovdqu64 st0, d2; \
	vmovdqu64 st1, d3; \
	\
	vmovdqu64 a0, st0; \
	vmovdqu64 a1, st1; \
	transpose_4x4(c0, c1, c2, c3, a0, a1); \
	transpose_4x4(d0, d1, d2, d3, a0, a1); \
	\
	vbroadcasti64x2 .Lshufb_16x16b rRIP, a0; \
	vmovdqu64 st1, a1; \
	vpshufb a0, a2, a2; \
	vpshufb a0, a3, a3; \
	vpshufb a0, b0, b0; \
	vpshufb a0, b1, b1; \
	vpshufb a0, b2, b2; \
	vpshufb a0, b3, b3; \
	vpshufb a0, a1, a1; \
	vpshufb a0, c0, c0; \
	vpshufb a0, c1, c1; \
	vpshufb a0, c2, c2; \
	vpshufb a0, c3, c3; \
	vpshufb a0, d0, d0; \
	vpshufb a0, d1, d1; \
	vpshufb a0, d2, d2; \
	vpshufb a0, d3, d3; \
	vmovdqu64 d3, st1; \
	vmovdqu64 st0, d3; \
	vpshufb a0, d3, a0; \
	vmovdqu64 d2, st0; \
	\
	transpose_4x4(a0, b0, c0, d0, d2, d3); \
	transpose_4x4(a1, b1, c1, d1, d2, d3); \
	vmovdqu64 st0, d2; \
	vmovdqu64 st1, d3; \
	\
	vmovdqu64 b0, st0; \
	vmovdqu64 b1, st1; \
	transpose_4x4(a2, b2, c2, d2, b0, b1); \
	transpose_4x4(a3, b3, c3, d3, b0, b1); \
	vmovdqu64 st0, b0; \
	vmovdqu64 st1, b1; \
	/* does not adjust output bytes inside vectors */

/* load blocks to registers and apply pre-whitening */
#define inpack64_pre(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		     y6, y7, rio, key) \
	vpbroadcastq key, x0; \
	vpshufb .Lpack_bswap rRIP, x0, x0; \
	\
	vpxorq 0 * 64(rio), x0, y7; \
	vpxorq 1 * 64(rio), x0, y6; \
	vpxorq 2 * 64(rio), x0, y5; \
	vpxorq 3 * 64(rio), x0, y4; \
	vpxorq 4 * 64(rio), x0, y3; \
	vpxorq 5 * 64(rio), x0, y2; \
	vpxorq 6 * 64(rio), x0, y1; \
	vpxorq 7 * 64(rio), x0, y0; \
	vpxorq 8 * 64(rio), x0, x7; \
	vpxorq 9 * 64(rio), x0, x6; \
	vpxorq 10 * 64(rio), x0, x5; \
	vpxorq 11 * 64(rio), x0, x4; \
	vpxorq 12 * 64(rio), x0, x3; \
	vpxorq 13 * 64(rio), x0, x2; \
	vpxorq 14 * 64(rio), x0, x1; \
	vpxorq 15 * 64(rio), x0, x0;

/* byteslice pre-whitened blocks and store to temporary memory */
#define inpack64_post(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		      y6, y7, mem_ab, mem_cd) \
	byteslice_16x16b_fast(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, \
			      y4, y5, y6, y7, (mem_ab), (mem_cd)); \
	\
	vmovdqu64 x0, 0 * 64(mem_ab); \
	vmovdqu64 x1, 1 * 64(mem_ab); \
	vmovdqu64 x2, 2 * 64(mem_ab); \
	vmovdqu64 x3, 3 * 64(mem_ab); \
	vmovdqu64 x4, 4 * 64(mem_ab); \
	vmovdqu64 x5, 5 * 64(mem_ab); \
	vmovdqu64 x6, 6 * 64(mem_ab); \
	vmovdqu64 x7, 7 * 64(mem_ab); \
	vmovdqu64 y0, 0 * 64(mem_cd); \
	vmovdqu64 y1, 1 * 64(mem_cd); \
	vmovdqu64 y2, 2 * 64(mem_cd); \
	vmovdqu64 y3, 3 * 64(mem_cd); \
	vmovdqu64 y4, 4 * 64(mem_cd); \
	vmovdqu64 y5, 5 * 64(mem_cd); \
	vmovdqu64 y6, 6 * 64(mem_cd); \
	vmovdqu64 y7, 7 * 64(mem_cd);

/* de-byteslice, apply post-whitening and store blocks */
#define outunpack64(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, \
		    y5, y6, y7, key, stack_tmp0, stack_tmp1) \
	byteslice_16x16b_fast(y0, y4, x0, x4, y1, y5, x1, x5, y2, y6, x2, x6, \
			      y3, y7, x3, x7, stack_tmp0, stack_tmp1); \
	\
	vmovdqu64 x0, stack_tmp0; \
	\
	vpbroadcastq key, x0; \
	vpshufb .Lpack_bswap rRIP, x0, x0; \
	\
	vpxorq x0, y7, y7; \
	vpxorq x0, y6, y6; \
	vpxorq x0, y5, y5; \
	vpxorq x0, y4, y4; \
	vpxorq x0, y3, y3; \
	vpxorq x0, y2, y2; \
	vpxorq x0, y1, y1; \
	vpxorq x0, y0, y0; \
	vpxorq x0, x7, x7; \
	vpxorq x0, x6, x6; \
	vpxorq x0, x5, x5; \
	vpxorq x0, x4, x4; \
	vpxorq x0, x3, x3; \
	vpxorq x0, x2, x2; \
	vpxorq x0, x1, x1; \
	vpxorq stack_tmp0, x0, x0;

#define write_output(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, \
		     y6, y7, rio) \
	vmovdqu64 x0, 0 * 64(rio); \
	vmovdqu64 x1, 1 * 64(rio); \
	vmovdqu64 x2, 2 * 64(rio); \
	vmovdqu64 x3, 3 * 64(rio); \
	vmovdqu64 x4, 4 * 64(rio); \
	vmovdqu64 x5, 5 * 64(rio); \
	vmovdqu64 x6, 6 * 64(rio); \
	vmovdqu64 x7, 7 * 64(rio); \
	vmovdqu64 y0, 8 * 64(rio); \
	vmovdqu64 y1, 9 * 64(rio); \
	vmovdqu64 y2, 10 * 64(rio); \
	vmovdqu64 y3, 11 * 64(rio); \
	vmovdqu64 y4, 12 * 64(rio); \
	vmovdqu64 y5, 13 * 64(rio); \
	vmovdqu64 y6, 14 * 64(rio); \
	vmovdqu64 y7, 15 * 64(rio);

.text
.align 32

#define SHUFB_BYTES(idx) \
	0 + (idx), 4 + (idx), 8 + (idx), 12 + (idx)

_gcry_camellia_gfni_avx512__constants:
ELF(.type   _gcry_camellia_gfni_avx512__constants,@object;)

.Lshufb_16x16b:
	.byte SHUFB_BYTES(0), SHUFB_BYTES(1), SHUFB_BYTES(2), SHUFB_BYTES(3)
	.byte SHUFB_BYTES(0), SHUFB_BYTES(1), SHUFB_BYTES(2), SHUFB_BYTES(3)

.Lpack_bswap:
	.long 0x00010203, 0x04050607, 0x80808080, 0x80808080
	.long 0x00010203, 0x04050607, 0x80808080, 0x80808080

/* For CTR-mode IV byteswap */
.Lbswap128_mask:
	.byte 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0

/* Pre-filters and post-filters bit-matrixes for Camellia sboxes s1, s2, s3
 * and s4.
 *   See http://urn.fi/URN:NBN:fi:oulu-201305311409, pages 43-48.
 *
 * Pre-filters are directly from above source, "θ₁"/"θ₄". Post-filters are
 * combination of function "A" (AES SubBytes affine transformation) and
 * "ψ₁"/"ψ₂"/"ψ₃".
 */

/* Bit-matrix from "θ₁(x)" function: */
.Lpre_filter_bitmatrix_s123:
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))

/* Bit-matrix from "θ₄(x)" function: */
.Lpre_filter_bitmatrix_s4:
	.quad BM8X8(BV8(1, 1, 0, 1, 1, 0, 1, 1),
		    BV8(0, 1, 1, 0, 0, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 0, 0, 0),
		    BV8(0, 1, 0, 0, 1, 0, 0, 1),
		    BV8(0, 1, 0, 1, 1, 0, 0, 0),
		    BV8(0, 0, 0, 0, 1, 1, 0, 1))

/* Bit-matrix from "ψ₁(A(x))" function: */
.Lpost_filter_bitmatrix_s14:
	.quad BM8X8(BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0))

/* Bit-matrix from "ψ₂(A(x))" function: */
.Lpost_filter_bitmatrix_s2:
	.quad BM8X8(BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1))

/* Bit-matrix from "ψ₃(A(x))" function: */
.Lpost_filter_bitmatrix_s3:
	.quad BM8X8(BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1))

ELF(.size _gcry_camellia_gfni_avx512__constants,.-_gcry_camellia_gfni_avx512__constants;)

.align 8
ELF(.type   __camellia_enc_blk64,@function;)

__camellia_enc_blk64:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rax: temporary storage, 1024 bytes
	 *	%r8d: 24 for 16 byte key, 32 for larger
	 *	%zmm0..%zmm15: 64 plaintext blocks
	 * output:
	 *	%zmm0..%zmm15: 64 encrypted blocks, order swapped:
	 *       7, 8, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8
	 */
	CFI_STARTPROC();

	leaq 8 * 64(%rax), %rcx;

	leaq (-8 * 8)(CTX, %r8, 8), %r8;

	inpack64_post(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		      %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		      %zmm15, %rax, %rcx);

.align 8
.Lenc_loop:
	enc_rounds64(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		     %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		     %zmm15, %rax, %rcx, 0);

	cmpq %r8, CTX;
	je .Lenc_done;
	leaq (8 * 8)(CTX), CTX;

	fls64(%rax, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
	      %rcx, %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
	      %zmm15,
	      ((key_table) + 0)(CTX),
	      ((key_table) + 4)(CTX),
	      ((key_table) + 8)(CTX),
	      ((key_table) + 12)(CTX));
	jmp .Lenc_loop;

.align 8
.Lenc_done:
	/* load CD for output */
	vmovdqu64 0 * 64(%rcx), %zmm8;
	vmovdqu64 1 * 64(%rcx), %zmm9;
	vmovdqu64 2 * 64(%rcx), %zmm10;
	vmovdqu64 3 * 64(%rcx), %zmm11;
	vmovdqu64 4 * 64(%rcx), %zmm12;
	vmovdqu64 5 * 64(%rcx), %zmm13;
	vmovdqu64 6 * 64(%rcx), %zmm14;
	vmovdqu64 7 * 64(%rcx), %zmm15;

	outunpack64(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		    %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		    %zmm15, ((key_table) + 8 * 8)(%r8), (%rax), 1 * 64(%rax));

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __camellia_enc_blk64,.-__camellia_enc_blk64;)

.align 8
ELF(.type   __camellia_dec_blk32,@function;)

__camellia_dec_blk32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rax: temporary storage, 1024 bytes
	 *	%r8d: 24 for 16 byte key, 32 for larger
	 *	%zmm0..%zmm15: 64 encrypted blocks
	 * output:
	 *	%zmm0..%zmm15: 64 plaintext blocks, order swapped:
	 *       7, 8, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8
	 */
	CFI_STARTPROC();

	movq %r8, %rcx;
	movq CTX, %r8
	leaq (-8 * 8)(CTX, %rcx, 8), CTX;

	leaq 8 * 64(%rax), %rcx;

	inpack64_post(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		      %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		      %zmm15, %rax, %rcx);

.align 8
.Ldec_loop:
	dec_rounds64(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		     %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		     %zmm15, %rax, %rcx, 0);

	cmpq %r8, CTX;
	je .Ldec_done;

	fls64(%rax, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
	      %rcx, %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
	      %zmm15,
	      ((key_table) + 8)(CTX),
	      ((key_table) + 12)(CTX),
	      ((key_table) + 0)(CTX),
	      ((key_table) + 4)(CTX));

	leaq (-8 * 8)(CTX), CTX;
	jmp .Ldec_loop;

.align 8
.Ldec_done:
	/* load CD for output */
	vmovdqu64 0 * 64(%rcx), %zmm8;
	vmovdqu64 1 * 64(%rcx), %zmm9;
	vmovdqu64 2 * 64(%rcx), %zmm10;
	vmovdqu64 3 * 64(%rcx), %zmm11;
	vmovdqu64 4 * 64(%rcx), %zmm12;
	vmovdqu64 5 * 64(%rcx), %zmm13;
	vmovdqu64 6 * 64(%rcx), %zmm14;
	vmovdqu64 7 * 64(%rcx), %zmm15;

	outunpack64(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
		    %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14,
		    %zmm15, (key_table)(CTX), (%rax), 1 * 64(%rax));

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __camellia_dec_blk64,.-__camellia_dec_blk64;)

#if 0

#define inc_le128(x, minus_one, tmp) \
	vpcmpeqq minus_one, x, tmp; \
	vpsubq minus_one, x, x; \
	vpslldq $8, tmp, tmp; \
	vpsubq tmp, x, x;

.align 8
.globl _gcry_camellia_gfni_avx512_ctr_enc
ELF(.type   _gcry_camellia_gfni_avx512_ctr_enc,@function;)

_gcry_camellia_gfni_avx512_ctr_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%rcx: iv (big endian, 128bit)
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	movq 8(%rcx), %r11;
	bswapq %r11;

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %eax;
	cmovel %eax, %r8d; /* max */

	subq $(16 * 32), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	vpcmpeqd %ymm15, %ymm15, %ymm15;
	vpsrldq $8, %ymm15, %ymm15; /* ab: -1:0 ; cd: -1:0 */

	/* load IV and byteswap */
	vmovdqu64 (%rcx), %xmm0;
	vpshufb .Lbswap128_mask rRIP, %xmm0, %xmm0;
	vmovdqa %xmm0, %xmm1;
	inc_le128(%xmm0, %xmm15, %xmm14);
	vbroadcasti64x2 .Lbswap128_mask rRIP, %ymm14;
	vinserti128 $1, %xmm0, %ymm1, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm13;
	vmovdqu64 %ymm13, 15 * 32(%rax);

	/* check need for handling 64-bit overflow and carry */
	cmpq $(0xffffffffffffffff - 32), %r11;
	ja .Lload_ctr_carry;

	/* construct IVs */
	vpaddq %ymm15, %ymm15, %ymm15; /* ab: -2:0 ; cd: -2:0 */
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm13;
	vmovdqu64 %ymm13, 14 * 32(%rax);
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm13;
	vmovdqu64 %ymm13, 13 * 32(%rax);
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm12;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm11;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm10;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm9;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm8;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm7;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm6;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm5;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm4;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm3;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm2;
	vpsubq %ymm15, %ymm0, %ymm0;
	vpshufb %ymm14, %ymm0, %ymm1;
	vpsubq %ymm15, %ymm0, %ymm0;  /* +30 ; +31 */
	vpsubq %xmm15, %xmm0, %xmm13; /* +32 */
	vpshufb %ymm14, %ymm0, %ymm0;
	vpshufb %xmm14, %xmm13, %xmm13;
	vmovdqu64 %xmm13, (%rcx);

	jmp .Lload_ctr_done;

.align 4
.Lload_ctr_carry:
	/* construct IVs */
	inc_le128(%ymm0, %ymm15, %ymm13); /* ab: le1 ; cd: le2 */
	inc_le128(%ymm0, %ymm15, %ymm13); /* ab: le2 ; cd: le3 */
	vpshufb %ymm14, %ymm0, %ymm13;
	vmovdqu64 %ymm13, 14 * 32(%rax);
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm13;
	vmovdqu64 %ymm13, 13 * 32(%rax);
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm12;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm11;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm10;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm9;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm8;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm7;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm6;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm5;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm4;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm3;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm2;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vpshufb %ymm14, %ymm0, %ymm1;
	inc_le128(%ymm0, %ymm15, %ymm13);
	inc_le128(%ymm0, %ymm15, %ymm13);
	vextracti128 $1, %ymm0, %xmm13;
	vpshufb %ymm14, %ymm0, %ymm0;
	inc_le128(%xmm13, %xmm15, %xmm14);
	vpshufb .Lbswap128_mask rRIP, %xmm13, %xmm13;
	vmovdqu64 %xmm13, (%rcx);

.align 4
.Lload_ctr_done:
	/* inpack16_pre: */
	vpbroadcastq (key_table)(CTX), %ymm15;
	vpshufb .Lpack_bswap rRIP, %ymm15, %ymm15;
	vpxorq %ymm0, %ymm15, %ymm0;
	vpxorq %ymm1, %ymm15, %ymm1;
	vpxorq %ymm2, %ymm15, %ymm2;
	vpxorq %ymm3, %ymm15, %ymm3;
	vpxorq %ymm4, %ymm15, %ymm4;
	vpxorq %ymm5, %ymm15, %ymm5;
	vpxorq %ymm6, %ymm15, %ymm6;
	vpxorq %ymm7, %ymm15, %ymm7;
	vpxorq %ymm8, %ymm15, %ymm8;
	vpxorq %ymm9, %ymm15, %ymm9;
	vpxorq %ymm10, %ymm15, %ymm10;
	vpxorq %ymm11, %ymm15, %ymm11;
	vpxorq %ymm12, %ymm15, %ymm12;
	vpxorq 13 * 32(%rax), %ymm15, %ymm13;
	vpxorq 14 * 32(%rax), %ymm15, %ymm14;
	vpxorq 15 * 32(%rax), %ymm15, %ymm15;

	call __camellia_enc_blk32;

	vpxorq 0 * 32(%rdx), %ymm7, %ymm7;
	vpxorq 1 * 32(%rdx), %ymm6, %ymm6;
	vpxorq 2 * 32(%rdx), %ymm5, %ymm5;
	vpxorq 3 * 32(%rdx), %ymm4, %ymm4;
	vpxorq 4 * 32(%rdx), %ymm3, %ymm3;
	vpxorq 5 * 32(%rdx), %ymm2, %ymm2;
	vpxorq 6 * 32(%rdx), %ymm1, %ymm1;
	vpxorq 7 * 32(%rdx), %ymm0, %ymm0;
	vpxorq 8 * 32(%rdx), %ymm15, %ymm15;
	vpxorq 9 * 32(%rdx), %ymm14, %ymm14;
	vpxorq 10 * 32(%rdx), %ymm13, %ymm13;
	vpxorq 11 * 32(%rdx), %ymm12, %ymm12;
	vpxorq 12 * 32(%rdx), %ymm11, %ymm11;
	vpxorq 13 * 32(%rdx), %ymm10, %ymm10;
	vpxorq 14 * 32(%rdx), %ymm9, %ymm9;
	vpxorq 15 * 32(%rdx), %ymm8, %ymm8;
	leaq 32 * 16(%rdx), %rdx;

	write_output(%ymm7, %ymm6, %ymm5, %ymm4, %ymm3, %ymm2, %ymm1, %ymm0,
		     %ymm15, %ymm14, %ymm13, %ymm12, %ymm11, %ymm10, %ymm9,
		     %ymm8, %rsi);

	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_ctr_enc,.-_gcry_camellia_gfni_avx512_ctr_enc;)

.align 8
.globl _gcry_camellia_gfni_avx512_cbc_dec
ELF(.type   _gcry_camellia_gfni_avx512_cbc_dec,@function;)

_gcry_camellia_gfni_avx512_cbc_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	movq %rcx, %r9;

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %eax;
	cmovel %eax, %r8d; /* max */

	subq $(16 * 32), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	inpack32_pre(%ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7,
		     %ymm8, %ymm9, %ymm10, %ymm11, %ymm12, %ymm13, %ymm14,
		     %ymm15, %rdx, (key_table)(CTX, %r8, 8));

	call __camellia_dec_blk32;

	/* XOR output with IV */
	vmovdqu64 %ymm8, (%rax);
	vmovdqu64 (%r9), %xmm8;
	vinserti128 $1, (%rdx), %ymm8, %ymm8;
	vpxorq %ymm8, %ymm7, %ymm7;
	vmovdqu64 (%rax), %ymm8;
	vpxorq (0 * 32 + 16)(%rdx), %ymm6, %ymm6;
	vpxorq (1 * 32 + 16)(%rdx), %ymm5, %ymm5;
	vpxorq (2 * 32 + 16)(%rdx), %ymm4, %ymm4;
	vpxorq (3 * 32 + 16)(%rdx), %ymm3, %ymm3;
	vpxorq (4 * 32 + 16)(%rdx), %ymm2, %ymm2;
	vpxorq (5 * 32 + 16)(%rdx), %ymm1, %ymm1;
	vpxorq (6 * 32 + 16)(%rdx), %ymm0, %ymm0;
	vpxorq (7 * 32 + 16)(%rdx), %ymm15, %ymm15;
	vpxorq (8 * 32 + 16)(%rdx), %ymm14, %ymm14;
	vpxorq (9 * 32 + 16)(%rdx), %ymm13, %ymm13;
	vpxorq (10 * 32 + 16)(%rdx), %ymm12, %ymm12;
	vpxorq (11 * 32 + 16)(%rdx), %ymm11, %ymm11;
	vpxorq (12 * 32 + 16)(%rdx), %ymm10, %ymm10;
	vpxorq (13 * 32 + 16)(%rdx), %ymm9, %ymm9;
	vpxorq (14 * 32 + 16)(%rdx), %ymm8, %ymm8;
	movq (15 * 32 + 16 + 0)(%rdx), %rax;
	movq (15 * 32 + 16 + 8)(%rdx), %rcx;

	write_output(%ymm7, %ymm6, %ymm5, %ymm4, %ymm3, %ymm2, %ymm1, %ymm0,
		     %ymm15, %ymm14, %ymm13, %ymm12, %ymm11, %ymm10, %ymm9,
		     %ymm8, %rsi);

	/* store new IV */
	movq %rax, (0)(%r9);
	movq %rcx, (8)(%r9);

	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_cbc_dec,.-_gcry_camellia_gfni_avx512_cbc_dec;)

.align 8
.globl _gcry_camellia_gfni_avx512_cfb_dec
ELF(.type   _gcry_camellia_gfni_avx512_cfb_dec,@function;)

_gcry_camellia_gfni_avx512_cfb_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %eax;
	cmovel %eax, %r8d; /* max */

	subq $(16 * 32), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	/* inpack16_pre: */
	vpbroadcastq (key_table)(CTX), %ymm0;
	vpshufb .Lpack_bswap rRIP, %ymm0, %ymm0;
	vmovdqu64 (%rcx), %xmm15;
	vinserti128 $1, (%rdx), %ymm15, %ymm15;
	vpxorq %ymm15, %ymm0, %ymm15;
	vmovdqu64 (15 * 32 + 16)(%rdx), %xmm1;
	vmovdqu64 %xmm1, (%rcx); /* store new IV */
	vpxorq (0 * 32 + 16)(%rdx), %ymm0, %ymm14;
	vpxorq (1 * 32 + 16)(%rdx), %ymm0, %ymm13;
	vpxorq (2 * 32 + 16)(%rdx), %ymm0, %ymm12;
	vpxorq (3 * 32 + 16)(%rdx), %ymm0, %ymm11;
	vpxorq (4 * 32 + 16)(%rdx), %ymm0, %ymm10;
	vpxorq (5 * 32 + 16)(%rdx), %ymm0, %ymm9;
	vpxorq (6 * 32 + 16)(%rdx), %ymm0, %ymm8;
	vpxorq (7 * 32 + 16)(%rdx), %ymm0, %ymm7;
	vpxorq (8 * 32 + 16)(%rdx), %ymm0, %ymm6;
	vpxorq (9 * 32 + 16)(%rdx), %ymm0, %ymm5;
	vpxorq (10 * 32 + 16)(%rdx), %ymm0, %ymm4;
	vpxorq (11 * 32 + 16)(%rdx), %ymm0, %ymm3;
	vpxorq (12 * 32 + 16)(%rdx), %ymm0, %ymm2;
	vpxorq (13 * 32 + 16)(%rdx), %ymm0, %ymm1;
	vpxorq (14 * 32 + 16)(%rdx), %ymm0, %ymm0;

	call __camellia_enc_blk32;

	vpxorq 0 * 32(%rdx), %ymm7, %ymm7;
	vpxorq 1 * 32(%rdx), %ymm6, %ymm6;
	vpxorq 2 * 32(%rdx), %ymm5, %ymm5;
	vpxorq 3 * 32(%rdx), %ymm4, %ymm4;
	vpxorq 4 * 32(%rdx), %ymm3, %ymm3;
	vpxorq 5 * 32(%rdx), %ymm2, %ymm2;
	vpxorq 6 * 32(%rdx), %ymm1, %ymm1;
	vpxorq 7 * 32(%rdx), %ymm0, %ymm0;
	vpxorq 8 * 32(%rdx), %ymm15, %ymm15;
	vpxorq 9 * 32(%rdx), %ymm14, %ymm14;
	vpxorq 10 * 32(%rdx), %ymm13, %ymm13;
	vpxorq 11 * 32(%rdx), %ymm12, %ymm12;
	vpxorq 12 * 32(%rdx), %ymm11, %ymm11;
	vpxorq 13 * 32(%rdx), %ymm10, %ymm10;
	vpxorq 14 * 32(%rdx), %ymm9, %ymm9;
	vpxorq 15 * 32(%rdx), %ymm8, %ymm8;

	write_output(%ymm7, %ymm6, %ymm5, %ymm4, %ymm3, %ymm2, %ymm1, %ymm0,
		     %ymm15, %ymm14, %ymm13, %ymm12, %ymm11, %ymm10, %ymm9,
		     %ymm8, %rsi);

	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_cfb_dec,.-_gcry_camellia_gfni_avx512_cfb_dec;)

.align 8
.globl _gcry_camellia_gfni_avx512_ocb_enc
ELF(.type   _gcry_camellia_gfni_avx512_ocb_enc,@function;)

_gcry_camellia_gfni_avx512_ocb_enc:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[32])
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	subq $(16 * 32 + 4 * 8), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	movq %r10, (16 * 32 + 0 * 8)(%rsp);
	movq %r11, (16 * 32 + 1 * 8)(%rsp);
	movq %r12, (16 * 32 + 2 * 8)(%rsp);
	movq %r13, (16 * 32 + 3 * 8)(%rsp);
	CFI_REG_ON_STACK(r10, 16 * 32 + 0 * 8);
	CFI_REG_ON_STACK(r11, 16 * 32 + 1 * 8);
	CFI_REG_ON_STACK(r12, 16 * 32 + 2 * 8);
	CFI_REG_ON_STACK(r13, 16 * 32 + 3 * 8);

	vmovdqu64 (%rcx), %xmm14;
	vmovdqu64 (%r8), %xmm13;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Checksum_i = Checksum_{i-1} xor P_i  */
	/* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu64 (n * 32)(%rdx), yreg; \
	  vpxorq (l0reg), %xmm14, %xmm15; \
	  vpxorq (l1reg), %xmm15, %xmm14; \
	  vinserti128 $1, %xmm14, %ymm15, %ymm15; \
	  vpxorq yreg, %ymm13, %ymm13; \
	  vpxorq yreg, %ymm15, yreg; \
	  vmovdqu64 %ymm15, (n * 32)(%rsi);

	movq (0 * 8)(%r9), %r10;
	movq (1 * 8)(%r9), %r11;
	movq (2 * 8)(%r9), %r12;
	movq (3 * 8)(%r9), %r13;
	OCB_INPUT(0, %r10, %r11, %ymm0);
	vmovdqu64 %ymm0, (15 * 32)(%rax);
	OCB_INPUT(1, %r12, %r13, %ymm0);
	vmovdqu64 %ymm0, (14 * 32)(%rax);
	movq (4 * 8)(%r9), %r10;
	movq (5 * 8)(%r9), %r11;
	movq (6 * 8)(%r9), %r12;
	movq (7 * 8)(%r9), %r13;
	OCB_INPUT(2, %r10, %r11, %ymm0);
	vmovdqu64 %ymm0, (13 * 32)(%rax);
	OCB_INPUT(3, %r12, %r13, %ymm12);
	movq (8 * 8)(%r9), %r10;
	movq (9 * 8)(%r9), %r11;
	movq (10 * 8)(%r9), %r12;
	movq (11 * 8)(%r9), %r13;
	OCB_INPUT(4, %r10, %r11, %ymm11);
	OCB_INPUT(5, %r12, %r13, %ymm10);
	movq (12 * 8)(%r9), %r10;
	movq (13 * 8)(%r9), %r11;
	movq (14 * 8)(%r9), %r12;
	movq (15 * 8)(%r9), %r13;
	OCB_INPUT(6, %r10, %r11, %ymm9);
	OCB_INPUT(7, %r12, %r13, %ymm8);
	movq (16 * 8)(%r9), %r10;
	movq (17 * 8)(%r9), %r11;
	movq (18 * 8)(%r9), %r12;
	movq (19 * 8)(%r9), %r13;
	OCB_INPUT(8, %r10, %r11, %ymm7);
	OCB_INPUT(9, %r12, %r13, %ymm6);
	movq (20 * 8)(%r9), %r10;
	movq (21 * 8)(%r9), %r11;
	movq (22 * 8)(%r9), %r12;
	movq (23 * 8)(%r9), %r13;
	OCB_INPUT(10, %r10, %r11, %ymm5);
	OCB_INPUT(11, %r12, %r13, %ymm4);
	movq (24 * 8)(%r9), %r10;
	movq (25 * 8)(%r9), %r11;
	movq (26 * 8)(%r9), %r12;
	movq (27 * 8)(%r9), %r13;
	OCB_INPUT(12, %r10, %r11, %ymm3);
	OCB_INPUT(13, %r12, %r13, %ymm2);
	movq (28 * 8)(%r9), %r10;
	movq (29 * 8)(%r9), %r11;
	movq (30 * 8)(%r9), %r12;
	movq (31 * 8)(%r9), %r13;
	OCB_INPUT(14, %r10, %r11, %ymm1);
	OCB_INPUT(15, %r12, %r13, %ymm0);
#undef OCB_INPUT

	vextracti128 $1, %ymm13, %xmm15;
	vmovdqu64 %xmm14, (%rcx);
	vpxorq %xmm13, %xmm15, %xmm15;
	vmovdqu64 %xmm15, (%r8);

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %r10d;
	cmovel %r10d, %r8d; /* max */

	/* inpack16_pre: */
	vpbroadcastq (key_table)(CTX), %ymm15;
	vpshufb .Lpack_bswap rRIP, %ymm15, %ymm15;
	vpxorq %ymm0, %ymm15, %ymm0;
	vpxorq %ymm1, %ymm15, %ymm1;
	vpxorq %ymm2, %ymm15, %ymm2;
	vpxorq %ymm3, %ymm15, %ymm3;
	vpxorq %ymm4, %ymm15, %ymm4;
	vpxorq %ymm5, %ymm15, %ymm5;
	vpxorq %ymm6, %ymm15, %ymm6;
	vpxorq %ymm7, %ymm15, %ymm7;
	vpxorq %ymm8, %ymm15, %ymm8;
	vpxorq %ymm9, %ymm15, %ymm9;
	vpxorq %ymm10, %ymm15, %ymm10;
	vpxorq %ymm11, %ymm15, %ymm11;
	vpxorq %ymm12, %ymm15, %ymm12;
	vpxorq 13 * 32(%rax), %ymm15, %ymm13;
	vpxorq 14 * 32(%rax), %ymm15, %ymm14;
	vpxorq 15 * 32(%rax), %ymm15, %ymm15;

	call __camellia_enc_blk32;

	vpxorq 0 * 32(%rsi), %ymm7, %ymm7;
	vpxorq 1 * 32(%rsi), %ymm6, %ymm6;
	vpxorq 2 * 32(%rsi), %ymm5, %ymm5;
	vpxorq 3 * 32(%rsi), %ymm4, %ymm4;
	vpxorq 4 * 32(%rsi), %ymm3, %ymm3;
	vpxorq 5 * 32(%rsi), %ymm2, %ymm2;
	vpxorq 6 * 32(%rsi), %ymm1, %ymm1;
	vpxorq 7 * 32(%rsi), %ymm0, %ymm0;
	vpxorq 8 * 32(%rsi), %ymm15, %ymm15;
	vpxorq 9 * 32(%rsi), %ymm14, %ymm14;
	vpxorq 10 * 32(%rsi), %ymm13, %ymm13;
	vpxorq 11 * 32(%rsi), %ymm12, %ymm12;
	vpxorq 12 * 32(%rsi), %ymm11, %ymm11;
	vpxorq 13 * 32(%rsi), %ymm10, %ymm10;
	vpxorq 14 * 32(%rsi), %ymm9, %ymm9;
	vpxorq 15 * 32(%rsi), %ymm8, %ymm8;

	write_output(%ymm7, %ymm6, %ymm5, %ymm4, %ymm3, %ymm2, %ymm1, %ymm0,
		     %ymm15, %ymm14, %ymm13, %ymm12, %ymm11, %ymm10, %ymm9,
		     %ymm8, %rsi);

	vzeroall;

	movq (16 * 32 + 0 * 8)(%rsp), %r10;
	movq (16 * 32 + 1 * 8)(%rsp), %r11;
	movq (16 * 32 + 2 * 8)(%rsp), %r12;
	movq (16 * 32 + 3 * 8)(%rsp), %r13;
	CFI_RESTORE(%r10);
	CFI_RESTORE(%r11);
	CFI_RESTORE(%r12);
	CFI_RESTORE(%r13);

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_ocb_enc,.-_gcry_camellia_gfni_avx512_ocb_enc;)

.align 8
.globl _gcry_camellia_gfni_avx512_ocb_dec
ELF(.type   _gcry_camellia_gfni_avx512_ocb_dec,@function;)

_gcry_camellia_gfni_avx512_ocb_dec:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%rcx: offset
	 *	%r8 : checksum
	 *	%r9 : L pointers (void *L[32])
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	subq $(16 * 32 + 4 * 8), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	movq %r10, (16 * 32 + 0 * 8)(%rsp);
	movq %r11, (16 * 32 + 1 * 8)(%rsp);
	movq %r12, (16 * 32 + 2 * 8)(%rsp);
	movq %r13, (16 * 32 + 3 * 8)(%rsp);
	CFI_REG_ON_STACK(r10, 16 * 32 + 0 * 8);
	CFI_REG_ON_STACK(r11, 16 * 32 + 1 * 8);
	CFI_REG_ON_STACK(r12, 16 * 32 + 2 * 8);
	CFI_REG_ON_STACK(r13, 16 * 32 + 3 * 8);

	vmovdqu64 (%rcx), %xmm14;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* P_i = Offset_i xor DECIPHER(K, C_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu64 (n * 32)(%rdx), yreg; \
	  vpxorq (l0reg), %xmm14, %xmm15; \
	  vpxorq (l1reg), %xmm15, %xmm14; \
	  vinserti128 $1, %xmm14, %ymm15, %ymm15; \
	  vpxorq yreg, %ymm15, yreg; \
	  vmovdqu64 %ymm15, (n * 32)(%rsi);

	movq (0 * 8)(%r9), %r10;
	movq (1 * 8)(%r9), %r11;
	movq (2 * 8)(%r9), %r12;
	movq (3 * 8)(%r9), %r13;
	OCB_INPUT(0, %r10, %r11, %ymm0);
	vmovdqu64 %ymm0, (15 * 32)(%rax);
	OCB_INPUT(1, %r12, %r13, %ymm0);
	vmovdqu64 %ymm0, (14 * 32)(%rax);
	movq (4 * 8)(%r9), %r10;
	movq (5 * 8)(%r9), %r11;
	movq (6 * 8)(%r9), %r12;
	movq (7 * 8)(%r9), %r13;
	OCB_INPUT(2, %r10, %r11, %ymm13);
	OCB_INPUT(3, %r12, %r13, %ymm12);
	movq (8 * 8)(%r9), %r10;
	movq (9 * 8)(%r9), %r11;
	movq (10 * 8)(%r9), %r12;
	movq (11 * 8)(%r9), %r13;
	OCB_INPUT(4, %r10, %r11, %ymm11);
	OCB_INPUT(5, %r12, %r13, %ymm10);
	movq (12 * 8)(%r9), %r10;
	movq (13 * 8)(%r9), %r11;
	movq (14 * 8)(%r9), %r12;
	movq (15 * 8)(%r9), %r13;
	OCB_INPUT(6, %r10, %r11, %ymm9);
	OCB_INPUT(7, %r12, %r13, %ymm8);
	movq (16 * 8)(%r9), %r10;
	movq (17 * 8)(%r9), %r11;
	movq (18 * 8)(%r9), %r12;
	movq (19 * 8)(%r9), %r13;
	OCB_INPUT(8, %r10, %r11, %ymm7);
	OCB_INPUT(9, %r12, %r13, %ymm6);
	movq (20 * 8)(%r9), %r10;
	movq (21 * 8)(%r9), %r11;
	movq (22 * 8)(%r9), %r12;
	movq (23 * 8)(%r9), %r13;
	OCB_INPUT(10, %r10, %r11, %ymm5);
	OCB_INPUT(11, %r12, %r13, %ymm4);
	movq (24 * 8)(%r9), %r10;
	movq (25 * 8)(%r9), %r11;
	movq (26 * 8)(%r9), %r12;
	movq (27 * 8)(%r9), %r13;
	OCB_INPUT(12, %r10, %r11, %ymm3);
	OCB_INPUT(13, %r12, %r13, %ymm2);
	movq (28 * 8)(%r9), %r10;
	movq (29 * 8)(%r9), %r11;
	movq (30 * 8)(%r9), %r12;
	movq (31 * 8)(%r9), %r13;
	OCB_INPUT(14, %r10, %r11, %ymm1);
	OCB_INPUT(15, %r12, %r13, %ymm0);
#undef OCB_INPUT

	vmovdqu64 %xmm14, (%rcx);

	movq %r8, %r10;

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %r9d;
	cmovel %r9d, %r8d; /* max */

	/* inpack16_pre: */
	vpbroadcastq (key_table)(CTX, %r8, 8), %ymm15;
	vpshufb .Lpack_bswap rRIP, %ymm15, %ymm15;
	vpxorq %ymm0, %ymm15, %ymm0;
	vpxorq %ymm1, %ymm15, %ymm1;
	vpxorq %ymm2, %ymm15, %ymm2;
	vpxorq %ymm3, %ymm15, %ymm3;
	vpxorq %ymm4, %ymm15, %ymm4;
	vpxorq %ymm5, %ymm15, %ymm5;
	vpxorq %ymm6, %ymm15, %ymm6;
	vpxorq %ymm7, %ymm15, %ymm7;
	vpxorq %ymm8, %ymm15, %ymm8;
	vpxorq %ymm9, %ymm15, %ymm9;
	vpxorq %ymm10, %ymm15, %ymm10;
	vpxorq %ymm11, %ymm15, %ymm11;
	vpxorq %ymm12, %ymm15, %ymm12;
	vpxorq %ymm13, %ymm15, %ymm13;
	vpxorq 14 * 32(%rax), %ymm15, %ymm14;
	vpxorq 15 * 32(%rax), %ymm15, %ymm15;

	call __camellia_dec_blk32;

	vpxorq 0 * 32(%rsi), %ymm7, %ymm7;
	vpxorq 1 * 32(%rsi), %ymm6, %ymm6;
	vpxorq 2 * 32(%rsi), %ymm5, %ymm5;
	vpxorq 3 * 32(%rsi), %ymm4, %ymm4;
	vpxorq 4 * 32(%rsi), %ymm3, %ymm3;
	vpxorq 5 * 32(%rsi), %ymm2, %ymm2;
	vpxorq 6 * 32(%rsi), %ymm1, %ymm1;
	vpxorq 7 * 32(%rsi), %ymm0, %ymm0;
	vmovdqu64 %ymm7, (7 * 32)(%rax);
	vmovdqu64 %ymm6, (6 * 32)(%rax);
	vpxorq 8 * 32(%rsi), %ymm15, %ymm15;
	vpxorq 9 * 32(%rsi), %ymm14, %ymm14;
	vpxorq 10 * 32(%rsi), %ymm13, %ymm13;
	vpxorq 11 * 32(%rsi), %ymm12, %ymm12;
	vpxorq 12 * 32(%rsi), %ymm11, %ymm11;
	vpxorq 13 * 32(%rsi), %ymm10, %ymm10;
	vpxorq 14 * 32(%rsi), %ymm9, %ymm9;
	vpxorq 15 * 32(%rsi), %ymm8, %ymm8;

	/* Checksum_i = Checksum_{i-1} xor P_i  */

	vpxorq %ymm5, %ymm7, %ymm7;
	vpxorq %ymm4, %ymm6, %ymm6;
	vpxorq %ymm3, %ymm7, %ymm7;
	vpxorq %ymm2, %ymm6, %ymm6;
	vpxorq %ymm1, %ymm7, %ymm7;
	vpxorq %ymm0, %ymm6, %ymm6;
	vpxorq %ymm15, %ymm7, %ymm7;
	vpxorq %ymm14, %ymm6, %ymm6;
	vpxorq %ymm13, %ymm7, %ymm7;
	vpxorq %ymm12, %ymm6, %ymm6;
	vpxorq %ymm11, %ymm7, %ymm7;
	vpxorq %ymm10, %ymm6, %ymm6;
	vpxorq %ymm9, %ymm7, %ymm7;
	vpxorq %ymm8, %ymm6, %ymm6;
	vpxorq %ymm7, %ymm6, %ymm7;

	vextracti128 $1, %ymm7, %xmm6;
	vpxorq %xmm6, %xmm7, %xmm7;
	vpxorq (%r10), %xmm7, %xmm7;
	vmovdqu64 %xmm7, (%r10);

	vmovdqu64 7 * 32(%rax), %ymm7;
	vmovdqu64 6 * 32(%rax), %ymm6;

	write_output(%ymm7, %ymm6, %ymm5, %ymm4, %ymm3, %ymm2, %ymm1, %ymm0,
		     %ymm15, %ymm14, %ymm13, %ymm12, %ymm11, %ymm10, %ymm9,
		     %ymm8, %rsi);

	vzeroall;

	movq (16 * 32 + 0 * 8)(%rsp), %r10;
	movq (16 * 32 + 1 * 8)(%rsp), %r11;
	movq (16 * 32 + 2 * 8)(%rsp), %r12;
	movq (16 * 32 + 3 * 8)(%rsp), %r13;
	CFI_RESTORE(%r10);
	CFI_RESTORE(%r11);
	CFI_RESTORE(%r12);
	CFI_RESTORE(%r13);

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_ocb_dec,.-_gcry_camellia_gfni_avx512_ocb_dec;)

.align 8
.globl _gcry_camellia_gfni_avx512_ocb_auth
ELF(.type   _gcry_camellia_gfni_avx512_ocb_auth,@function;)

_gcry_camellia_gfni_avx512_ocb_auth:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: abuf (16 blocks)
	 *	%rdx: offset
	 *	%rcx: checksum
	 *	%r8 : L pointers (void *L[16])
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	subq $(16 * 32 + 4 * 8), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	movq %r10, (16 * 32 + 0 * 8)(%rsp);
	movq %r11, (16 * 32 + 1 * 8)(%rsp);
	movq %r12, (16 * 32 + 2 * 8)(%rsp);
	movq %r13, (16 * 32 + 3 * 8)(%rsp);
	CFI_REG_ON_STACK(r10, 16 * 32 + 0 * 8);
	CFI_REG_ON_STACK(r11, 16 * 32 + 1 * 8);
	CFI_REG_ON_STACK(r12, 16 * 32 + 2 * 8);
	CFI_REG_ON_STACK(r13, 16 * 32 + 3 * 8);

	vmovdqu64 (%rdx), %xmm14;

	/* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
	/* Checksum_i = Checksum_{i-1} xor P_i  */
	/* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */

#define OCB_INPUT(n, l0reg, l1reg, yreg) \
	  vmovdqu64 (n * 32)(%rsi), yreg; \
	  vpxorq (l0reg), %xmm14, %xmm15; \
	  vpxorq (l1reg), %xmm15, %xmm14; \
	  vinserti128 $1, %xmm14, %ymm15, %ymm15; \
	  vpxorq yreg, %ymm15, yreg;

	movq (0 * 8)(%r8), %r10;
	movq (1 * 8)(%r8), %r11;
	movq (2 * 8)(%r8), %r12;
	movq (3 * 8)(%r8), %r13;
	OCB_INPUT(0, %r10, %r11, %ymm0);
	vmovdqu64 %ymm0, (15 * 32)(%rax);
	OCB_INPUT(1, %r12, %r13, %ymm0);
	vmovdqu64 %ymm0, (14 * 32)(%rax);
	movq (4 * 8)(%r8), %r10;
	movq (5 * 8)(%r8), %r11;
	movq (6 * 8)(%r8), %r12;
	movq (7 * 8)(%r8), %r13;
	OCB_INPUT(2, %r10, %r11, %ymm13);
	OCB_INPUT(3, %r12, %r13, %ymm12);
	movq (8 * 8)(%r8), %r10;
	movq (9 * 8)(%r8), %r11;
	movq (10 * 8)(%r8), %r12;
	movq (11 * 8)(%r8), %r13;
	OCB_INPUT(4, %r10, %r11, %ymm11);
	OCB_INPUT(5, %r12, %r13, %ymm10);
	movq (12 * 8)(%r8), %r10;
	movq (13 * 8)(%r8), %r11;
	movq (14 * 8)(%r8), %r12;
	movq (15 * 8)(%r8), %r13;
	OCB_INPUT(6, %r10, %r11, %ymm9);
	OCB_INPUT(7, %r12, %r13, %ymm8);
	movq (16 * 8)(%r8), %r10;
	movq (17 * 8)(%r8), %r11;
	movq (18 * 8)(%r8), %r12;
	movq (19 * 8)(%r8), %r13;
	OCB_INPUT(8, %r10, %r11, %ymm7);
	OCB_INPUT(9, %r12, %r13, %ymm6);
	movq (20 * 8)(%r8), %r10;
	movq (21 * 8)(%r8), %r11;
	movq (22 * 8)(%r8), %r12;
	movq (23 * 8)(%r8), %r13;
	OCB_INPUT(10, %r10, %r11, %ymm5);
	OCB_INPUT(11, %r12, %r13, %ymm4);
	movq (24 * 8)(%r8), %r10;
	movq (25 * 8)(%r8), %r11;
	movq (26 * 8)(%r8), %r12;
	movq (27 * 8)(%r8), %r13;
	OCB_INPUT(12, %r10, %r11, %ymm3);
	OCB_INPUT(13, %r12, %r13, %ymm2);
	movq (28 * 8)(%r8), %r10;
	movq (29 * 8)(%r8), %r11;
	movq (30 * 8)(%r8), %r12;
	movq (31 * 8)(%r8), %r13;
	OCB_INPUT(14, %r10, %r11, %ymm1);
	OCB_INPUT(15, %r12, %r13, %ymm0);
#undef OCB_INPUT

	vmovdqu64 %xmm14, (%rdx);

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %r10d;
	cmovel %r10d, %r8d; /* max */

	movq %rcx, %r10;

	/* inpack16_pre: */
	vpbroadcastq (key_table)(CTX), %ymm15;
	vpshufb .Lpack_bswap rRIP, %ymm15, %ymm15;
	vpxorq %ymm0, %ymm15, %ymm0;
	vpxorq %ymm1, %ymm15, %ymm1;
	vpxorq %ymm2, %ymm15, %ymm2;
	vpxorq %ymm3, %ymm15, %ymm3;
	vpxorq %ymm4, %ymm15, %ymm4;
	vpxorq %ymm5, %ymm15, %ymm5;
	vpxorq %ymm6, %ymm15, %ymm6;
	vpxorq %ymm7, %ymm15, %ymm7;
	vpxorq %ymm8, %ymm15, %ymm8;
	vpxorq %ymm9, %ymm15, %ymm9;
	vpxorq %ymm10, %ymm15, %ymm10;
	vpxorq %ymm11, %ymm15, %ymm11;
	vpxorq %ymm12, %ymm15, %ymm12;
	vpxorq %ymm13, %ymm15, %ymm13;
	vpxorq 14 * 32(%rax), %ymm15, %ymm14;
	vpxorq 15 * 32(%rax), %ymm15, %ymm15;

	call __camellia_enc_blk32;

	vpxorq %ymm7, %ymm6, %ymm6;
	vpxorq %ymm5, %ymm4, %ymm4;
	vpxorq %ymm3, %ymm2, %ymm2;
	vpxorq %ymm1, %ymm0, %ymm0;
	vpxorq %ymm15, %ymm14, %ymm14;
	vpxorq %ymm13, %ymm12, %ymm12;
	vpxorq %ymm11, %ymm10, %ymm10;
	vpxorq %ymm9, %ymm8, %ymm8;

	vpxorq %ymm6, %ymm4, %ymm4;
	vpxorq %ymm2, %ymm0, %ymm0;
	vpxorq %ymm14, %ymm12, %ymm12;
	vpxorq %ymm10, %ymm8, %ymm8;

	vpxorq %ymm4, %ymm0, %ymm0;
	vpxorq %ymm12, %ymm8, %ymm8;

	vpxorq %ymm0, %ymm8, %ymm0;

	vextracti128 $1, %ymm0, %xmm1;
	vpxorq (%r10), %xmm0, %xmm0;
	vpxorq %xmm0, %xmm1, %xmm0;
	vmovdqu64 %xmm0, (%r10);

	vzeroall;

	movq (16 * 32 + 0 * 8)(%rsp), %r10;
	movq (16 * 32 + 1 * 8)(%rsp), %r11;
	movq (16 * 32 + 2 * 8)(%rsp), %r12;
	movq (16 * 32 + 3 * 8)(%rsp), %r13;
	CFI_RESTORE(%r10);
	CFI_RESTORE(%r11);
	CFI_RESTORE(%r12);
	CFI_RESTORE(%r13);

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_ocb_auth,.-_gcry_camellia_gfni_avx512_ocb_auth;)

.align 8
.globl _gcry_camellia_gfni_avx512_enc_blk1_32
ELF(.type   _gcry_camellia_gfni_avx512_enc_blk1_32,@function;)

_gcry_camellia_gfni_avx512_enc_blk1_32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%ecx: nblocks (1 to 32)
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	movl %ecx, %r9d;

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %eax;
	cmovel %eax, %r8d; /* max */

	subq $(16 * 32), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	cmpl $31, %ecx;
	vpxorq %xmm0, %xmm0, %xmm0;
	ja 1f;
	jb 2f;
	  vmovdqu64 15 * 32(%rdx), %xmm0;
	  jmp 2f;
	1:
	  vmovdqu64 15 * 32(%rdx), %ymm0;
	2:
	  vmovdqu64 %ymm0, (%rax);

	vpbroadcastq (key_table)(CTX), %ymm0;
	vpshufb .Lpack_bswap rRIP, %ymm0, %ymm0;

#define LOAD_INPUT(offset, ymm) \
	cmpl $(1 + 2 * (offset)), %ecx; \
	jb 2f; \
	ja 1f; \
	  vmovdqu64 (offset) * 32(%rdx), %ymm##_x; \
	  vpxorq %ymm0, %ymm, %ymm; \
	  jmp 2f; \
	1: \
	  vpxorq (offset) * 32(%rdx), %ymm0, %ymm;

	LOAD_INPUT(0, ymm15);
	LOAD_INPUT(1, ymm14);
	LOAD_INPUT(2, ymm13);
	LOAD_INPUT(3, ymm12);
	LOAD_INPUT(4, ymm11);
	LOAD_INPUT(5, ymm10);
	LOAD_INPUT(6, ymm9);
	LOAD_INPUT(7, ymm8);
	LOAD_INPUT(8, ymm7);
	LOAD_INPUT(9, ymm6);
	LOAD_INPUT(10, ymm5);
	LOAD_INPUT(11, ymm4);
	LOAD_INPUT(12, ymm3);
	LOAD_INPUT(13, ymm2);
	LOAD_INPUT(14, ymm1);
	vpxorq (%rax), %ymm0, %ymm0;

2:
	call __camellia_enc_blk32;

#define STORE_OUTPUT(ymm, offset) \
	cmpl $(1 + 2 * (offset)), %r9d; \
	jb 2f; \
	ja 1f; \
	  vmovdqu64 %ymm##_x, (offset) * 32(%rsi); \
	  jmp 2f; \
	1: \
	  vmovdqu64 %ymm, (offset) * 32(%rsi);

	STORE_OUTPUT(ymm7, 0);
	STORE_OUTPUT(ymm6, 1);
	STORE_OUTPUT(ymm5, 2);
	STORE_OUTPUT(ymm4, 3);
	STORE_OUTPUT(ymm3, 4);
	STORE_OUTPUT(ymm2, 5);
	STORE_OUTPUT(ymm1, 6);
	STORE_OUTPUT(ymm0, 7);
	STORE_OUTPUT(ymm15, 8);
	STORE_OUTPUT(ymm14, 9);
	STORE_OUTPUT(ymm13, 10);
	STORE_OUTPUT(ymm12, 11);
	STORE_OUTPUT(ymm11, 12);
	STORE_OUTPUT(ymm10, 13);
	STORE_OUTPUT(ymm9, 14);
	STORE_OUTPUT(ymm8, 15);

2:
	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_enc_blk1_32,.-_gcry_camellia_gfni_avx512_enc_blk1_32;)

.align 8
.globl _gcry_camellia_gfni_avx512_dec_blk1_32
ELF(.type   _gcry_camellia_gfni_avx512_dec_blk1_32,@function;)

_gcry_camellia_gfni_avx512_dec_blk1_32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%ecx: nblocks (1 to 32)
	 */
	CFI_STARTPROC();

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	movl %ecx, %r9d;

	cmpl $128, key_bitlength(CTX);
	movl $32, %r8d;
	movl $24, %eax;
	cmovel %eax, %r8d; /* max */

	subq $(16 * 32), %rsp;
	andq $~63, %rsp;
	movq %rsp, %rax;

	cmpl $31, %ecx;
	vpxorq %xmm0, %xmm0, %xmm0;
	ja 1f;
	jb 2f;
	  vmovdqu64 15 * 32(%rdx), %xmm0;
	  jmp 2f;
	1:
	  vmovdqu64 15 * 32(%rdx), %ymm0;
	2:
	  vmovdqu64 %ymm0, (%rax);

	vpbroadcastq (key_table)(CTX, %r8, 8), %ymm0;
	vpshufb .Lpack_bswap rRIP, %ymm0, %ymm0;

	LOAD_INPUT(0, ymm15);
	LOAD_INPUT(1, ymm14);
	LOAD_INPUT(2, ymm13);
	LOAD_INPUT(3, ymm12);
	LOAD_INPUT(4, ymm11);
	LOAD_INPUT(5, ymm10);
	LOAD_INPUT(6, ymm9);
	LOAD_INPUT(7, ymm8);
	LOAD_INPUT(8, ymm7);
	LOAD_INPUT(9, ymm6);
	LOAD_INPUT(10, ymm5);
	LOAD_INPUT(11, ymm4);
	LOAD_INPUT(12, ymm3);
	LOAD_INPUT(13, ymm2);
	LOAD_INPUT(14, ymm1);
	vpxorq (%rax), %ymm0, %ymm0;

2:
	call __camellia_dec_blk32;

	STORE_OUTPUT(ymm7, 0);
	STORE_OUTPUT(ymm6, 1);
	STORE_OUTPUT(ymm5, 2);
	STORE_OUTPUT(ymm4, 3);
	STORE_OUTPUT(ymm3, 4);
	STORE_OUTPUT(ymm2, 5);
	STORE_OUTPUT(ymm1, 6);
	STORE_OUTPUT(ymm0, 7);
	STORE_OUTPUT(ymm15, 8);
	STORE_OUTPUT(ymm14, 9);
	STORE_OUTPUT(ymm13, 10);
	STORE_OUTPUT(ymm12, 11);
	STORE_OUTPUT(ymm11, 12);
	STORE_OUTPUT(ymm10, 13);
	STORE_OUTPUT(ymm9, 14);
	STORE_OUTPUT(ymm8, 15);

2:
	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_dec_blk1_32,.-_gcry_camellia_gfni_avx512_dec_blk1_32;)
#endif

#endif /* defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT) */
#endif /* __x86_64 */
