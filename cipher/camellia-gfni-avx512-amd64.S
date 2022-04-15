/* camellia-gfni-avx512-amd64.S  -  GFNI/AVX512 implementation of Camellia cipher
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
  1-way camellia with AVX512 & GFNI
 **********************************************************************/

.text
.align 64

_gcry_camellia_gfni_avx512__constants:
ELF(.type   _gcry_camellia_gfni_avx512__constants,@object;)

/* Pre-filters and post-filters bit-matrixes for Camellia sboxes s1, s2, s3
 * and s4.
 *   See http://urn.fi/URN:NBN:fi:oulu-201305311409, pages 43-48.
 *
 * Pre-filters are directly from above source, "θ₁"/"θ₄". Post-filters are
 * combination of function "A" (AES SubBytes affine transformation) and
 * "ψ₁"/"ψ₂"/"ψ₃".
 */

.Lpre_filter_bitmatrix_s1_s2_s3_s4:
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))
	/* Bit-matrix from "θ₄(x)" function: */
	.quad BM8X8(BV8(1, 1, 0, 1, 1, 0, 1, 1),
		    BV8(0, 1, 1, 0, 0, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 0, 0, 0),
		    BV8(0, 1, 0, 0, 1, 0, 0, 1),
		    BV8(0, 1, 0, 1, 1, 0, 0, 0),
		    BV8(0, 0, 0, 0, 1, 1, 0, 1))

.Lpre_filter_bitmatrix_s2_s3_s4_s1:
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))
	/* Bit-matrix from "θ₄(x)" function: */
	.quad BM8X8(BV8(1, 1, 0, 1, 1, 0, 1, 1),
		    BV8(0, 1, 1, 0, 0, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 0, 0, 0),
		    BV8(0, 1, 0, 0, 1, 0, 0, 1),
		    BV8(0, 1, 0, 1, 1, 0, 0, 0),
		    BV8(0, 0, 0, 0, 1, 1, 0, 1))
	/* Bit-matrix from "θ₁(x)" function: */
	.quad BM8X8(BV8(1, 1, 1, 0, 1, 1, 0, 1),
		    BV8(0, 0, 1, 1, 0, 0, 1, 0),
		    BV8(1, 1, 0, 1, 0, 0, 0, 0),
		    BV8(1, 0, 1, 1, 0, 0, 1, 1),
		    BV8(0, 0, 0, 0, 1, 1, 0, 0),
		    BV8(1, 0, 1, 0, 0, 1, 0, 0),
		    BV8(0, 0, 1, 0, 1, 1, 0, 0),
		    BV8(1, 0, 0, 0, 0, 1, 1, 0))

.Lpost_filter_bitmatrix_s1_s2_s3_s4:
	/* Bit-matrix from "ψ₁(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0))
	/* Bit-matrix from "ψ₂(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1))
	/* Bit-matrix from "ψ₃(A(x))" function: */
	.quad BM8X8(BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1))
	/* Bit-matrix from "ψ₁(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0))

.Lpost_filter_bitmatrix_s2_s3_s4_s1:
	/* Bit-matrix from "ψ₂(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1))
	/* Bit-matrix from "ψ₃(A(x))" function: */
	.quad BM8X8(BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0),
		    BV8(0, 0, 0, 0, 0, 0, 0, 1))
	/* Bit-matrix from "ψ₁(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0))
	/* Bit-matrix from "ψ₁(A(x))" function: */
	.quad BM8X8(BV8(0, 0, 0, 0, 0, 0, 0, 1),
		    BV8(0, 1, 1, 0, 0, 1, 1, 0),
		    BV8(1, 0, 1, 1, 1, 1, 1, 0),
		    BV8(0, 0, 0, 1, 1, 0, 1, 1),
		    BV8(1, 0, 0, 0, 1, 1, 1, 0),
		    BV8(0, 1, 0, 1, 1, 1, 1, 0),
		    BV8(0, 1, 1, 1, 1, 1, 1, 1),
		    BV8(0, 0, 0, 1, 1, 1, 0, 0))

.Lpost_filter_constant_s1234:
	.byte post_filter_constant_s14, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s2, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s3, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s14, 0
	.byte 0, 0, 0, 0, 0, 0

.Lpost_filter_constant_s2341:
	.byte post_filter_constant_s2, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s3, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s14, 0
	.byte 0, 0, 0, 0, 0, 0
	.byte post_filter_constant_s14, 0
	.byte 0, 0, 0, 0, 0, 0

	/* from: [a0,b0,c0,d0,e0,f0,g0,h0], [a1,b1,c1,d1,e1,f1,g1,h1],
	         [a2,b2,c2,d2,e2,f2,g2,h2], [a3,b3,c3,d3,e3,f3,g3,h3]
	   to:   [a3,a2,a1,a0], [b3,b2,b1,b0], [c3,c2,c1,c0], [d3,d2,d1,d0],
	         [e3,e2,e1,e0], [f3,f2,f1,f0], [g3,g2,g1,g0], [h3,h2,h1,h0] */
.Lperm_qb_to_le32:
#define QB(q, b) ((q)*8 + (b))
	.byte QB(3, 0), QB(2, 0), QB(1, 0), QB(0, 0)
	.byte QB(3, 1), QB(2, 1), QB(1, 1), QB(0, 1)
	.byte QB(3, 2), QB(2, 2), QB(1, 2), QB(0, 2)
	.byte QB(3, 3), QB(2, 3), QB(1, 3), QB(0, 3)
	.byte QB(3, 4), QB(2, 4), QB(1, 4), QB(0, 4)
	.byte QB(3, 5), QB(2, 5), QB(1, 5), QB(0, 5)
	.byte QB(3, 6), QB(2, 6), QB(1, 6), QB(0, 6)
	.byte QB(3, 7), QB(2, 7), QB(1, 7), QB(0, 7)
#undef QB

	/* from: [a3,a2,a1,a0], [b3,b2,b1,b0], [c3,c2,c1,c0], [d3,d2,d1,d0],
	         [e3,e2,e1,e0], [f3,f2,f1,f0], [g3,g2,g1,g0], [h3,h2,h1,h0]
	   to:   [a0,b0,c0,d0,e0,f0,g0,h0], [a1,b1,c1,d1,e1,f1,g1,h1],
	         [a2,b2,c2,d2,e2,f2,g2,h2], [a3,b3,c3,d3,e3,f3,g3,h3] */
.Lperm_le32_to_qb:
#define WB(w, b) ((w)*4 + (b))
	.byte WB(0, 3), WB(1, 3), WB(2, 3), WB(3, 3), WB(4, 3), WB(5, 3), WB(6, 3), WB(7, 3)
	.byte WB(0, 2), WB(1, 2), WB(2, 2), WB(3, 2), WB(4, 2), WB(5, 2), WB(6, 2), WB(7, 2)
	.byte WB(0, 1), WB(1, 1), WB(2, 1), WB(3, 1), WB(4, 1), WB(5, 1), WB(6, 1), WB(7, 1)
	.byte WB(0, 0), WB(1, 0), WB(2, 0), WB(3, 0), WB(4, 0), WB(5, 0), WB(6, 0), WB(7, 0)
#undef WB

	/* from: [a0,a1,a2,a3], [a4,a5,a6,a7], [a0,a1,a2,a3], [a4,a5,a6,a7],
	         [a0,a1,a2,a3], [a4,a5,a6,a7], [a0,a1,a2,a3], [a4,a5,a6,a7]
	   to:   [a3,a3,a3,a3,a3,a3,a3,a3], [a2,a2,a2,a2,a2,a2,a2,a2]
	         [a1,a1,a1,a1,a1,a1,a1,a1], [a0,a0,a0,a0,a0,a0,a0,a0] */
.Lf_keyl_pshufb:
	.byte 3,3,3,3,3,3,3,3, 2,2,2,2,2,2,2,2
	.byte 1,1,1,1,1,1,1,1, 0,0,0,0,0,0,0,0

	/* from: [a0,a1,a2,a3], [a4,a5,a6,a7], [a0,a1,a2,a3], [a4,a5,a6,a7],
	         [a0,a1,a2,a3], [a4,a5,a6,a7], [a0,a1,a2,a3], [a4,a5,a6,a7]
	   to:   [a7,a7,a7,a7,a7,a7,a7,a7], [a6,a6,a6,a6,a6,a6,a6,a6]
	         [a5,a5,a5,a5,a5,a5,a5,a5], [a4,a4,a4,a4,a4,a4,a4,a4] */
.Lf_keyr_pshufb:
	.byte 7,7,7,7,7,7,7,7, 6,6,6,6,6,6,6,6
	.byte 5,5,5,5,5,5,5,5, 4,4,4,4,4,4,4,4

ELF(.size _gcry_camellia_gfni_avx512__constants,.-_gcry_camellia_gfni_avx512__constants;)

.align 8
.globl _gcry_camellia_gfni_avx512_crypt1
ELF(.type   _gcry_camellia_gfni_avx512_crypt1,@function;)

_gcry_camellia_gfni_avx512_crypt1:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (1 block)
	 *	%rdx: src (1 block)
	 *	%ecx: encrypt (boolean)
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

	testl %ecx, %ecx;
	leaq (CTX, %r8, 8), %r9;
	cmovneq CTX, %r9; /* key pos */

	shll $4, %ecx; /* decrypt=0, encrypt=16 */
	leal -8(%ecx), %ecx; /* decrypt=-8, encrypt=8 */

#define kmask_sp1110 %k1
#define kmask_sp0222 %k2
#define kmask_sp3033 %k3
#define kmask_sp4404 %k4

	movl $0b0111, %eax;
	kmovw %eax, kmask_sp1110;
	movl $0b1110, %eax;
	kmovw %eax, kmask_sp0222;
	movl $0b1101, %eax;
	kmovw %eax, kmask_sp3033;
	movl $0b1011, %eax;
	kmovw %eax, kmask_sp4404;

#define ymm_f_keyl_pshufb %ymm12
#define ymm_f_keyr_pshufb %ymm13
#define ymm_pre_filter_bitmatrix_s1_s2_s3_s4 %ymm16
#define ymm_pre_filter_bitmatrix_s2_s3_s4_s1 %ymm17
#define ymm_post_filter_bitmatrix_s1_s2_s3_s4 %ymm18
#define ymm_post_filter_bitmatrix_s2_s3_s4_s1 %ymm19
#define ymm_perm_qb_to_le32 %ymm20
#define ymm_perm_le32_to_qb %ymm21
	vmovdqa .Lf_keyl_pshufb rRIP, ymm_f_keyl_pshufb;
	vmovdqa .Lf_keyr_pshufb rRIP, ymm_f_keyr_pshufb;
	vmovdqa32 .Lpre_filter_bitmatrix_s1_s2_s3_s4 rRIP, ymm_pre_filter_bitmatrix_s1_s2_s3_s4;
	vmovdqa32 .Lpre_filter_bitmatrix_s2_s3_s4_s1 rRIP, ymm_pre_filter_bitmatrix_s2_s3_s4_s1;
	vmovdqa32 .Lpost_filter_bitmatrix_s1_s2_s3_s4 rRIP, ymm_post_filter_bitmatrix_s1_s2_s3_s4;
	vmovdqa32 .Lpost_filter_bitmatrix_s2_s3_s4_s1 rRIP, ymm_post_filter_bitmatrix_s2_s3_s4_s1;
	vmovdqa32 .Lperm_qb_to_le32 rRIP, ymm_perm_qb_to_le32;
	vmovdqa32 .Lperm_le32_to_qb rRIP, ymm_perm_le32_to_qb;

	/* Load input block to YMM0:YMM1:YMM2:YMM3.
	 * Block bytes are grouped in following way for GFNI instructions:
	 *   input buffer: a0, a1, a2, ..., a7, b0, b1, b2, ..., b7
	 *   YMM0: a0, --, --, --, --, --, --, --, a1, --, --, --, --, --, --, --,
	 *         a2, --, --, --, --, --, --, --, a3, --, --, --, --, --, --, --
	 *   YMM1: a4, --, --, --, --, --, --, --, a5, --, --, --, --, --, --, --,
	 *         a6, --, --, --, --, --, --, --, a7, --, --, --, --, --, --, --
	 *   YMM2: b0, --, --, --, --, --, --, --, b1, --, --, --, --, --, --, --,
	 *         b2, --, --, --, --, --, --, --, b3, --, --, --, --, --, --, --
	 *   YMM1: b4, --, --, --, --, --, --, --, b5, --, --, --, --, --, --, --,
	 *         b6, --, --, --, --, --, --, --, b7, --, --, --, --, --, --, --
	 *
	 * Round function applies sboxes on YMM registers as:
	 *   YMM0/YMM2: [sbox1, 8 bytes], [sbox2 8 bytes], [sbox3, 8 bytes], [sbox4, 8 bytes]
	 *   YMM1/YMM3: [sbox2, 8 bytes], [sbox3 8 bytes], [sbox4, 8 bytes], [sbox1, 8 bytes]
	 */
	vpmovzxbq 0(%rdx), %ymm0;
	vpmovzxbq 4(%rdx), %ymm1;
	vpmovzxbq 8(%rdx), %ymm2;
	vpmovzxbq 12(%rdx), %ymm3;

	/* Input whitening */
	vpbroadcastq (%r9), %ymm5;
	leaq (%r9, %rcx), %r9;
	vpshufb ymm_f_keyl_pshufb, %ymm5, %ymm4;
	vpshufb ymm_f_keyr_pshufb, %ymm5, %ymm5;
	vpxor %ymm4, %ymm0, %ymm0;
	vpxor %ymm5, %ymm1, %ymm1;

	/* If encrypting, add 8 to key pointer. */
	cmpl $0, %ecx;
	leaq (%r9, %rcx), %rax;
	cmovaq %rax, %r9;

#define camellia_f(XL, XR, YL, YR) \
	vpbroadcastq (%r9), %ymm15; \
	leaq (%r9, %rcx), %r9; \
	vpshufb ymm_f_keyl_pshufb, %ymm15, %ymm14; \
	vpshufb ymm_f_keyr_pshufb, %ymm15, %ymm15; \
	vgf2p8affineqb $(pre_filter_constant_s1234), ymm_pre_filter_bitmatrix_s1_s2_s3_s4, XL, %ymm4; \
	vgf2p8affineqb $(pre_filter_constant_s1234), ymm_pre_filter_bitmatrix_s2_s3_s4_s1, XR, %ymm5; \
	vgf2p8affineinvqb $0, ymm_post_filter_bitmatrix_s1_s2_s3_s4, %ymm4, %ymm4; \
	vgf2p8affineinvqb $0, ymm_post_filter_bitmatrix_s2_s3_s4_s1, %ymm5, %ymm5; \
	vpxor .Lpost_filter_constant_s1234 rRIP, %ymm4, %ymm4; \
	vpxor .Lpost_filter_constant_s2341 rRIP, %ymm5, %ymm5; \
	vpermq $0b00000000, %ymm4, %ymm6{kmask_sp1110}{z}; \
	vpermq $0b11111111, %ymm5, %ymm7{kmask_sp1110}{z}; \
	vpermq $0b01010101, %ymm4, %ymm8{kmask_sp0222}{z}; \
	vpermq $0b00000000, %ymm5, %ymm9{kmask_sp0222}{z}; \
	vpxor %ymm8, %ymm6, %ymm6; \
	vpxor %ymm9, %ymm7, %ymm7; \
	vpermq $0b10101010, %ymm4, %ymm8{kmask_sp3033}{z}; \
	vpermq $0b01010101, %ymm5, %ymm9{kmask_sp3033}{z}; \
	vpermq $0b11111111, %ymm4, %ymm4{kmask_sp4404}{z}; \
	vpermq $0b10101010, %ymm5, %ymm5{kmask_sp4404}{z}; \
	vpternlogq $0x96, %ymm8, %ymm6, %ymm4; \
	vpternlogq $0x96, %ymm9, %ymm7, %ymm5; \
	vpermq $0b10010011, %ymm4, %ymm7; \
	vpxor %ymm5, %ymm4, %ymm6; \
	vpxor %ymm6, %ymm7, %ymm7; \
	vpternlogq $0x96, %ymm6, %ymm14, YL; \
	vpternlogq $0x96, %ymm7, %ymm15, YR;

#define camellia_fl(XL, XR) \
	vpbroadcastd (%r9), %ymm6; \
	vpbroadcastd 4(%r9), %ymm7; \
	leaq (%r9, %rcx), %r9; \
	vpermb XL, ymm_perm_qb_to_le32, XL; \
	vpermb XR, ymm_perm_qb_to_le32, XR; \
	vpand XL, %ymm6, %ymm6; \
	vprold $1, %ymm6, %ymm6; \
	vpxor %ymm6, XR, XR; \
	vpor XR, %ymm7, %ymm7; \
	vpxor %ymm7, XL, XL; \
	vpermb XL, ymm_perm_le32_to_qb, XL; \
	vpermb XR, ymm_perm_le32_to_qb, XR;

#define camellia_flinv(XL, XR) \
	vpbroadcastd (%r9), %ymm6; \
	vpbroadcastd 4(%r9), %ymm7; \
	leaq (%r9, %rcx), %r9; \
	vpermb XL, ymm_perm_qb_to_le32, XL; \
	vpermb XR, ymm_perm_qb_to_le32, XR; \
	vpor XR, %ymm7, %ymm7; \
	vpxor %ymm7, XL, XL; \
	vpand XL, %ymm6, %ymm6; \
	vprold $1, %ymm6, %ymm6; \
	vpxor %ymm6, XR, XR; \
	vpermb XL, ymm_perm_le32_to_qb, XL; \
	vpermb XR, ymm_perm_le32_to_qb, XR;

.Loop_crypt1:
	camellia_f(%ymm0, %ymm1, %ymm2, %ymm3);
	camellia_f(%ymm2, %ymm3, %ymm0, %ymm1);
	camellia_f(%ymm0, %ymm1, %ymm2, %ymm3);
	camellia_f(%ymm2, %ymm3, %ymm0, %ymm1);
	camellia_f(%ymm0, %ymm1, %ymm2, %ymm3);
	camellia_f(%ymm2, %ymm3, %ymm0, %ymm1);

	subl $8, %r8d;
	jz .Ldone_crypt1;

	camellia_fl(%ymm0, %ymm1);
	camellia_flinv(%ymm2, %ymm3);

	jmp .Loop_crypt1;

.Ldone_crypt1:
	/* If decrypting, subtract 8 from key pointer. */
	cmpl $0, %ecx;
	leaq (%r9, %rcx), %rax;
	cmovbq %rax, %r9;

	/* Output whitening */
	vpbroadcastq (%r9), %ymm5;
	vpshufb ymm_f_keyl_pshufb, %ymm5, %ymm4;
	vpshufb ymm_f_keyr_pshufb, %ymm5, %ymm5;
	vpxor %ymm4, %ymm2, %ymm2;
	vpxor %ymm5, %ymm3, %ymm3;

	/* Swap sides for output */
	vpmovqb %ymm2, (%rsi);
	vpmovqb %ymm3, 4(%rsi);
	vpmovqb %ymm0, 8(%rsi);
	vpmovqb %ymm1, 12(%rsi);

#define clear_vec4(v0,v1,v2,v3) \
	vpxord v0, v0, v0; \
	vpxord v1, v1, v1; \
	vpxord v2, v2, v2; \
	vpxord v3, v3, v3;

#define clear_zmm16_zmm31() \
	clear_vec4(%xmm16, %xmm20, %xmm24, %xmm28); \
	clear_vec4(%xmm17, %xmm21, %xmm25, %xmm29); \
	clear_vec4(%xmm18, %xmm22, %xmm26, %xmm30); \
	clear_vec4(%xmm19, %xmm23, %xmm27, %xmm31);

	xorl %eax, %eax;
	clear_zmm16_zmm31();
	kmovw %eax, kmask_sp1110;
	kmovw %eax, kmask_sp0222;
	kmovw %eax, kmask_sp3033;
	kmovw %eax, kmask_sp4404;
	vzeroall;

	leave;
	CFI_LEAVE();
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_camellia_gfni_avx512_crypt1,.-_gcry_camellia_gfni_avx512_crypt1;)

#endif /*defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT)*/
#endif /*__x86_64*/
