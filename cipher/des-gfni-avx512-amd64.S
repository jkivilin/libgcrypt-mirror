/* des-gfni-avx512-amd64.S - GFNI/AVX512 implementation of 3DES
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

#include <config.h>

#ifdef __x86_64
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(ENABLE_GFNI_SUPPORT) && defined(ENABLE_AVX512_SUPPORT)

#include "asm-common-amd64.h"

/* struct des3_gfni_avx512_keys: */
#define KEYS_kc 0
#define KEYS_fix (KEYS_kc + 48 * 8 * 4)
#define KEYS_exitfix (KEYS_fix + 3 * 8 * 4)

/* register macros */
#define CTX %rdi
#define RKC %rax
#define RKCEND %r10
#define RKCPASS %r11

#define RL0 %zmm0
#define RL1 %zmm1
#define RL2 %zmm2
#define RL3 %zmm3
#define RL4 %zmm4
#define RL5 %zmm5
#define RL6 %zmm6
#define RL7 %zmm7
#define RR0 %zmm8
#define RR1 %zmm9
#define RR2 %zmm10
#define RR3 %zmm11
#define RR4 %zmm12
#define RR5 %zmm13
#define RR6 %zmm14
#define RR7 %zmm15

#define RP0 %zmm16
#define RP1 %zmm17
#define RP2 %zmm18
#define RP3 %zmm19

#define RT0 %zmm20
#define RT1 %zmm21
#define RT2 %zmm22
#define RT3 %zmm23
#define RT4 %zmm24
#define RT5 %zmm25
#define RT6 %zmm26
#define RT7 %zmm27
#define RT8 %zmm28
#define RT9 %zmm29
#define RT10 %zmm30
#define RT11 %zmm31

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
	vzeroall; \
	clear_zmm16_zmm31()

#define gf_mat(mat, x, out) \
	vgf2p8affineqb $0, mat rRIP {1to8}, x, out

/* 8x8 transpose of 64-bit elements; output in t0..t7. */
#define transpose_8x8_q(a0, a1, a2, a3, a4, a5, a6, a7, \
			t0, t1, t2, t3, t4, t5, t6, t7) \
	vpunpcklqdq a1, a0, t0; \
	vpunpckhqdq a1, a0, t1; \
	vpunpcklqdq a3, a2, t2; \
	vpunpckhqdq a3, a2, t3; \
	vpunpcklqdq a5, a4, t4; \
	vpunpckhqdq a5, a4, t5; \
	vpunpcklqdq a7, a6, t6; \
	vpunpckhqdq a7, a6, t7; \
	\
	vshufi64x2 $0x88, t2, t0, a0; \
	vshufi64x2 $0xdd, t2, t0, a1; \
	vshufi64x2 $0x88, t3, t1, a2; \
	vshufi64x2 $0xdd, t3, t1, a3; \
	vshufi64x2 $0x88, t6, t4, a4; \
	vshufi64x2 $0xdd, t6, t4, a5; \
	vshufi64x2 $0x88, t7, t5, a6; \
	vshufi64x2 $0xdd, t7, t5, a7; \
	\
	vshufi64x2 $0x88, a4, a0, t0; \
	vshufi64x2 $0xdd, a4, a0, t4; \
	vshufi64x2 $0x88, a5, a1, t2; \
	vshufi64x2 $0xdd, a5, a1, t6; \
	vshufi64x2 $0x88, a6, a2, t1; \
	vshufi64x2 $0xdd, a6, a2, t5; \
	vshufi64x2 $0x88, a7, a3, t3; \
	vshufi64x2 $0xdd, a7, a3, t7

/**********************************************************************
  round macros
 **********************************************************************/

#define KC(kc, slot) ((kc) + 4 * (slot))(RKC){1to16}

/* p = (S_a(sa) | S_b(sb)) ^ kc */
#define lookup_pair(sa, a, sb, b, p, kc, slot) \
	vpermb .Lsbox + 64 * (a) rRIP, sa, p; \
	vpermb .Lsbox + 64 * (b) rRIP, sb, RT0; \
	vpternlogd $0x56, KC(kc, slot), RT0, p

#define upd4(d, m0, m1, m2, m3, t0, t1, t2, t3) \
	gf_mat(m0, RP0, t0); \
	gf_mat(m1, RP1, t1); \
	gf_mat(m2, RP2, t2); \
	gf_mat(m3, RP3, t3); \
	vpternlogq $0x96, t1, t0, d; \
	vpternlogq $0x96, t3, t2, d

#define upd4k(d, m0, m1, m2, m3, t0, t1, t2, t3, kc, slot) \
	vpxord KC(kc, slot), d, d; \
	upd4(d, m0, m1, m2, m3, t0, t1, t2, t3)

#define upd3(d, pa, ma, pb, mb, pc, mc, t0, t1, t2) \
	gf_mat(ma, pa, t0); \
	gf_mat(mb, pb, t1); \
	gf_mat(mc, pc, t2); \
	vpternlogq $0x96, t1, t0, d; \
	vpxorq t2, d, d

#define upd3k(d, pa, ma, pb, mb, pc, mc, t0, t1, t2, kc, slot) \
	gf_mat(ma, pa, t0); \
	gf_mat(mb, pb, t1); \
	gf_mat(mc, pc, t2); \
	vpternlogd $0x96, KC(kc, slot), t0, d; \
	vpternlogq $0x96, t2, t1, d

/* One DES round: d ^= E(P(S(s))), with pre-keyed d and s. Targets are
 * updated in S-box pair order of next round's lookups. */
#define des_round(d0, d1, d2, d3, d4, d5, d6, d7, \
		  s0, s1, s2, s3, s4, s5, s6, s7, kc) \
	lookup_pair(s0, 0, s1, 1, RP0, kc, 0); \
	lookup_pair(s2, 2, s7, 7, RP1, kc, 1); \
	lookup_pair(s3, 3, s5, 5, RP2, kc, 2); \
	lookup_pair(s4, 4, s6, 6, RP3, kc, 3); \
	\
	upd4k(d0, .Lrm0_0, .Lrm1_0, .Lrm2_0, .Lrm3_0, \
	      RT0, RT1, RT2, RT3, kc, 4); \
	upd4(d1, .Lrm0_1, .Lrm1_1, .Lrm2_1, .Lrm3_1, \
	     RT4, RT5, RT6, RT7); \
	upd3k(d2, RP0, .Lrm0_2, RP2, .Lrm2_2, RP3, .Lrm3_2, \
	      RT8, RT9, RT10, kc, 5); \
	upd4(d7, .Lrm0_7, .Lrm1_7, .Lrm2_7, .Lrm3_7, \
	     RT0, RT1, RT2, RT3); \
	upd3(d3, RP0, .Lrm0_3, RP1, .Lrm1_3, RP3, .Lrm3_3, \
	     RT4, RT5, RT6); \
	upd4(d5, .Lrm0_5, .Lrm1_5, .Lrm2_5, .Lrm3_5, \
	     RT8, RT9, RT10, RT11); \
	upd3k(d4, RP0, .Lrm0_4, RP1, .Lrm1_4, RP2, .Lrm2_4, \
	      RT0, RT1, RT2, kc, 6); \
	upd4k(d6, .Lrm0_6, .Lrm1_6, .Lrm2_6, .Lrm3_6, \
	      RT4, RT5, RT6, RT7, kc, 7)

#define des_round2(a0, a1, a2, a3, a4, a5, a6, a7, \
		   b0, b1, b2, b3, b4, b5, b6, b7) \
	des_round(a0, a1, a2, a3, a4, a5, a6, a7, \
		  b0, b1, b2, b3, b4, b5, b6, b7, 0); \
	des_round(b0, b1, b2, b3, b4, b5, b6, b7, \
		  a0, a1, a2, a3, a4, a5, a6, a7, 32)

#define xor_keys8(x0, x1, x2, x3, x4, x5, x6, x7, offs) \
	vpxord ((offs) + 0 * 4)(CTX){1to16}, x0, x0; \
	vpxord ((offs) + 1 * 4)(CTX){1to16}, x1, x1; \
	vpxord ((offs) + 2 * 4)(CTX){1to16}, x2, x2; \
	vpxord ((offs) + 3 * 4)(CTX){1to16}, x3, x3; \
	vpxord ((offs) + 4 * 4)(CTX){1to16}, x4, x4; \
	vpxord ((offs) + 5 * 4)(CTX){1to16}, x5, x5; \
	vpxord ((offs) + 6 * 4)(CTX){1to16}, x6, x6; \
	vpxord ((offs) + 7 * 4)(CTX){1to16}, x7, x7

/**********************************************************************
  entry and exit macros
 **********************************************************************/

/* Bit transpose of each 64-bit block (initial step of IP) and gathering
 * byte q of eight blocks to 64-bit element q. */
#define block_bit_transpose_gather(x, bits, gather) \
	vgf2p8affineqb $0, x, bits, x; \
	vpermb x, gather, x

#define gather_bit_transpose_block(x, bits, gather) \
	vpermb x, gather, x; \
	vgf2p8affineqb $0, x, bits, x

/* Rest of IP and E from byte planes b0,b2,b4,b6 (or b1,b3,b5,b7). */
#define entry_half(h0, h1, h2, h3, h4, h5, h6, h7, b0, b2, b4, b6) \
	gf_mat(.Lentry_a, b0, h0); \
	gf_mat(.Lentry_b, b6, RT0); \
	gf_mat(.Lentry_c, b4, h1); \
	gf_mat(.Lentry_d, b6, RT1); \
	gf_mat(.Lentry_b, b4, h2); \
	gf_mat(.Lentry_a, b6, RT2); \
	gf_mat(.Lentry_c, b2, h3); \
	gf_mat(.Lentry_d, b4, RT3); \
	vpxorq RT0, h0, h0; \
	vpxorq RT1, h1, h1; \
	vpxorq RT2, h2, h2; \
	vpxorq RT3, h3, h3; \
	gf_mat(.Lentry_b, b2, h4); \
	gf_mat(.Lentry_a, b4, RT4); \
	gf_mat(.Lentry_c, b0, h5); \
	gf_mat(.Lentry_d, b2, RT5); \
	gf_mat(.Lentry_b, b0, h6); \
	gf_mat(.Lentry_a, b2, RT6); \
	gf_mat(.Lentry_d, b0, h7); \
	gf_mat(.Lentry_c, b6, RT7); \
	vpxorq RT4, h4, h4; \
	vpxorq RT5, h5, h5; \
	vpxorq RT6, h6, h6; \
	vpxorq RT7, h7, h7

/* Inverse of E and part of FP; byte planes o0,o2,o4,o6 from h0..h7. */
#define exit_half(o0, o2, o4, o6, h0, h1, h2, h3, h4, h5, h6, h7) \
	gf_mat(.Lexit_x, h0, o0); \
	gf_mat(.Lexit_y, h1, RT0); \
	gf_mat(.Lexit_z, h7, RT1); \
	gf_mat(.Lexit_z, h1, o2); \
	gf_mat(.Lexit_x, h2, RT2); \
	gf_mat(.Lexit_y, h3, RT3); \
	gf_mat(.Lexit_z, h3, o4); \
	gf_mat(.Lexit_x, h4, RT4); \
	gf_mat(.Lexit_y, h5, RT5); \
	gf_mat(.Lexit_z, h5, o6); \
	gf_mat(.Lexit_x, h6, RT6); \
	gf_mat(.Lexit_y, h7, RT7); \
	vpternlogq $0x96, RT1, RT0, o0; \
	vpternlogq $0x96, RT3, RT2, o2; \
	vpternlogq $0x96, RT5, RT4, o4; \
	vpternlogq $0x96, RT7, RT6, o6

SECTION_RODATA

.align 64
ELF(.type _gcry_3des_gfni_avx512_consts,@object)
_gcry_3des_gfni_avx512_consts:

/* S-box tables indexed by 6-bit S-box input.  Second S-box of each lookup
 * pair has output in high nibble. */
.Lsbox:
	/* S1 */
	.byte 0x0e, 0x00, 0x04, 0x0f, 0x0d, 0x07, 0x01, 0x04
	.byte 0x02, 0x0e, 0x0f, 0x02, 0x0b, 0x0d, 0x08, 0x01
	.byte 0x03, 0x0a, 0x0a, 0x06, 0x06, 0x0c, 0x0c, 0x0b
	.byte 0x05, 0x09, 0x09, 0x05, 0x00, 0x03, 0x07, 0x08
	.byte 0x04, 0x0f, 0x01, 0x0c, 0x0e, 0x08, 0x08, 0x02
	.byte 0x0d, 0x04, 0x06, 0x09, 0x02, 0x01, 0x0b, 0x07
	.byte 0x0f, 0x05, 0x0c, 0x0b, 0x09, 0x03, 0x07, 0x0e
	.byte 0x03, 0x0a, 0x0a, 0x00, 0x05, 0x06, 0x00, 0x0d
	/* S2 */
	.byte 0xf0, 0x30, 0x10, 0xd0, 0x80, 0x40, 0xe0, 0x70
	.byte 0x60, 0xf0, 0xb0, 0x20, 0x30, 0x80, 0x40, 0xe0
	.byte 0x90, 0xc0, 0x70, 0x00, 0x20, 0x10, 0xd0, 0xa0
	.byte 0xc0, 0x60, 0x00, 0x90, 0x50, 0xb0, 0xa0, 0x50
	.byte 0x00, 0xd0, 0xe0, 0x80, 0x70, 0xa0, 0xb0, 0x10
	.byte 0xa0, 0x30, 0x40, 0xf0, 0xd0, 0x40, 0x10, 0x20
	.byte 0x50, 0xb0, 0x80, 0x60, 0xc0, 0x70, 0x60, 0xc0
	.byte 0x90, 0x00, 0x30, 0x50, 0x20, 0xe0, 0xf0, 0x90
	/* S3 */
	.byte 0x0a, 0x0d, 0x00, 0x07, 0x09, 0x00, 0x0e, 0x09
	.byte 0x06, 0x03, 0x03, 0x04, 0x0f, 0x06, 0x05, 0x0a
	.byte 0x01, 0x02, 0x0d, 0x08, 0x0c, 0x05, 0x07, 0x0e
	.byte 0x0b, 0x0c, 0x04, 0x0b, 0x02, 0x0f, 0x08, 0x01
	.byte 0x0d, 0x01, 0x06, 0x0a, 0x04, 0x0d, 0x09, 0x00
	.byte 0x08, 0x06, 0x0f, 0x09, 0x03, 0x08, 0x00, 0x07
	.byte 0x0b, 0x04, 0x01, 0x0f, 0x02, 0x0e, 0x0c, 0x03
	.byte 0x05, 0x0b, 0x0a, 0x05, 0x0e, 0x02, 0x07, 0x0c
	/* S4 */
	.byte 0x07, 0x0d, 0x0d, 0x08, 0x0e, 0x0b, 0x03, 0x05
	.byte 0x00, 0x06, 0x06, 0x0f, 0x09, 0x00, 0x0a, 0x03
	.byte 0x01, 0x04, 0x02, 0x07, 0x08, 0x02, 0x05, 0x0c
	.byte 0x0b, 0x01, 0x0c, 0x0a, 0x04, 0x0e, 0x0f, 0x09
	.byte 0x0a, 0x03, 0x06, 0x0f, 0x09, 0x00, 0x00, 0x06
	.byte 0x0c, 0x0a, 0x0b, 0x01, 0x07, 0x0d, 0x0d, 0x08
	.byte 0x0f, 0x09, 0x01, 0x04, 0x03, 0x05, 0x0e, 0x0b
	.byte 0x05, 0x0c, 0x02, 0x07, 0x08, 0x02, 0x04, 0x0e
	/* S5 */
	.byte 0x02, 0x0e, 0x0c, 0x0b, 0x04, 0x02, 0x01, 0x0c
	.byte 0x07, 0x04, 0x0a, 0x07, 0x0b, 0x0d, 0x06, 0x01
	.byte 0x08, 0x05, 0x05, 0x00, 0x03, 0x0f, 0x0f, 0x0a
	.byte 0x0d, 0x03, 0x00, 0x09, 0x0e, 0x08, 0x09, 0x06
	.byte 0x04, 0x0b, 0x02, 0x08, 0x01, 0x0c, 0x0b, 0x07
	.byte 0x0a, 0x01, 0x0d, 0x0e, 0x07, 0x02, 0x08, 0x0d
	.byte 0x0f, 0x06, 0x09, 0x0f, 0x0c, 0x00, 0x05, 0x09
	.byte 0x06, 0x0a, 0x03, 0x04, 0x00, 0x05, 0x0e, 0x03
	/* S6 */
	.byte 0xc0, 0xa0, 0x10, 0xf0, 0xa0, 0x40, 0xf0, 0x20
	.byte 0x90, 0x70, 0x20, 0xc0, 0x60, 0x90, 0x80, 0x50
	.byte 0x00, 0x60, 0xd0, 0x10, 0x30, 0xd0, 0x40, 0xe0
	.byte 0xe0, 0x00, 0x70, 0xb0, 0x50, 0x30, 0xb0, 0x80
	.byte 0x90, 0x40, 0xe0, 0x30, 0xf0, 0x20, 0x50, 0xc0
	.byte 0x20, 0x90, 0x80, 0x50, 0xc0, 0xf0, 0x30, 0xa0
	.byte 0x70, 0xb0, 0x00, 0xe0, 0x40, 0x10, 0xa0, 0x70
	.byte 0x10, 0x60, 0xd0, 0x00, 0xb0, 0x80, 0x60, 0xd0
	/* S7 */
	.byte 0x40, 0xd0, 0xb0, 0x00, 0x20, 0xb0, 0xe0, 0x70
	.byte 0xf0, 0x40, 0x00, 0x90, 0x80, 0x10, 0xd0, 0xa0
	.byte 0x30, 0xe0, 0xc0, 0x30, 0x90, 0x50, 0x70, 0xc0
	.byte 0x50, 0x20, 0xa0, 0xf0, 0x60, 0x80, 0x10, 0x60
	.byte 0x10, 0x60, 0x40, 0xb0, 0xb0, 0xd0, 0xd0, 0x80
	.byte 0xc0, 0x10, 0x30, 0x40, 0x70, 0xa0, 0xe0, 0x70
	.byte 0xa0, 0x90, 0xf0, 0x50, 0x60, 0x00, 0x80, 0xf0
	.byte 0x00, 0xe0, 0x50, 0x20, 0x90, 0x30, 0x20, 0xc0
	/* S8 */
	.byte 0xd0, 0x10, 0x20, 0xf0, 0x80, 0xd0, 0x40, 0x80
	.byte 0x60, 0xa0, 0xf0, 0x30, 0xb0, 0x70, 0x10, 0x40
	.byte 0xa0, 0xc0, 0x90, 0x50, 0x30, 0x60, 0xe0, 0xb0
	.byte 0x50, 0x00, 0x00, 0xe0, 0xc0, 0x90, 0x70, 0x20
	.byte 0x70, 0x20, 0xb0, 0x10, 0x40, 0xe0, 0x10, 0x70
	.byte 0x90, 0x40, 0xc0, 0xa0, 0xe0, 0x80, 0x20, 0xd0
	.byte 0x00, 0xf0, 0x60, 0xc0, 0xa0, 0x90, 0xd0, 0x00
	.byte 0xf0, 0x30, 0x30, 0x50, 0x50, 0x60, 0x80, 0xb0

/* Byte q of 64-bit element n to byte n of element q. */
.Lgather_bytes:
	.byte 0, 8, 16, 24, 32, 40, 48, 56
	.byte 1, 9, 17, 25, 33, 41, 49, 57
	.byte 2, 10, 18, 26, 34, 42, 50, 58
	.byte 3, 11, 19, 27, 35, 43, 51, 59
	.byte 4, 12, 20, 28, 36, 44, 52, 60
	.byte 5, 13, 21, 29, 37, 45, 53, 61
	.byte 6, 14, 22, 30, 38, 46, 54, 62
	.byte 7, 15, 23, 31, 39, 47, 55, 63

.Lctr_add_0_7:
	.quad 0, 1, 2, 3, 4, 5, 6, 7

/* Key setup: each bit of round constant is a bit of k6 (6-bit S-box keys
 * of round), selected by index (S-box) and mask (bit).  Element b, byte 7-i
 * is for bit i of constant slot b.  Bits duplicated by E also have second
 * copy XORed into slots 4..7. */
.Lsk_idx_img:
	.byte 3, 7, 0, 4, 1, 3, 5, 7
	.byte 1, 6, 3, 5, 5, 3, 7, 1
	.byte 1, 7, 2, 4, 6, 5, 2, 7
	.byte 7, 3, 5, 1, 1, 3, 5, 0
	.byte 0, 0, 7, 7, 0, 0, 1, 1
	.byte 0, 0, 1, 1, 0, 0, 3, 3
	.byte 0, 0, 3, 3, 0, 0, 5, 5
	.byte 0, 0, 5, 5, 0, 0, 7, 7
.Lsk_mask_img:
	.byte 0x10, 0x20, 0x08, 0x08, 0x01, 0x01, 0x04, 0x04
	.byte 0x10, 0x04, 0x04, 0x10, 0x02, 0x02, 0x08, 0x08
	.byte 0x20, 0x10, 0x04, 0x04, 0x08, 0x20, 0x08, 0x01
	.byte 0x02, 0x20, 0x08, 0x04, 0x02, 0x08, 0x01, 0x04
	.byte 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x20, 0x10
	.byte 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x20, 0x10
	.byte 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x20, 0x10
	.byte 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x20, 0x10
.Lsk_idx_car:
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 0, 0, 0, 0, 0, 0
	.byte 0, 0, 2, 2, 0, 0, 2, 2
	.byte 0, 0, 4, 4, 0, 0, 4, 4
	.byte 0, 0, 6, 6, 0, 0, 6, 6
.Lsk_mask_car:
	.byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	.byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	.byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	.byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	.byte 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, 0x02, 0x01
	.byte 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, 0x02, 0x01
	.byte 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, 0x02, 0x01
	.byte 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, 0x02, 0x01

/* Bytes of element 0 to low 256 bits and bytes of element 7 to high 256
 * bits, each byte replicated to 32-bit word. */
.Lsk_expand:
	.byte 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3
	.byte 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7
	.byte 56, 56, 56, 56, 57, 57, 57, 57, 58, 58, 58, 58, 59, 59, 59, 59
	.byte 60, 60, 60, 60, 61, 61, 61, 61, 62, 62, 62, 62, 63, 63, 63, 63

.Lsk_qword_rev:
	.quad 7, 6, 5, 4, 3, 2, 1, 0

/* SP-box subkey pair to 6-bit S-box keys of round. */
.Lsk_subkey_shuf:
	.byte 7, 3, 6, 2, 5, 1, 4, 0, 15, 11, 14, 10, 13, 9, 12, 8

.Lsk_mask_3f:
	.quad 0x3f3f3f3f3f3f3f3f
.Lsk_add_8:
	.quad 0x0808080808080808

.Lbswap64_mask:
	.byte 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8

.Lctr_add_8:
	.quad 8
.Lctr_add_16:
	.quad 16
.Lctr_add_32:
	.quad 32

/* With data as matrix operand, 8x8 bit transpose of each 64-bit element. */
.Lbit_transpose:
	.quad 0x8040201008040201

/* GF2P8AFFINEQB matrices for E(P(x)) of round function: .Lrm<p>_<d> takes
 * packed S-box output pair p to S-box input d of next round. */
.Lrm0_0: .quad 0x0000002000000000
.Lrm1_0: .quad 0x8000000000000000
.Lrm2_0: .quad 0x0080000001000000
.Lrm3_0: .quad 0x0000010000800000
.Lrm0_1: .quad 0x0800000000000000
.Lrm1_1: .quad 0x0000000180000000
.Lrm2_1: .quad 0x0000000000800000
.Lrm3_1: .quad 0x0008100000000000
.Lrm0_2: .quad 0x8000000008000000
.Lrm2_2: .quad 0x0000200200000000
.Lrm3_2: .quad 0x0040000000080000
.Lrm0_3: .quad 0x0400000080000000
.Lrm1_3: .quad 0x0004200000000000
.Lrm3_3: .quad 0x0000000400400000
.Lrm0_4: .quad 0x0000001004000000
.Lrm1_4: .quad 0x1000000000040000
.Lrm2_4: .quad 0x0004100000000000
.Lrm0_5: .quad 0x0000020000000000
.Lrm1_5: .quad 0x0008000010000000
.Lrm2_5: .quad 0x0000000000040000
.Lrm3_5: .quad 0x0200002000000000
.Lrm0_6: .quad 0x0040000000000000
.Lrm1_6: .quad 0x0000400000080000
.Lrm2_6: .quad 0x4000000800000000
.Lrm3_6: .quad 0x0000000002000000
.Lrm0_7: .quad 0x0000010000400000
.Lrm1_7: .quad 0x0000000200000000
.Lrm2_7: .quad 0x0100000040000000
.Lrm3_7: .quad 0x0080000000000000

/* Matrices for rest of IP + E at entry. */
.Lentry_a: .quad 0x0000000000800000
.Lentry_b: .quad 0x1008040201000000
.Lentry_c: .quad 0x0100000000000000
.Lentry_d: .quad 0x0080402010080000

/* Matrices for inverse of E + part of FP at exit. */
.Lexit_x: .quad 0x0000000000040800
.Lexit_y: .quad 0x0204081020000000
.Lexit_z: .quad 0x0000000000000001

ELF(.size _gcry_3des_gfni_avx512_consts,.-_gcry_3des_gfni_avx512_consts)

.text

.align 16
ELF(.type __des3_gfni_avx512_crypt_blk64,@function;)
__des3_gfni_avx512_crypt_blk64:
	/* input:
	 *	%rdi: round keys, CTX
	 *	%zmm0..%zmm7: 64 blocks
	 * output:
	 *	%zmm0..%zmm7: 64 blocks
	 */
	CFI_STARTPROC();

	vpbroadcastq .Lbit_transpose rRIP, RT8;
	vmovdqa64 .Lgather_bytes rRIP, RT9;

	block_bit_transpose_gather(%zmm0, RT8, RT9);
	block_bit_transpose_gather(%zmm1, RT8, RT9);
	block_bit_transpose_gather(%zmm2, RT8, RT9);
	block_bit_transpose_gather(%zmm3, RT8, RT9);
	block_bit_transpose_gather(%zmm4, RT8, RT9);
	block_bit_transpose_gather(%zmm5, RT8, RT9);
	block_bit_transpose_gather(%zmm6, RT8, RT9);
	block_bit_transpose_gather(%zmm7, RT8, RT9);

	/* byte planes */
	transpose_8x8_q(%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7,
			%zmm16, %zmm17, %zmm18, %zmm19, RT8, RT9, RT10, RT11);

	entry_half(RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7,
		   %zmm16, %zmm18, RT8, RT10);
	entry_half(RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7,
		   %zmm17, %zmm19, RT9, RT11);

	leaq KEYS_kc(CTX), RKC;
	leaq (KEYS_kc + 48 * 8 * 4)(CTX), RKCEND;

	xor_keys8(RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7, KEYS_fix + 0 * 32);

.align 8
.Lpass_lr:
	leaq (16 * 8 * 4)(RKC), RKCPASS;
.align 8
.Lround_lr:
	des_round2(RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7,
		   RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7);
	addq $64, RKC;
	cmpq RKCPASS, RKC;
	jb .Lround_lr;

	cmpq RKCEND, RKC;
	jae .Lrounds_done;

	xor_keys8(RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7, KEYS_fix + 1 * 32);

	leaq (16 * 8 * 4)(RKC), RKCPASS;
.align 8
.Lround_rl:
	des_round2(RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7,
		   RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7);
	addq $64, RKC;
	cmpq RKCPASS, RKC;
	jb .Lround_rl;

	xor_keys8(RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7, KEYS_fix + 2 * 32);
	jmp .Lpass_lr;

.align 8
.Lrounds_done:
	xor_keys8(RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7, KEYS_exitfix + 0 * 32);
	xor_keys8(RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7, KEYS_exitfix + 1 * 32);

	/* output byte planes; even from L, odd from R */
	exit_half(%zmm16, %zmm18, RT8, RT10,
		  RL0, RL1, RL2, RL3, RL4, RL5, RL6, RL7);
	exit_half(%zmm17, %zmm19, RT9, RT11,
		  RR0, RR1, RR2, RR3, RR4, RR5, RR6, RR7);

	transpose_8x8_q(%zmm16, %zmm17, %zmm18, %zmm19, RT8, RT9, RT10, RT11,
			%zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7);

	vpbroadcastq .Lbit_transpose rRIP, RT8;
	vmovdqa64 .Lgather_bytes rRIP, RT9;

	gather_bit_transpose_block(%zmm0, RT8, RT9);
	gather_bit_transpose_block(%zmm1, RT8, RT9);
	gather_bit_transpose_block(%zmm2, RT8, RT9);
	gather_bit_transpose_block(%zmm3, RT8, RT9);
	gather_bit_transpose_block(%zmm4, RT8, RT9);
	gather_bit_transpose_block(%zmm5, RT8, RT9);
	gather_bit_transpose_block(%zmm6, RT8, RT9);
	gather_bit_transpose_block(%zmm7, RT8, RT9);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __des3_gfni_avx512_crypt_blk64,.-__des3_gfni_avx512_crypt_blk64;)

.align 16
.globl _gcry_3des_gfni_avx512_ctr_enc
ELF(.type _gcry_3des_gfni_avx512_ctr_enc,@function;)
_gcry_3des_gfni_avx512_ctr_enc:
	/* input:
	 *	%rdi: round keys, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv (big endian, 64bit)
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vbroadcasti64x2 .Lbswap64_mask rRIP, %zmm16;
	vpbroadcastq .Lctr_add_8 rRIP, %zmm17;
	vpbroadcastq .Lctr_add_16 rRIP, %zmm18;
	vpbroadcastq .Lctr_add_32 rRIP, %zmm19;

	/* load counter and byteswap */
	vpbroadcastq (%rcx), %zmm7;
	vpshufb %zmm16, %zmm7, %zmm7;

	/* construct counters */
	vpaddq .Lctr_add_0_7 rRIP, %zmm7, %zmm0;
	vpaddq %zmm17, %zmm0, %zmm1;
	vpaddq %zmm18, %zmm0, %zmm2;
	vpaddq %zmm18, %zmm1, %zmm3;
	vpaddq %zmm19, %zmm0, %zmm4;
	vpaddq %zmm19, %zmm1, %zmm5;
	vpaddq %zmm19, %zmm2, %zmm6;
	vpaddq %zmm19, %zmm3, %zmm7;
	vpshufb %zmm16, %zmm0, %zmm0;
	vpshufb %zmm16, %zmm1, %zmm1;
	vpshufb %zmm16, %zmm2, %zmm2;
	vpshufb %zmm16, %zmm3, %zmm3;
	vpshufb %zmm16, %zmm4, %zmm4;
	vpshufb %zmm16, %zmm5, %zmm5;
	vpshufb %zmm16, %zmm6, %zmm6;
	vpshufb %zmm16, %zmm7, %zmm7;

	/* update counter */
	movq (%rcx), %r8;
	bswapq %r8;
	addq $64, %r8;
	bswapq %r8;
	movq %r8, (%rcx);

	call __des3_gfni_avx512_crypt_blk64;

	vpxorq (0 * 64)(%rdx), %zmm0, %zmm0;
	vpxorq (1 * 64)(%rdx), %zmm1, %zmm1;
	vpxorq (2 * 64)(%rdx), %zmm2, %zmm2;
	vpxorq (3 * 64)(%rdx), %zmm3, %zmm3;
	vpxorq (4 * 64)(%rdx), %zmm4, %zmm4;
	vpxorq (5 * 64)(%rdx), %zmm5, %zmm5;
	vpxorq (6 * 64)(%rdx), %zmm6, %zmm6;
	vpxorq (7 * 64)(%rdx), %zmm7, %zmm7;
	vmovdqu64 %zmm0, (0 * 64)(%rsi);
	vmovdqu64 %zmm1, (1 * 64)(%rsi);
	vmovdqu64 %zmm2, (2 * 64)(%rsi);
	vmovdqu64 %zmm3, (3 * 64)(%rsi);
	vmovdqu64 %zmm4, (4 * 64)(%rsi);
	vmovdqu64 %zmm5, (5 * 64)(%rsi);
	vmovdqu64 %zmm6, (6 * 64)(%rsi);
	vmovdqu64 %zmm7, (7 * 64)(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_3des_gfni_avx512_ctr_enc,.-_gcry_3des_gfni_avx512_ctr_enc;)

.align 16
.globl _gcry_3des_gfni_avx512_cbc_dec
ELF(.type _gcry_3des_gfni_avx512_cbc_dec,@function;)
_gcry_3des_gfni_avx512_cbc_dec:
	/* input:
	 *	%rdi: round keys, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vmovdqu64 (0 * 64)(%rdx), %zmm0;
	vmovdqu64 (1 * 64)(%rdx), %zmm1;
	vmovdqu64 (2 * 64)(%rdx), %zmm2;
	vmovdqu64 (3 * 64)(%rdx), %zmm3;
	vmovdqu64 (4 * 64)(%rdx), %zmm4;
	vmovdqu64 (5 * 64)(%rdx), %zmm5;
	vmovdqu64 (6 * 64)(%rdx), %zmm6;
	vmovdqu64 (7 * 64)(%rdx), %zmm7;

	call __des3_gfni_avx512_crypt_blk64;

	/* XOR output with IV and previous ciphertext blocks */
	vpbroadcastq (%rcx), %zmm16;
	vmovdqu64 (0 * 64)(%rdx), %zmm17;
	valignq $7, %zmm16, %zmm17, %zmm16;
	vpxorq %zmm16, %zmm0, %zmm0;
	vpxorq (1 * 64 - 8)(%rdx), %zmm1, %zmm1;
	vpxorq (2 * 64 - 8)(%rdx), %zmm2, %zmm2;
	vpxorq (3 * 64 - 8)(%rdx), %zmm3, %zmm3;
	vpxorq (4 * 64 - 8)(%rdx), %zmm4, %zmm4;
	vpxorq (5 * 64 - 8)(%rdx), %zmm5, %zmm5;
	vpxorq (6 * 64 - 8)(%rdx), %zmm6, %zmm6;
	vpxorq (7 * 64 - 8)(%rdx), %zmm7, %zmm7;
	movq (8 * 64 - 8)(%rdx), %r8;
	vmovdqu64 %zmm0, (0 * 64)(%rsi);
	vmovdqu64 %zmm1, (1 * 64)(%rsi);
	vmovdqu64 %zmm2, (2 * 64)(%rsi);
	vmovdqu64 %zmm3, (3 * 64)(%rsi);
	vmovdqu64 %zmm4, (4 * 64)(%rsi);
	vmovdqu64 %zmm5, (5 * 64)(%rsi);
	vmovdqu64 %zmm6, (6 * 64)(%rsi);
	vmovdqu64 %zmm7, (7 * 64)(%rsi);

	/* store new IV */
	movq %r8, (%rcx);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_3des_gfni_avx512_cbc_dec,.-_gcry_3des_gfni_avx512_cbc_dec;)

.align 16
.globl _gcry_3des_gfni_avx512_cfb_dec
ELF(.type _gcry_3des_gfni_avx512_cfb_dec,@function;)
_gcry_3des_gfni_avx512_cfb_dec:
	/* input:
	 *	%rdi: round keys, CTX
	 *	%rsi: dst (64 blocks)
	 *	%rdx: src (64 blocks)
	 *	%rcx: iv
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	/* IV and ciphertext blocks shifted by one block */
	vpbroadcastq (%rcx), %zmm0;
	vmovdqu64 (0 * 64)(%rdx), %zmm16;
	valignq $7, %zmm0, %zmm16, %zmm0;
	vmovdqu64 (1 * 64 - 8)(%rdx), %zmm1;
	vmovdqu64 (2 * 64 - 8)(%rdx), %zmm2;
	vmovdqu64 (3 * 64 - 8)(%rdx), %zmm3;
	vmovdqu64 (4 * 64 - 8)(%rdx), %zmm4;
	vmovdqu64 (5 * 64 - 8)(%rdx), %zmm5;
	vmovdqu64 (6 * 64 - 8)(%rdx), %zmm6;
	vmovdqu64 (7 * 64 - 8)(%rdx), %zmm7;

	/* store new IV */
	movq (8 * 64 - 8)(%rdx), %r8;
	movq %r8, (%rcx);

	call __des3_gfni_avx512_crypt_blk64;

	vpxorq (0 * 64)(%rdx), %zmm0, %zmm0;
	vpxorq (1 * 64)(%rdx), %zmm1, %zmm1;
	vpxorq (2 * 64)(%rdx), %zmm2, %zmm2;
	vpxorq (3 * 64)(%rdx), %zmm3, %zmm3;
	vpxorq (4 * 64)(%rdx), %zmm4, %zmm4;
	vpxorq (5 * 64)(%rdx), %zmm5, %zmm5;
	vpxorq (6 * 64)(%rdx), %zmm6, %zmm6;
	vpxorq (7 * 64)(%rdx), %zmm7, %zmm7;
	vmovdqu64 %zmm0, (0 * 64)(%rsi);
	vmovdqu64 %zmm1, (1 * 64)(%rsi);
	vmovdqu64 %zmm2, (2 * 64)(%rsi);
	vmovdqu64 %zmm3, (3 * 64)(%rsi);
	vmovdqu64 %zmm4, (4 * 64)(%rsi);
	vmovdqu64 %zmm5, (5 * 64)(%rsi);
	vmovdqu64 %zmm6, (6 * 64)(%rsi);
	vmovdqu64 %zmm7, (7 * 64)(%rsi);

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_3des_gfni_avx512_cfb_dec,.-_gcry_3des_gfni_avx512_cfb_dec;)

.align 16
ELF(.type __des3_gfni_avx512_gen_keys,@function;)
__des3_gfni_avx512_gen_keys:
	/* input:
	 *	%rdi: keys output
	 *	%zmm0..%zmm5: 6-bit S-box keys, byte j of element i of %zmm<n>
	 *		      is key of S-box j in round 8n+i
	 *	%zmm6: zero
	 *	%zmm14..%zmm19, %zmm30: constants
	 */
	CFI_STARTPROC();

	/* k6[i] = K[i-1] ^ K[i+1].  At DES pass boundaries the same half is
	 * updated by two consecutive rounds, so K[17] and K[33] are used in
	 * place of K[16] and K[32]. */
	valignq $1, %zmm5, %zmm6, %zmm29;
	valignq $1, %zmm4, %zmm5, %zmm28;
	valignq $1, %zmm3, %zmm28, %zmm27;
	valignq $1, %zmm2, %zmm3, %zmm26;
	valignq $1, %zmm1, %zmm26, %zmm25;
	valignq $1, %zmm0, %zmm1, %zmm24;
	valignq $7, %zmm6, %zmm0, %zmm8;
	valignq $7, %zmm0, %zmm1, %zmm9;
	valignq $7, %zmm25, %zmm2, %zmm10;
	valignq $7, %zmm2, %zmm3, %zmm11;
	valignq $7, %zmm27, %zmm4, %zmm12;
	valignq $7, %zmm4, %zmm5, %zmm13;
	vpxorq %zmm24, %zmm8, %zmm8;
	vpxorq %zmm25, %zmm9, %zmm9;
	vpxorq %zmm26, %zmm10, %zmm10;
	vpxorq %zmm27, %zmm11, %zmm11;
	vpxorq %zmm28, %zmm12, %zmm12;
	vpxorq %zmm29, %zmm13, %zmm13;

	/* fix = { K0, K15 ^ K16, K31 ^ K32 }, exitfix = { K47, 0 } */
	valignq $7, %zmm1, %zmm2, %zmm22;
	valignq $7, %zmm3, %zmm4, %zmm23;
	vpxorq %zmm2, %zmm22, %zmm22;
	vpxorq %zmm4, %zmm23, %zmm23;
	vpermb %zmm0, %zmm30, %zmm20;
	vpermb %zmm22, %zmm30, %zmm21;
	vpermb %zmm23, %zmm30, %zmm22;
	vpermb %zmm5, %zmm30, %zmm23;
	vmovdqu64 %ymm20, (KEYS_fix + 0 * 32)(%rdi);
	vmovdqu64 %ymm21, (KEYS_fix + 1 * 32)(%rdi);
	vmovdqu64 %ymm22, (KEYS_fix + 2 * 32)(%rdi);
	vextracti64x4 $1, %zmm23, (KEYS_exitfix + 0 * 32)(%rdi);
	vmovdqu64 %ymm6, (KEYS_exitfix + 1 * 32)(%rdi);

	leaq KEYS_kc(%rdi), %r8;
	movl $6, %ecx;
.align 8
.Lsk_block:
	vmovdqa64 %zmm16, %zmm20;
	vmovdqa64 %zmm17, %zmm21;
	movl $8, %eax;
.align 8
.Lsk_round:
	vpermb %zmm8, %zmm20, %zmm22;
	vpermb %zmm8, %zmm21, %zmm23;
	vpandq %zmm18, %zmm22, %zmm22;
	vpternlogq $0x78, %zmm19, %zmm23, %zmm22;
	/* Parity of each byte of matrix operand; element b gives slot b. */
	vgf2p8affineqb $0, %zmm22, %zmm14, %zmm22;
	vpmovqd %zmm22, (%r8);
	vpaddb %zmm15, %zmm20, %zmm20;
	vpaddb %zmm15, %zmm21, %zmm21;
	addq $32, %r8;
	decl %eax;
	jnz .Lsk_round;

	vmovdqa64 %zmm9, %zmm8;
	vmovdqa64 %zmm10, %zmm9;
	vmovdqa64 %zmm11, %zmm10;
	vmovdqa64 %zmm12, %zmm11;
	vmovdqa64 %zmm13, %zmm12;
	decl %ecx;
	jnz .Lsk_block;

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __des3_gfni_avx512_gen_keys,.-__des3_gfni_avx512_gen_keys;)

.align 16
.globl _gcry_3des_gfni_avx512_setkey
ELF(.type _gcry_3des_gfni_avx512_setkey,@function;)
_gcry_3des_gfni_avx512_setkey:
	/* input:
	 *	%rdi: encryption keys output
	 *	%rsi: decryption keys output
	 *	%rdx: encryption subkeys of SP-box implementation
	 */
	CFI_STARTPROC();
	spec_stop_avx512;

	vbroadcasti32x4 .Lsk_subkey_shuf rRIP, %zmm7;
	vmovdqu64 (0 * 64)(%rdx), %zmm0;
	vmovdqu64 (1 * 64)(%rdx), %zmm1;
	vmovdqu64 (2 * 64)(%rdx), %zmm2;
	vmovdqu64 (3 * 64)(%rdx), %zmm3;
	vmovdqu64 (4 * 64)(%rdx), %zmm4;
	vmovdqu64 (5 * 64)(%rdx), %zmm5;
	vpshufb %zmm7, %zmm0, %zmm0;
	vpshufb %zmm7, %zmm1, %zmm1;
	vpshufb %zmm7, %zmm2, %zmm2;
	vpshufb %zmm7, %zmm3, %zmm3;
	vpshufb %zmm7, %zmm4, %zmm4;
	vpshufb %zmm7, %zmm5, %zmm5;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm0, %zmm0;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm1, %zmm1;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm2, %zmm2;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm3, %zmm3;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm4, %zmm4;
	vpandq .Lsk_mask_3f rRIP {1to8}, %zmm5, %zmm5;

	vpxor %xmm6, %xmm6, %xmm6;
	vpternlogd $0xff, %zmm14, %zmm14, %zmm14;
	vpbroadcastq .Lsk_add_8 rRIP, %zmm15;
	vmovdqa64 .Lsk_idx_img rRIP, %zmm16;
	vmovdqa64 .Lsk_idx_car rRIP, %zmm17;
	vmovdqa64 .Lsk_mask_img rRIP, %zmm18;
	vmovdqa64 .Lsk_mask_car rRIP, %zmm19;
	vmovdqa64 .Lsk_expand rRIP, %zmm30;

	call __des3_gfni_avx512_gen_keys;

	/* Decryption round i uses keys of encryption round 47-i. */
	vmovdqa64 .Lsk_qword_rev rRIP, %zmm31;
	vpermq %zmm0, %zmm31, %zmm20;
	vpermq %zmm1, %zmm31, %zmm21;
	vpermq %zmm2, %zmm31, %zmm22;
	vpermq %zmm5, %zmm31, %zmm0;
	vpermq %zmm4, %zmm31, %zmm1;
	vpermq %zmm3, %zmm31, %zmm2;
	vmovdqa64 %zmm22, %zmm3;
	vmovdqa64 %zmm21, %zmm4;
	vmovdqa64 %zmm20, %zmm5;

	movq %rsi, %rdi;
	call __des3_gfni_avx512_gen_keys;

	clear_regs();

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_3des_gfni_avx512_setkey,.-_gcry_3des_gfni_avx512_setkey;)

#endif
#endif
