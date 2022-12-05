/* chacha20-amd64-avx512.S  -  AVX512 implementation of ChaCha20 cipher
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

/*
 * Based on D. J. Bernstein reference implementation at
 * http://cr.yp.to/chacha.html:
 *
 * chacha-regs.c version 20080118
 * D. J. Bernstein
 * Public domain.
 */

#ifdef __x86_64
#include <config.h>
#if defined(HAVE_GCC_INLINE_ASM_AVX512) && \
   (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
    defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS))

.text

#include "asm-common-amd64.h"

/* register macros */
#define INPUT %rdi
#define DST   %rsi
#define SRC   %rdx
#define NBLKS %rcx
#define ROUND %eax

/* vector registers */
#define X0 %zmm0
#define X1 %zmm1
#define X2 %zmm2
#define X3 %zmm3
#define X4 %zmm4
#define X5 %zmm5
#define X6 %zmm6
#define X7 %zmm7
#define X8 %zmm8
#define X9 %zmm9
#define X10 %zmm10
#define X11 %zmm11
#define X12 %zmm12
#define X13 %zmm13
#define X14 %zmm14
#define X15 %zmm15
#define X0y %ymm0
#define X1y %ymm1
#define X2y %ymm2
#define X3y %ymm3
#define X4y %ymm4
#define X5y %ymm5
#define X6y %ymm6
#define X7y %ymm7
#define X8y %ymm8
#define X9y %ymm9
#define X10y %ymm10
#define X11y %ymm11
#define X12y %ymm12
#define X13y %ymm13
#define X14y %ymm14
#define X15y %ymm15
#define X0x %xmm0
#define X1x %xmm1
#define X2x %xmm2
#define X3x %xmm3
#define X4x %xmm4
#define X5x %xmm5
#define X6x %xmm6
#define X7x %xmm7
#define X8x %xmm8
#define X9x %xmm9
#define X10x %xmm10
#define X11x %xmm11
#define X12x %xmm12
#define X13x %xmm13
#define X14x %xmm14
#define X15x %xmm15

#define TMP0 %zmm16
#define TMP1 %zmm17

#define COUNTER_ADD %zmm18

#define X12_SAVE %zmm19
#define X13_SAVE %zmm20

#define S0 %zmm21
#define S1 %zmm22
#define S2 %zmm23
#define S3 %zmm24
#define S4 %zmm25
#define S5 %zmm26
#define S6 %zmm27
#define S7 %zmm28
#define S8 %zmm29
#define S14 %zmm30
#define S15 %zmm31

/**********************************************************************
  helper macros
 **********************************************************************/

/* 4x4 32-bit integer matrix transpose */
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

/* 4x4 128-bit matrix transpose */
#define transpose_16byte_4x4(x0,x1,x2,x3,t1,t2) \
	vshufi32x4 $0xee, x1, x0, t2; \
	vshufi32x4 $0x44, x1, x0, x0; \
	\
	vshufi32x4 $0x44, x3, x2, t1; \
	vshufi32x4 $0xee, x3, x2, x2; \
	\
	vshufi32x4 $0xdd, t1, x0, x1; \
	vshufi32x4 $0x88, t1, x0, x0; \
	\
	vshufi32x4 $0xdd, x2, t2, x3; \
	vshufi32x4 $0x88, x2, t2, x2;

/* 2x2 128-bit matrix transpose */
#define transpose_16byte_2x2(x0,x1,t1) \
	vmovdqa    x0, t1; \
	vperm2i128 $0x20, x1, x0, x0; \
	vperm2i128 $0x31, x1, t1, x1;

#define xor_src_dst_4x4(dst, src, offset, add, x0, x4, x8, x12) \
	vpxord (offset + 0 * (add))(src), x0, x0; \
	vpxord (offset + 1 * (add))(src), x4, x4; \
	vpxord (offset + 2 * (add))(src), x8, x8; \
	vpxord (offset + 3 * (add))(src), x12, x12; \
	vmovdqu32 x0, (offset + 0 * (add))(dst); \
	vmovdqu32 x4, (offset + 1 * (add))(dst); \
	vmovdqu32 x8, (offset + 2 * (add))(dst); \
	vmovdqu32 x12, (offset + 3 * (add))(dst);

#define xor_src_dst(dst, src, offset, xreg) \
	vpxord offset(src), xreg, xreg; \
	vmovdqu32 xreg, offset(dst);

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

/**********************************************************************
  16-way chacha20
 **********************************************************************/

#define ROTATE2(v1,v2,c)	\
	vprold $(c), v1, v1;	\
	vprold $(c), v2, v2;

#define XOR(ds,s) \
	vpxord s, ds, ds;

#define PLUS(ds,s) \
	vpaddd s, ds, ds;

#define QUARTERROUND2(a1,b1,c1,d1,a2,b2,c2,d2)			\
	PLUS(a1,b1); PLUS(a2,b2); XOR(d1,a1); XOR(d2,a2);	\
	    ROTATE2(d1, d2, 16);				\
	PLUS(c1,d1); PLUS(c2,d2); XOR(b1,c1); XOR(b2,c2);	\
	    ROTATE2(b1, b2, 12);				\
	PLUS(a1,b1); PLUS(a2,b2); XOR(d1,a1); XOR(d2,a2);	\
	    ROTATE2(d1, d2, 8);					\
	PLUS(c1,d1); PLUS(c2,d2); XOR(b1,c1); XOR(b2,c2);	\
	    ROTATE2(b1, b2, 7);

/**********************************************************************
  1-way/2-way (xmm), 4-way (ymm) 8-way chacha20 (zmm)
 **********************************************************************/

#define ROTATE(v1,c)			\
	vprold $(c), v1, v1;		\

#define WORD_SHUF(v1,shuf)		\
	vpshufd $shuf, v1, v1;

#define QUARTERROUND(x0,x1,x2,x3,shuf_x1,shuf_x2,shuf_x3) \
	PLUS(x0, x1); XOR(x3, x0); ROTATE(x3, 16); \
	PLUS(x2, x3); XOR(x1, x2); ROTATE(x1, 12); \
	PLUS(x0, x1); XOR(x3, x0); ROTATE(x3, 8); \
	PLUS(x2, x3); \
	  WORD_SHUF(x3, shuf_x3); \
		      XOR(x1, x2); \
	  WORD_SHUF(x2, shuf_x2); \
				   ROTATE(x1, 7); \
	  WORD_SHUF(x1, shuf_x1);

.align 64
ELF(.type _gcry_chacha20_amd64_avx512_data,@object;)
_gcry_chacha20_amd64_avx512_data:
.Lcounter_0_1_2_3:
.Lcounter_0_1:
	.long 0,0,0,0
.Lone:
	.long 1,0,0,0
.Lcounter_2_3:
.Ltwo:
	.long 2,0,0,0
.Lthree:
	.long 3,0,0,0
.Lcounter_4_5_6_7:
	.long 4,0,0,0
	.long 5,0,0,0
	.long 6,0,0,0
	.long 7,0,0,0
.Leight:
	.long 8,0,0,0
	.long 8,0,0,0
	.long 8,0,0,0
	.long 8,0,0,0
.Lfour:
	.long 4,0,0,0
	.long 4,0,0,0
.Linc_counter:
	.byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
ELF(.size _gcry_chacha20_amd64_avx512_data,.-_gcry_chacha20_amd64_avx512_data)

.align 16
.globl _gcry_chacha20_amd64_avx512_blocks
ELF(.type _gcry_chacha20_amd64_avx512_blocks,@function;)
_gcry_chacha20_amd64_avx512_blocks:
	/* input:
	 *	%rdi: input
	 *	%rsi: dst
	 *	%rdx: src
	 *	%rcx: nblks
	 */
	CFI_STARTPROC();

	vpxord %xmm16, %xmm16, %xmm16;
	vpopcntb %zmm16, %zmm16; /* spec stop for old AVX512 CPUs */

	cmpq $1, NBLKS;
	je .Lfast_single_block_handling;

	cmpq $16, NBLKS;
	jb .Lskip16;

	/* Load constants */
	vpmovzxbd .Linc_counter rRIP, COUNTER_ADD;

	/* Preload state */
	vpbroadcastd (0 * 4)(INPUT), S0;
	vpbroadcastd (1 * 4)(INPUT), S1;
	vpbroadcastd (2 * 4)(INPUT), S2;
	vpbroadcastd (3 * 4)(INPUT), S3;
	vpbroadcastd (4 * 4)(INPUT), S4;
	vpbroadcastd (5 * 4)(INPUT), S5;
	vpbroadcastd (6 * 4)(INPUT), S6;
	vpbroadcastd (7 * 4)(INPUT), S7;
	vpbroadcastd (8 * 4)(INPUT), S8;
	vpbroadcastd (14 * 4)(INPUT), S14;
	vpbroadcastd (15 * 4)(INPUT), S15;

.align 16
.Loop16:
	/* Process 16 ChaCha20 blocks */
	movl $20, ROUND;
	subq $16, NBLKS;

	/* Construct counter vectors X12 and X13 */
	vpaddd (12 * 4)(INPUT){1to16}, COUNTER_ADD, X12;
	vpbroadcastd (13 * 4)(INPUT), X13;
	vpcmpud $6, X12, COUNTER_ADD, %k2;
	vpaddd .Lone rRIP {1to16}, X13, X13{%k2};
	vmovdqa32 X12, X12_SAVE;
	vmovdqa32 X13, X13_SAVE;

	/* Load vectors */
	vmovdqa32 S0, X0;
	vmovdqa32 S4, X4;
	vmovdqa32 S8, X8;
	vmovdqa32 S1, X1;
	vmovdqa32 S5, X5;
	vpbroadcastd (9 * 4)(INPUT), X9;
	QUARTERROUND2(X0, X4,  X8, X12,   X1, X5,  X9, X13)
	vmovdqa32 S2, X2;
	vmovdqa32 S6, X6;
	vpbroadcastd (10 * 4)(INPUT), X10;
	vmovdqa32 S14, X14;
	vmovdqa32 S3, X3;
	vmovdqa32 S7, X7;
	vpbroadcastd (11 * 4)(INPUT), X11;
	vmovdqa32 S15, X15;

	/* Update counter */
	addq $16, (12 * 4)(INPUT);
	jmp .Lround2_entry_16;

.align 16
.Lround2_16:
	QUARTERROUND2(X2, X7,  X8, X13,   X3, X4,  X9, X14)
	QUARTERROUND2(X0, X4,  X8, X12,   X1, X5,  X9, X13)
.Lround2_entry_16:
	QUARTERROUND2(X2, X6, X10, X14,   X3, X7, X11, X15)
	QUARTERROUND2(X0, X5, X10, X15,   X1, X6, X11, X12)
	subl $2, ROUND;
	jnz .Lround2_16;

	PLUS(X0, S0);
	PLUS(X1, S1);
	PLUS(X5, S5);
	PLUS(X6, S6);
	PLUS(X10, (10 * 4)(INPUT){1to16});
	PLUS(X11, (11 * 4)(INPUT){1to16});
	PLUS(X15, S15);
	PLUS(X12, X12_SAVE);
	QUARTERROUND2(X2, X7,  X8, X13,   X3, X4,  X9, X14)

	PLUS(X2, S2);
	PLUS(X3, S3);
	PLUS(X4, S4);
	PLUS(X7, S7);
	transpose_4x4(X0, X1, X2, X3, TMP0, TMP1);
	transpose_4x4(X4, X5, X6, X7, TMP0, TMP1);
	PLUS(X8, S8);
	PLUS(X9, (9 * 4)(INPUT){1to16});
	PLUS(X13, X13_SAVE);
	PLUS(X14, S14);
	transpose_4x4(X8, X9, X10, X11, TMP0, TMP1);
	transpose_4x4(X12, X13, X14, X15, TMP0, TMP1);

	transpose_16byte_4x4(X0, X4, X8, X12, TMP0, TMP1);
	xor_src_dst_4x4(DST, SRC, (64 * 0), (64 * 4), X0, X4, X8, X12);
	transpose_16byte_4x4(X1, X5, X9, X13, TMP0, TMP1);
	xor_src_dst_4x4(DST, SRC, (64 * 1), (64 * 4), X1, X5, X9, X13);
	transpose_16byte_4x4(X2, X6, X10, X14, TMP0, TMP1);
	xor_src_dst_4x4(DST, SRC, (64 * 2), (64 * 4), X2, X6, X10, X14);
	transpose_16byte_4x4(X3, X7, X11, X15, TMP0, TMP1);
	xor_src_dst_4x4(DST, SRC, (64 * 3), (64 * 4), X3, X7, X11, X15);

	leaq (16 * 64)(SRC), SRC;
	leaq (16 * 64)(DST), DST;
	cmpq $16, NBLKS;
	jae .Loop16;

	/* clear the used vector registers */
	vzeroupper;
	clear_zmm16_zmm31();
	kxorq %k2, %k2, %k2;

	cmpq $0, NBLKS;
	je .Ldone;

.align 8
.Lskip16:
	cmpq $8, NBLKS;
	jb .Lskip8;

	/* Load constants */
	vmovdqa32 .Lcounter_0_1_2_3 rRIP, X4;
	vmovdqa32 .Lcounter_4_5_6_7 rRIP, X5;

	/* Load state */
	vbroadcasti32x4 (0 * 4)(INPUT), X10;
	vbroadcasti32x4 (4 * 4)(INPUT), X11;
	vbroadcasti32x4 (8 * 4)(INPUT), X12;
	vbroadcasti32x4 (12 * 4)(INPUT), X13;

	/* Process eight ChaCha20 blocks (ZMM) */
	movl $20, ROUND;
	subq $8, NBLKS;

	vmovdqa32 X10, X0;
	vmovdqa32 X11, X1;
	vmovdqa32 X12, X2;
	vpaddq X4, X13, X3;
	vmovdqa32 X3, X6;

	vmovdqa32 X10, X8;
	vmovdqa32 X11, X9;
	vmovdqa32 X12, X14;
	vpaddq X5, X13, X15;
	vmovdqa32 X15, X7;

	vpaddq .Leight rRIP, X13, X13; /* Update counter */

.align 16
.Lround2_8:
	QUARTERROUND(X0, X1, X2,  X3,  0x39, 0x4e, 0x93);
	QUARTERROUND(X8, X9, X14, X15, 0x39, 0x4e, 0x93);
	QUARTERROUND(X0, X1, X2,  X3,  0x93, 0x4e, 0x39);
	QUARTERROUND(X8, X9, X14, X15, 0x93, 0x4e, 0x39);
	subl $2, ROUND;
	jnz .Lround2_8;

	PLUS(X0, X10);
	PLUS(X1, X11);
	PLUS(X2, X12);
	PLUS(X3, X6);

	PLUS(X8, X10);
	PLUS(X9, X11);
	PLUS(X14, X12);
	PLUS(X15, X7);

	transpose_16byte_4x4(X0, X1, X2, X3, X6, X7);
	xor_src_dst_4x4(DST, SRC, 0 * 16, 4 * 16, X0, X1, X2, X3);
	transpose_16byte_4x4(X8, X9, X14, X15, X6, X7);
	xor_src_dst_4x4(DST, SRC, 16 * 16, 4 * 16, X8, X9, X14, X15);
	lea (8 * 64)(DST), DST;
	lea (8 * 64)(SRC), SRC;

	/* Store counter */
	vmovdqu X13x, (12 * 4)(INPUT);

	vzeroupper;

.align 8
.Lskip8:
	cmpq $0, NBLKS;
	je .Ldone;

	/* Load constants */
	vmovdqa .Lcounter_0_1 rRIP, X4y;
	vmovdqa .Lcounter_2_3 rRIP, X5y;

	/* Load state */
	vbroadcasti128 (0 * 4)(INPUT), X10y;
	vbroadcasti128 (4 * 4)(INPUT), X11y;
	vbroadcasti128 (8 * 4)(INPUT), X12y;
	vbroadcasti128 (12 * 4)(INPUT), X13y;

	cmpq $4, NBLKS;
	jb .Lskip4;

	/* Process four ChaCha20 blocks (YMM) */
	movl $20, ROUND;
	subq $4, NBLKS;

	vmovdqa X10y, X0y;
	vmovdqa X11y, X1y;
	vmovdqa X12y, X2y;
	vpaddq X4y, X13y, X3y;
	vmovdqa X3y, X6y;

	vmovdqa X10y, X8y;
	vmovdqa X11y, X9y;
	vmovdqa X12y, X14y;
	vpaddq X5y, X13y, X15y;
	vmovdqa X15y, X7y;

	vpaddq .Lfour rRIP, X13y, X13y; /* Update counter */

.align 16
.Lround2_4:
	QUARTERROUND(X0y, X1y, X2y,  X3y,  0x39, 0x4e, 0x93);
	QUARTERROUND(X8y, X9y, X14y, X15y, 0x39, 0x4e, 0x93);
	QUARTERROUND(X0y, X1y, X2y,  X3y,  0x93, 0x4e, 0x39);
	QUARTERROUND(X8y, X9y, X14y, X15y, 0x93, 0x4e, 0x39);
	subl $2, ROUND;
	jnz .Lround2_4;

	PLUS(X0y, X10y);
	PLUS(X1y, X11y);
	PLUS(X2y, X12y);
	PLUS(X3y, X6y);

	PLUS(X8y, X10y);
	PLUS(X9y, X11y);
	PLUS(X14y, X12y);
	PLUS(X15y, X7y);

	transpose_16byte_2x2(X0y, X1y, X6y);
	transpose_16byte_2x2(X2y, X3y, X6y);
	xor_src_dst_4x4(DST, SRC, 0 * 8, 4 * 8, X0y, X2y, X1y, X3y);
	transpose_16byte_2x2(X8y, X9y, X6y);
	transpose_16byte_2x2(X14y, X15y, X6y);
	xor_src_dst_4x4(DST, SRC, 16 * 8, 4 * 8, X8y, X14y, X9y, X15y);
	lea (4 * 64)(DST), DST;
	lea (4 * 64)(SRC), SRC;

	vzeroupper;

.align 8
.Lskip4:
	cmpq $2, NBLKS;
	jb .Lskip2;

	/* Process two ChaCha20 blocks (XMM) */
	movl $20, ROUND;
	subq $2, NBLKS;

	vmovdqa X10x, X0x;
	vmovdqa X11x, X1x;
	vmovdqa X12x, X2x;
	vmovdqa X13x, X3x;

	vmovdqa X10x, X8x;
	vmovdqa X11x, X9x;
	vmovdqa X12x, X14x;
	vpaddq .Lone rRIP, X13x, X15x;
	vmovdqa X15x, X7x;

.align 16
.Lround2_2:
	QUARTERROUND(X0x, X1x, X2x,  X3x,  0x39, 0x4e, 0x93);
	QUARTERROUND(X8x, X9x, X14x, X15x, 0x39, 0x4e, 0x93);
	QUARTERROUND(X0x, X1x, X2x,  X3x,  0x93, 0x4e, 0x39);
	QUARTERROUND(X8x, X9x, X14x, X15x, 0x93, 0x4e, 0x39);
	subl $2, ROUND;
	jnz .Lround2_2;

	PLUS(X0x, X10x);
	PLUS(X1x, X11x);
	PLUS(X2x, X12x);
	PLUS(X3x, X13x);

	vpaddq .Ltwo rRIP, X13x, X13x; /* Update counter */

	PLUS(X8x, X10x);
	PLUS(X9x, X11x);
	PLUS(X14x, X12x);
	PLUS(X15x, X7x);

	xor_src_dst_4x4(DST, SRC, 0 * 4, 4 * 4, X0x, X1x, X2x, X3x);
	xor_src_dst_4x4(DST, SRC, 16 * 4, 4 * 4, X8x, X9x, X14x, X15x);
	lea (2 * 64)(DST), DST;
	lea (2 * 64)(SRC), SRC;

.align 8
.Lskip2:
	cmpq $0, NBLKS;
	je .Lskip1;
	jmp .Lhandle_single_block;

.align 8
.Lfast_single_block_handling:
	/* Load constants */
	vmovdqa .Lcounter_0_1 rRIP, X4x;
	vmovdqa .Lcounter_2_3 rRIP, X5x;

	/* Load state */
	vmovdqa (0 * 4)(INPUT), X10x;
	vmovdqa (4 * 4)(INPUT), X11x;
	vmovdqa (8 * 4)(INPUT), X12x;
	vmovdqa (12 * 4)(INPUT), X13x;

.Lhandle_single_block:
	/* Process one ChaCha20 block (XMM) */
	movl $20, ROUND;
	subq $1, NBLKS;

	vmovdqa X10x, X0x;
	vmovdqa X11x, X1x;
	vmovdqa X12x, X2x;
	vmovdqa X13x, X3x;

.align 16
.Lround2_1:
	QUARTERROUND(X0x, X1x, X2x, X3x, 0x39, 0x4e, 0x93);
	QUARTERROUND(X0x, X1x, X2x, X3x, 0x93, 0x4e, 0x39);
	subl $2, ROUND;
	jnz .Lround2_1;

	PLUS(X0x, X10x);
	PLUS(X1x, X11x);
	PLUS(X2x, X12x);
	PLUS(X3x, X13x);

	vpaddq .Lone rRIP, X13x, X13x; /* Update counter */

	xor_src_dst_4x4(DST, SRC, 0 * 4, 4 * 4, X0x, X1x, X2x, X3x);
	/*lea (1 * 64)(DST), DST;*/
	/*lea (1 * 64)(SRC), SRC;*/

.align 8
.Lskip1:
	/* Store counter */
	vmovdqu X13x, (12 * 4)(INPUT);

.align 8
.Ldone:
	vzeroall; /* clears ZMM0-ZMM15 */

	xorl %eax, %eax;
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_chacha20_amd64_avx512_blocks,
	  .-_gcry_chacha20_amd64_avx512_blocks;)

#endif /*defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS)*/
#endif /*__x86_64*/
