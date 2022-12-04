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

#define Y0 %zmm16
#define Y1 %zmm17
#define Y2 %zmm18
#define Y3 %zmm19
#define Y4 %zmm20
#define Y5 %zmm21
#define Y6 %zmm22
#define Y7 %zmm23
#define Y8 %zmm24
#define Y9 %zmm25
#define Y10 %zmm26
#define Y11 %zmm27
#define Y12 %zmm28
#define Y13 %zmm29
#define Y14 %zmm30
#define Y15 %zmm31

#define X12_SAVE (0*64)(%rsp)
#define X13_SAVE (1*64)(%rsp)
#define Y12_SAVE (2*64)(%rsp)
#define Y13_SAVE (3*64)(%rsp)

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

#define xor_src_dst_4x4(dst, src, offset, add, x0, x4, x8, x12) \
	vpxord (offset + 0 * (add))(src), x0, x0; \
	vpxord (offset + 1 * (add))(src), x4, x4; \
	vpxord (offset + 2 * (add))(src), x8, x8; \
	vpxord (offset + 3 * (add))(src), x12, x12; \
	vmovdqu32 x0, (offset + 0 * (add))(dst); \
	vmovdqu32 x4, (offset + 1 * (add))(dst); \
	vmovdqu32 x8, (offset + 2 * (add))(dst); \
	vmovdqu32 x12, (offset + 3 * (add))(dst);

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

#define QUARTERROUND4(a1,b1,c1,d1,a2,b2,c2,d2,a3,b3,c3,d3,a4,b4,c4,d4)	\
	PLUS(a1,b1); PLUS(a2,b2); PLUS(a3,b3); PLUS(a4,b4);	\
	  XOR(d1,a1); XOR(d2,a2); XOR(d3,a3); XOR(d4,a4);	\
	    ROTATE2(d1, d2, 16); ROTATE2(d3, d4, 16);		\
	PLUS(c1,d1); PLUS(c2,d2); PLUS(c3,d3); PLUS(c4,d4);	\
	  XOR(b1,c1); XOR(b2,c2); XOR(b3,c3); XOR(b4,c4);	\
	    ROTATE2(b1, b2, 12); ROTATE2(b3, b4, 12);		\
	PLUS(a1,b1); PLUS(a2,b2); PLUS(a3,b3); PLUS(a4,b4);	\
	  XOR(d1,a1); XOR(d2,a2); XOR(d3,a3); XOR(d4,a4);	\
	    ROTATE2(d1, d2, 8); ROTATE2(d3, d4, 8);		\
	PLUS(c1,d1); PLUS(c2,d2); PLUS(c3,d3); PLUS(c4,d4);	\
	  XOR(b1,c1); XOR(b2,c2); XOR(b3,c3); XOR(b4,c4);	\
	    ROTATE2(b1, b2, 7); ROTATE2(b3, b4, 7);

.align 64
ELF(.type _gcry_chacha20_amd64_avx512_data,@object;)
_gcry_chacha20_amd64_avx512_data:
.Linc_counter0to15:
	.long 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
.Linc_counter16to31:
	.long 16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
.Lone:
	.long 1,0,0,0
ELF(.size _gcry_chacha20_amd64_avx512_data,.-_gcry_chacha20_amd64_avx512_data)

.align 16
.globl _gcry_chacha20_amd64_avx512_blocks16
ELF(.type _gcry_chacha20_amd64_avx512_blocks16,@function;)
_gcry_chacha20_amd64_avx512_blocks16:
	/* input:
	 *	%rdi: input
	 *	%rsi: dst
	 *	%rdx: src
	 *	%rcx: nblks (multiple of 16)
	 */
	CFI_STARTPROC();

	vpxord %xmm16, %xmm16, %xmm16;
	vpopcntb %zmm16, %zmm16; /* spec stop for old AVX512 CPUs */

	pushq %rbp;
	CFI_PUSH(%rbp);
	movq %rsp, %rbp;
	CFI_DEF_CFA_REGISTER(%rbp);

	subq $(4 * 64), %rsp;
	andq $~63, %rsp;

	cmpq $32, NBLKS;
	jb .Lcheck16;

.align 16
.Loop32:
	/* Process 32 parallel ChaCha20 blocks. */
	subq $32, NBLKS;
	movl $20, ROUND;

	/* Construct counter vectors X12, X13, Y12 and Y13 */
	vpbroadcastd (12 * 4)(INPUT), X12;
	vpbroadcastd (13 * 4)(INPUT), X13;
	vmovdqa32 .Linc_counter0to15 rRIP, X0;
	vmovdqa32 .Linc_counter16to31 rRIP, X1;
	vpbroadcastd .Lone rRIP, X2;
	vmovdqa32 X12, Y12;
	vmovdqa32 X13, Y13;
	vpaddd X0, X12, X12;
	vpcmpud $1, X0, X12, %k2;
	vpaddd X2, X13, X13{%k2};
	vpaddd X1, Y12, Y12;
	vpcmpud $1, X1, Y12, %k2;
	vpaddd X2, Y13, Y13{%k2};

	/* Load vectors */
	vpbroadcastd (0 * 4)(INPUT), X0;
	vpbroadcastd (4 * 4)(INPUT), X4;
	vmovdqa32 X0, Y0;
	vmovdqa32 X4, Y4;
	vpbroadcastd (8 * 4)(INPUT), X8;
	vpbroadcastd (1 * 4)(INPUT), X1;
	vmovdqa32 X8, Y8;
	vmovdqa32 X1, Y1;
	vpbroadcastd (5 * 4)(INPUT), X5;
	vpbroadcastd (9 * 4)(INPUT), X9;
	vmovdqa32 X5, Y5;
	vmovdqa32 X9, Y9;
	vmovdqa32 X12, X12_SAVE;
	vmovdqa32 X13, X13_SAVE;
	QUARTERROUND2(X0, X4,  X8, X12,   X1, X5,  X9, X13)
	vmovdqa32 Y12, Y12_SAVE;
	vmovdqa32 Y13, Y13_SAVE;
	QUARTERROUND2(Y0, Y4,  Y8, Y12,   Y1, Y5,  Y9, Y13)
	vpbroadcastd (2 * 4)(INPUT), X2;
	vpbroadcastd (6 * 4)(INPUT), X6;
	vmovdqa32 X2, Y2;
	vmovdqa32 X6, Y6;
	vpbroadcastd (10 * 4)(INPUT), X10;
	vpbroadcastd (14 * 4)(INPUT), X14;
	vmovdqa32 X10, Y10;
	vmovdqa32 X14, Y14;
	vpbroadcastd (3 * 4)(INPUT), X3;
	vpbroadcastd (7 * 4)(INPUT), X7;
	vmovdqa32 X3, Y3;
	vmovdqa32 X7, Y7;
	vpbroadcastd (11 * 4)(INPUT), X11;
	vpbroadcastd (15 * 4)(INPUT), X15;
	vmovdqa32 X11, Y11;
	vmovdqa32 X15, Y15;

	/* Update counter */
	addq $32, (12 * 4)(INPUT);
	jmp .Lround2_entry_32;

.align 16
.Lround2_32:
	QUARTERROUND2(X2, X7,  X8, X13,   X3, X4,  X9, X14)
	QUARTERROUND2(Y2, Y7,  Y8, Y13,   Y3, Y4,  Y9, Y14)
	QUARTERROUND2(X0, X4,  X8, X12,   X1, X5,  X9, X13)
	QUARTERROUND2(Y0, Y4,  Y8, Y12,   Y1, Y5,  Y9, Y13)
.Lround2_entry_32:
	QUARTERROUND2(X2, X6, X10, X14,   X3, X7, X11, X15)
	QUARTERROUND2(Y2, Y6, Y10, Y14,   Y3, Y7, Y11, Y15)
	QUARTERROUND2(X0, X5, X10, X15,   X1, X6, X11, X12)
	QUARTERROUND2(Y0, Y5, Y10, Y15,   Y1, Y6, Y11, Y12)
	subl $2, ROUND;
	jnz .Lround2_32;

#define PLUS2_BCAST(dst1, dst2, src_word, tmp) \
	vpbroadcastd src_word, tmp; \
	vpaddd tmp, dst1, dst1; \
	vpaddd tmp, dst2, dst2;

	PLUS(X12, X12_SAVE);
	PLUS(Y12, Y12_SAVE);
	vmovdqa32 Y12, Y12_SAVE;
	PLUS2_BCAST(X0, Y0, (0 * 4)(INPUT), Y12);
	PLUS2_BCAST(X1, Y1, (1 * 4)(INPUT), Y12);
	PLUS2_BCAST(X5, Y5, (5 * 4)(INPUT), Y12);
	PLUS2_BCAST(X6, Y6, (6 * 4)(INPUT), Y12);
	PLUS2_BCAST(X10, Y10, (10 * 4)(INPUT), Y12);
	PLUS2_BCAST(X11, Y11, (11 * 4)(INPUT), Y12);
	PLUS2_BCAST(X15, Y15, (15 * 4)(INPUT), Y12);
	vmovdqa32 Y15, X12_SAVE;
	QUARTERROUND2(X2, X7,  X8, X13,   X3, X4,  X9, X14)
	QUARTERROUND2(Y2, Y7,  Y8, Y13,   Y3, Y4,  Y9, Y14)
	PLUS2_BCAST(X2, Y2, (2 * 4)(INPUT), Y12);
	PLUS2_BCAST(X3, Y3, (3 * 4)(INPUT), Y12);
	transpose_4x4(X0, X1, X2, X3, Y12, Y15);
	transpose_4x4(Y0, Y1, Y2, Y3, Y12, Y15);
	PLUS2_BCAST(X4, Y4, (4 * 4)(INPUT), Y12);
	PLUS2_BCAST(X7, Y7, (7 * 4)(INPUT), Y12);
	transpose_4x4(X4, X5, X6, X7, Y12, Y15);
	transpose_4x4(Y4, Y5, Y6, Y7, Y12, Y15);
	PLUS2_BCAST(X8, Y8, (8 * 4)(INPUT), Y12);
	PLUS2_BCAST(X9, Y9, (9 * 4)(INPUT), Y12);
	PLUS2_BCAST(X14, Y14, (14 * 4)(INPUT), Y12);
	PLUS(X13, X13_SAVE);
	PLUS(Y13, Y13_SAVE);
	transpose_4x4(X8, X9, X10, X11, Y12, Y15);
	transpose_4x4(X12, X13, X14, X15, Y12, Y15);
	transpose_16byte_4x4(X0, X4, X8, X12, Y12, Y15);
	vmovdqa32 Y12_SAVE, Y12;
	vmovdqa32 X12_SAVE, Y15;
	xor_src_dst_4x4(DST, SRC, (64 * 0), (64 * 4), X0, X4, X8, X12);
	transpose_4x4(Y8, Y9, Y10, Y11, X0, X4);
	transpose_4x4(Y12, Y13, Y14, Y15, X0, X4);
	transpose_16byte_4x4(X1, X5, X9, X13, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 1), (64 * 4), X1, X5, X9, X13);
	transpose_16byte_4x4(X2, X6, X10, X14, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 2), (64 * 4), X2, X6, X10, X14);
	transpose_16byte_4x4(X3, X7, X11, X15, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 3), (64 * 4), X3, X7, X11, X15);
	transpose_16byte_4x4(Y0, Y4, Y8, Y12, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 16), (64 * 4), Y0, Y4, Y8, Y12);
	transpose_16byte_4x4(Y1, Y5, Y9, Y13, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 17), (64 * 4), Y1, Y5, Y9, Y13);
	transpose_16byte_4x4(Y2, Y6, Y10, Y14, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 18), (64 * 4), Y2, Y6, Y10, Y14);
	transpose_16byte_4x4(Y3, Y7, Y11, Y15, X0, X4);
	xor_src_dst_4x4(DST, SRC, (64 * 19), (64 * 4), Y3, Y7, Y11, Y15);

	leaq (32 * 64)(SRC), SRC;
	leaq (32 * 64)(DST), DST;
	cmpq $32, NBLKS;
	jae .Loop32;

	clear_zmm16_zmm31();
	vmovdqa32 %zmm16, X12_SAVE;
	vmovdqa32 %zmm16, Y12_SAVE;
	vmovdqa32 %zmm16, X13_SAVE;
	vmovdqa32 %zmm16, Y13_SAVE;

.align 16
.Lcheck16:
	cmpq $16, NBLKS;
	jb .Ldone;
.align 16
.Loop16:
	/* Process 16 parallel ChaCha20 blocks. */
	subq $16, NBLKS;
	movl $20, ROUND;

	/* Construct counter vectors X12 and X13 */
	vmovdqa32 .Linc_counter0to15 rRIP, X0;
	vpbroadcastd (12 * 4)(INPUT), X12;
	vpbroadcastd (13 * 4)(INPUT), X13;
	vpaddd X0, X12, X12;
	vpcmpud $1, X0, X12, %k2;
	vpaddd .Lone rRIP {1to16}, X13, X13{%k2};
	vmovdqa32 X12, X12_SAVE;
	vmovdqa32 X13, X13_SAVE;

	/* Load vectors */
	vpbroadcastd (0 * 4)(INPUT), X0;
	vpbroadcastd (4 * 4)(INPUT), X4;
	vpbroadcastd (8 * 4)(INPUT), X8;
	vpbroadcastd (1 * 4)(INPUT), X1;
	vpbroadcastd (5 * 4)(INPUT), X5;
	vpbroadcastd (9 * 4)(INPUT), X9;
	QUARTERROUND2(X0, X4,  X8, X12,   X1, X5,  X9, X13)
	vpbroadcastd (2 * 4)(INPUT), X2;
	vpbroadcastd (6 * 4)(INPUT), X6;
	vpbroadcastd (10 * 4)(INPUT), X10;
	vpbroadcastd (14 * 4)(INPUT), X14;
	vpbroadcastd (3 * 4)(INPUT), X3;
	vpbroadcastd (7 * 4)(INPUT), X7;
	vpbroadcastd (11 * 4)(INPUT), X11;
	vpbroadcastd (15 * 4)(INPUT), X15;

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

	PLUS(X0, (0 * 4)(INPUT){1to16});
	PLUS(X1, (1 * 4)(INPUT){1to16});
	PLUS(X5, (5 * 4)(INPUT){1to16});
	PLUS(X6, (6 * 4)(INPUT){1to16});
	PLUS(X10, (10 * 4)(INPUT){1to16});
	PLUS(X11, (11 * 4)(INPUT){1to16});
	PLUS(X15, (15 * 4)(INPUT){1to16});
	PLUS(X12, X12_SAVE);
	QUARTERROUND2(X2, X7,  X8, X13,   X3, X4,  X9, X14)

	PLUS(X2, (2 * 4)(INPUT){1to16});
	PLUS(X3, (3 * 4)(INPUT){1to16});
	PLUS(X4, (4 * 4)(INPUT){1to16});
	PLUS(X7, (7 * 4)(INPUT){1to16});
	PLUS(X8, (8 * 4)(INPUT){1to16});
	PLUS(X9, (9 * 4)(INPUT){1to16});
	PLUS(X13, X13_SAVE);
	PLUS(X14, (14 * 4)(INPUT){1to16});
	transpose_4x4(X0, X1, X2, X3, Y0, Y1);
	transpose_4x4(X4, X5, X6, X7, Y0, Y1);
	transpose_4x4(X8, X9, X10, X11, Y0, Y1);
	transpose_4x4(X12, X13, X14, X15, Y0, Y1);

	transpose_16byte_4x4(X0, X4, X8, X12, Y0, Y1);
	xor_src_dst_4x4(DST, SRC, (64 * 0), (64 * 4), X0, X4, X8, X12);
	transpose_16byte_4x4(X1, X5, X9, X13, Y0, Y1);
	xor_src_dst_4x4(DST, SRC, (64 * 1), (64 * 4), X1, X5, X9, X13);
	transpose_16byte_4x4(X2, X6, X10, X14, Y0, Y1);
	xor_src_dst_4x4(DST, SRC, (64 * 2), (64 * 4), X2, X6, X10, X14);
	transpose_16byte_4x4(X3, X7, X11, X15, Y0, Y1);
	xor_src_dst_4x4(DST, SRC, (64 * 3), (64 * 4), X3, X7, X11, X15);

	leaq (16 * 64)(SRC), SRC;
	leaq (16 * 64)(DST), DST;
	cmpq $16, NBLKS;
	jae .Loop16;

	/* clear the used vector registers */
	vpxord Y0, Y0, Y0;
	vpxord Y1, Y1, Y1;

.Ldone:
	/* clear the used vector registers */
	kxord %k2, %k2, %k2;
	vzeroall; /* clears ZMM0-ZMM15 */
	leave;
	CFI_LEAVE();
	xorl %eax, %eax;
	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_chacha20_amd64_avx512_blocks16,
	  .-_gcry_chacha20_amd64_avx512_blocks16;)

#endif /*defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS)*/
#endif /*__x86_64*/
