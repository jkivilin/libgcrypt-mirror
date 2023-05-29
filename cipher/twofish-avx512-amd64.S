/* twofish-avx512-amd64.S  -  AMD64/AVX512 implementation of Twofish cipher
 *
 * Copyright (C) 2023 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
    defined(ENABLE_AVX512_SUPPORT)

#include "asm-common-amd64.h"

.text

/* structure of TWOFISH_context: */
#define s0	0
#define s1	((s0) + 4 * 256)
#define s2	((s1) + 4 * 256)
#define s3	((s2) + 4 * 256)
#define w	((s3) + 4 * 256)
#define k	((w) + 4 * 8)

/* register macros */
#define CTX	%rdi

#define RROUND  %r12
#define RROUNDd %r12d
#define RS0	CTX
#define RS1	%r8
#define RS2	%r9
#define RS3	%r10
#define RK	%r11
#define RW	%rax

#define RA0	%zmm17
#define RB0	%zmm16
#define RC0	%zmm15
#define RD0	%zmm14
#define RA1	%zmm13
#define RB1	%zmm12
#define RC1	%zmm11
#define RD1	%zmm10

/* temp regs */
#define RX0	%zmm9
#define RY0	%zmm8
#define RX1	%zmm7
#define RY1	%zmm6
#define RIDX	%zmm5
#define RT0	%zmm4
#define RT1	%zmm3
#define RT2	%zmm2
#define RT3	%zmm1

#define RTMP0   RX0
#define RTMP1   RX1
#define RTMP2   RY0
#define RTMP3   RY1
#define RTMP4   RIDX

/* byte mask, (-1 >> 24) */
#define RBYTE	%zmm0

/**********************************************************************
  32-way AVX512 twofish
 **********************************************************************/

#define init_round_constants() \
	movl $0xffffffff, RROUNDd; \
	kmovw RROUNDd, %k0; \
	vpternlogd $0xff, RBYTE, RBYTE, RBYTE; \
	leaq k(CTX), RK; \
	leaq w(CTX), RW; \
	vpsrld $24, RBYTE, RBYTE; \
	leaq s1(CTX), RS1; \
	leaq s2(CTX), RS2; \
	leaq s3(CTX), RS3; \
	kmovw %k0, %k1; \
	kmovw %k0, %k2; \
	kmovw %k0, %k3; \
	kmovw %k0, %k4;

#define g32(ab, rs0, rs1, rs2, rs3, xy) \
	vpandd RBYTE, ab ## 0, RIDX; \
	vpgatherdd (rs0, RIDX, 4), xy ## 0 {%k1}; \
		\
		vpandd RBYTE, ab ## 1, RIDX; \
		vpgatherdd (rs0, RIDX, 4), xy ## 1 {%k2}; \
	    \
	    kmovw %k0, %k1; \
	    kmovw %k0, %k2; \
	\
	vpsrld $8, ab ## 0, RIDX; \
	vpandd RBYTE, RIDX, RIDX; \
	vpgatherdd (rs1, RIDX, 4), RT0 {%k3}; \
		\
		vpsrld $8, ab ## 1, RIDX; \
		vpandd RBYTE, RIDX, RIDX; \
		vpgatherdd (rs1, RIDX, 4), RT1 {%k4}; \
	    \
	    kmovw %k0, %k3; \
	    kmovw %k0, %k4; \
	\
	vpsrld $16, ab ## 0, RIDX; \
	vpandd RBYTE, RIDX, RIDX; \
	vpgatherdd (rs2, RIDX, 4), RT2 {%k1}; \
	vpternlogd $0x96, RT0, RT2, xy ## 0; \
		\
		vpsrld $16, ab ## 1, RIDX; \
		vpandd RBYTE, RIDX, RIDX; \
		vpgatherdd (rs2, RIDX, 4), RT3 {%k2}; \
		vpternlogd $0x96, RT1, RT3, xy ## 1; \
	    \
	    kmovw %k0, %k1; \
	    kmovw %k0, %k2; \
	\
	vpsrld $24, ab ## 0, RIDX; \
	vpgatherdd (rs3, RIDX, 4), RT0 {%k3}; \
	vpxord RT0, xy ## 0, xy ## 0; \
		\
		vpsrld $24, ab ## 1, RIDX; \
		vpgatherdd (rs3, RIDX, 4), RT1 {%k4}; \
		vpxord RT1, xy ## 1, xy ## 1; \
	    \
	    kmovw %k0, %k3; \
	    kmovw %k0, %k4;

#define g1_32(a, x) \
	g32(a, RS0, RS1, RS2, RS3, x);

#define g2_32(b, y) \
	g32(b, RS1, RS2, RS3, RS0, y);

#define encrypt_round_end32(a, b, c, d, nk, r) \
	vpaddd RY0, RX0, RX0; \
	vpaddd RX0, RY0, RY0; \
	vpbroadcastd ((nk))(RK,r), RT0; \
	vpaddd RT0, RX0, RX0; \
	vpbroadcastd 4+((nk))(RK,r), RT0; \
	vpaddd RT0, RY0, RY0; \
	\
	vpxord RY0, d ## 0, d ## 0; \
	\
	vpxord RX0, c ## 0, c ## 0; \
	vprord $1, c ## 0, c ## 0; \
	\
		vpaddd RY1, RX1, RX1; \
		vpaddd RX1, RY1, RY1; \
		vpbroadcastd ((nk))(RK,r), RT0; \
		vpaddd RT0, RX1, RX1; \
		vpbroadcastd 4+((nk))(RK,r), RT0; \
		vpaddd RT0, RY1, RY1; \
		\
		vpxord RY1, d ## 1, d ## 1; \
		\
		vpxord RX1, c ## 1, c ## 1; \
		vprord $1, c ## 1, c ## 1;

#define encrypt_round32(a, b, c, d, nk, r) \
	g2_32(b, RY); \
	\
	vprold $1, b ## 0, b ## 0; \
	\
		vprold $1, b ## 1, b ## 1; \
	\
	g1_32(a, RX); \
	\
	encrypt_round_end32(a, b, c, d, nk, r);

#define encrypt_round_first32(a, b, c, d, nk, r) \
	vprold $1, d ## 0, d ## 0; \
	\
		vprold $1, d ## 1, d ## 1; \
	\
	encrypt_round32(a, b, c, d, nk, r);

#define encrypt_round_last32(a, b, c, d, nk, r) \
	g2_32(b, RY); \
	\
	g1_32(a, RX); \
	\
	encrypt_round_end32(a, b, c, d, nk, r);

#define decrypt_round_end32(a, b, c, d, nk, r) \
	vpaddd RY0, RX0, RX0; \
	vpaddd RX0, RY0, RY0; \
	vpbroadcastd ((nk))(RK,r), RT0; \
	vpaddd RT0, RX0, RX0; \
	vpbroadcastd 4+((nk))(RK,r), RT0; \
	vpaddd RT0, RY0, RY0; \
	\
	vpxord RX0, c ## 0, c ## 0; \
	\
	vpxord RY0, d ## 0, d ## 0; \
	vprord $1, d ## 0, d ## 0; \
	\
		vpaddd RY1, RX1, RX1; \
		vpaddd RX1, RY1, RY1; \
		vpbroadcastd ((nk))(RK,r), RT0; \
		vpaddd RT0, RX1, RX1; \
		vpbroadcastd 4+((nk))(RK,r), RT0; \
		vpaddd RT0, RY1, RY1; \
		\
		vpxord RX1, c ## 1, c ## 1; \
		\
		vpxord RY1, d ## 1, d ## 1; \
		vprord $1, d ## 1, d ## 1;

#define decrypt_round32(a, b, c, d, nk, r) \
	g1_32(a, RX); \
	\
	vprold $1, a ## 0, a ## 0; \
	\
		vprold $1, a ## 1, a ## 1; \
	\
	g2_32(b, RY); \
	\
	decrypt_round_end32(a, b, c, d, nk, r);

#define decrypt_round_first32(a, b, c, d, nk, r) \
	vprold $1, c ## 0, c ## 0; \
	\
		vprold $1, c ## 1, c ## 1; \
	\
	decrypt_round32(a, b, c, d, nk, r)

#define decrypt_round_last32(a, b, c, d, nk, r) \
	g1_32(a, RX); \
	\
	g2_32(b, RY); \
	\
	decrypt_round_end32(a, b, c, d, nk, r);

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

#define inpack_enc16(a,b,c,d) \
	vpbroadcastd 4*0(RW), RT0; \
	vpxord RT0, a, a; \
	\
	vpbroadcastd 4*1(RW), RT0; \
	vpxord RT0, b, b; \
	\
	vpbroadcastd 4*2(RW), RT0; \
	vpxord RT0, c, c; \
	\
	vpbroadcastd 4*3(RW), RT0; \
	vpxord RT0, d, d;

#define outunpack_enc16(a,b,c,d) \
	vpbroadcastd 4*4(RW), RX0; \
	vpbroadcastd 4*5(RW), RY0; \
	vpxord RX0, c, RX0; \
	vpxord RY0, d, RY0; \
	\
	vpbroadcastd 4*6(RW), RT0; \
	vpxord RT0, a, c; \
	vpbroadcastd 4*7(RW), RT0; \
	vpxord RT0, b, d; \
	\
	vmovdqa32 RX0, a; \
	vmovdqa32 RY0, b;

#define inpack_dec16(a,b,c,d) \
	vpbroadcastd 4*4(RW), RX0; \
	vpbroadcastd 4*5(RW), RY0; \
	vpxord RX0, a, RX0; \
	vpxord RY0, b, RY0; \
	\
	vpbroadcastd 4*6(RW), RT0; \
	vpxord RT0, c, a; \
	vpbroadcastd 4*7(RW), RT0; \
	vpxord RT0, d, b; \
	\
	vmovdqa32 RX0, c; \
	vmovdqa32 RY0, d;

#define outunpack_dec16(a,b,c,d) \
	vpbroadcastd 4*0(RW), RT0; \
	vpxord RT0, a, a; \
	\
	vpbroadcastd 4*1(RW), RT0; \
	vpxord RT0, b, b; \
	\
	vpbroadcastd 4*2(RW), RT0; \
	vpxord RT0, c, c; \
	\
	vpbroadcastd 4*3(RW), RT0; \
	vpxord RT0, d, d;

#define transpose4x4_32(a,b,c,d) \
	transpose_4x4(a ## 0, b ## 0, c ## 0, d ## 0, RX0, RY0); \
	transpose_4x4(a ## 1, b ## 1, c ## 1, d ## 1, RX0, RY0);

#define inpack_enc32(a,b,c,d) \
	inpack_enc16(a ## 0, b ## 0, c ## 0, d ## 0); \
	inpack_enc16(a ## 1, b ## 1, c ## 1, d ## 1);

#define outunpack_enc32(a,b,c,d) \
	outunpack_enc16(a ## 0, b ## 0, c ## 0, d ## 0); \
	outunpack_enc16(a ## 1, b ## 1, c ## 1, d ## 1);

#define inpack_dec32(a,b,c,d) \
	inpack_dec16(a ## 0, b ## 0, c ## 0, d ## 0); \
	inpack_dec16(a ## 1, b ## 1, c ## 1, d ## 1);

#define outunpack_dec32(a,b,c,d) \
	outunpack_dec16(a ## 0, b ## 0, c ## 0, d ## 0); \
	outunpack_dec16(a ## 1, b ## 1, c ## 1, d ## 1);

.align 16
ELF(.type __twofish_enc_blk32,@function;)
__twofish_enc_blk32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	RA0, RB0, RC0, RD0, RA1, RB1, RC1, RD1: 32 parallel
	 *						plaintext blocks
	 * output:
	 *	RA0, RB0, RC0, RD0, RA1, RB1, RC1, RD1: 32 parallel
	 *						ciphertext blocks
	 */
	CFI_STARTPROC();

	pushq RROUND;
	CFI_PUSH(RROUND);

	init_round_constants();

	transpose4x4_32(RA, RB, RC, RD);
	inpack_enc32(RA, RB, RC, RD);

	xorl RROUNDd, RROUNDd;

	encrypt_round_first32(RA, RB, RC, RD, 0, RROUND);

.align 16
.Loop_enc32:
	encrypt_round32(RC, RD, RA, RB, 8, RROUND);
	encrypt_round32(RA, RB, RC, RD, 16, RROUND);
	leal 16(RROUNDd), RROUNDd;
	cmpl $8*14, RROUNDd;
	jb .Loop_enc32;

	encrypt_round_last32(RC, RD, RA, RB, 8, RROUND);

	outunpack_enc32(RA, RB, RC, RD);
	transpose4x4_32(RA, RB, RC, RD);

	popq RROUND;
	CFI_POP(RROUND);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_enc_blk32,.-__twofish_enc_blk32;)

.align 16
ELF(.type __twofish_dec_blk32,@function;)
__twofish_dec_blk32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	RA0, RB0, RC0, RD0, RA1, RB1, RC1, RD1: 32 parallel
	 *						plaintext blocks
	 * output:
	 *	RA0, RB0, RC0, RD0, RA1, RB1, RC1, RD1: 32 parallel
	 *						ciphertext blocks
	 */
	CFI_STARTPROC();

	pushq RROUND;
	CFI_PUSH(RROUND);

	init_round_constants();

	transpose4x4_32(RA, RB, RC, RD);
	inpack_dec32(RA, RB, RC, RD);

	movl $14*8, RROUNDd;

	decrypt_round_first32(RC, RD, RA, RB, 8, RROUND);

.align 16
.Loop_dec32:
	decrypt_round32(RA, RB, RC, RD, 0, RROUND);
	decrypt_round32(RC, RD, RA, RB, -8, RROUND);
	subl $16, RROUNDd;
	jnz .Loop_dec32;

	decrypt_round_last32(RA, RB, RC, RD, 0, RROUND);

	outunpack_dec32(RA, RB, RC, RD);
	transpose4x4_32(RA, RB, RC, RD);

	popq RROUND;
	CFI_POP(RROUND);

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size __twofish_dec_blk32,.-__twofish_dec_blk32;)

.align 16
.globl _gcry_twofish_avx512_blk32
ELF(.type   _gcry_twofish_avx512_blk32,@function;)
_gcry_twofish_avx512_blk32:
	/* input:
	 *	%rdi: ctx, CTX
	 *	%rsi: dst (32 blocks)
	 *	%rdx: src (32 blocks)
	 *	%ecx: encrypt
	 */
	CFI_STARTPROC();

	spec_stop_avx512;

	vmovdqu32 (0 * 64)(%rdx), RA0;
	vmovdqu32 (1 * 64)(%rdx), RB0;
	vmovdqu32 (2 * 64)(%rdx), RC0;
	vmovdqu32 (3 * 64)(%rdx), RD0;
	vmovdqu32 (4 * 64)(%rdx), RA1;
	vmovdqu32 (5 * 64)(%rdx), RB1;
	vmovdqu32 (6 * 64)(%rdx), RC1;
	vmovdqu32 (7 * 64)(%rdx), RD1;

	testl %ecx, %ecx;
	jz .Lblk32_dec;
		call __twofish_enc_blk32;
		jmp .Lblk32_end;
	.Lblk32_dec:
		call __twofish_dec_blk32;

.Lblk32_end:
	vmovdqu32 RA0, (0 * 64)(%rsi);
	vmovdqu32 RB0, (1 * 64)(%rsi);
	vmovdqu32 RC0, (2 * 64)(%rsi);
	vmovdqu32 RD0, (3 * 64)(%rsi);
	vmovdqu32 RA1, (4 * 64)(%rsi);
	vmovdqu32 RB1, (5 * 64)(%rsi);
	vmovdqu32 RC1, (6 * 64)(%rsi);
	vmovdqu32 RD1, (7 * 64)(%rsi);

	kxorq %k0, %k0, %k0;
	vpxord %ymm16, %ymm16, %ymm16;
	vpxord %ymm17, %ymm17, %ymm17;
	vzeroall;
        kmovw %k0, %k1;
        kmovw %k0, %k2;
        kmovw %k0, %k3;
        kmovw %k0, %k4;

	ret_spec_stop;
	CFI_ENDPROC();
ELF(.size _gcry_twofish_avx512_blk32,.-_gcry_twofish_avx512_blk32;)

#endif /*defined(USE_TWOFISH) && defined(ENABLE_AVX512_SUPPORT)*/
#endif /*__x86_64*/
