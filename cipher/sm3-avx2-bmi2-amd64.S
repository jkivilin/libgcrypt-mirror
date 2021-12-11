/* sm3-avx2-bmi2-amd64.S - Intel AVX2/BMI2 accelerated SM3 transform function
 * Copyright (C) 2021 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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

#ifdef __x86_64__
#include <config.h>

#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(HAVE_INTEL_SYNTAX_PLATFORM_AS) && \
    defined(HAVE_GCC_INLINE_ASM_AVX2) && defined(HAVE_GCC_INLINE_ASM_BMI2) && \
    defined(USE_SM3)

#include "asm-common-amd64.h"


/* Context structure */

#define state_h0 0
#define state_h1 4
#define state_h2 8
#define state_h3 12
#define state_h4 16
#define state_h5 20
#define state_h6 24
#define state_h7 28

/* Constants */

.text
.align 16
ELF(.type _gcry_sm3_avx2_consts,@object)
_gcry_sm3_avx2_consts:
.Lbe32mask:
  .long 0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f
ELF(.size _gcry_sm3_avx2_consts,.-_gcry_sm3_avx2_consts)

/* Round constant macros */

#define K0  0x79cc4519
#define K1  0xf3988a32
#define K2  0xe7311465
#define K3  0xce6228cb
#define K4  0x9cc45197
#define K5  0x3988a32f
#define K6  0x7311465e
#define K7  0xe6228cbc
#define K8  0xcc451979
#define K9  0x988a32f3
#define K10 0x311465e7
#define K11 0x6228cbce
#define K12 0xc451979c
#define K13 0x88a32f39
#define K14 0x11465e73
#define K15 0x228cbce6
#define K16 0x9d8a7a87
#define K17 0x3b14f50f
#define K18 0x7629ea1e
#define K19 0xec53d43c
#define K20 0xd8a7a879
#define K21 0xb14f50f3
#define K22 0x629ea1e7
#define K23 0xc53d43ce
#define K24 0x8a7a879d
#define K25 0x14f50f3b
#define K26 0x29ea1e76
#define K27 0x53d43cec
#define K28 0xa7a879d8
#define K29 0x4f50f3b1
#define K30 0x9ea1e762
#define K31 0x3d43cec5
#define K32 0x7a879d8a
#define K33 0xf50f3b14
#define K34 0xea1e7629
#define K35 0xd43cec53
#define K36 0xa879d8a7
#define K37 0x50f3b14f
#define K38 0xa1e7629e
#define K39 0x43cec53d
#define K40 0x879d8a7a
#define K41 0x0f3b14f5
#define K42 0x1e7629ea
#define K43 0x3cec53d4
#define K44 0x79d8a7a8
#define K45 0xf3b14f50
#define K46 0xe7629ea1
#define K47 0xcec53d43
#define K48 0x9d8a7a87
#define K49 0x3b14f50f
#define K50 0x7629ea1e
#define K51 0xec53d43c
#define K52 0xd8a7a879
#define K53 0xb14f50f3
#define K54 0x629ea1e7
#define K55 0xc53d43ce
#define K56 0x8a7a879d
#define K57 0x14f50f3b
#define K58 0x29ea1e76
#define K59 0x53d43cec
#define K60 0xa7a879d8
#define K61 0x4f50f3b1
#define K62 0x9ea1e762
#define K63 0x3d43cec5

/* Register macros */

#define RSTATE %rdi
#define RDATA  %rsi
#define RNBLKS %rdx

#define t0 %eax
#define t1 %ebx
#define t2 %ecx

#define a %r8d
#define b %r9d
#define c %r10d
#define d %r11d
#define e %r12d
#define f %r13d
#define g %r14d
#define h %r15d

#define W0 %ymm0
#define W1 %ymm1
#define W2 %ymm2
#define W3 %ymm3
#define W4 %ymm4
#define W5 %ymm5

#define YTMP0 %ymm6
#define YTMP1 %ymm7
#define YTMP2 %ymm8
#define YTMP3 %ymm9
#define YTMP4 %ymm10
#define YTMP5 %ymm11
#define YTMP6 %ymm12
#define YTMP7 %ymm13
#define YTMP8 %ymm14

#define XTMP0 %xmm6
#define XTMP1 %xmm7
#define XTMP2 %xmm8
#define XTMP3 %xmm9
#define XTMP4 %xmm10
#define XTMP5 %xmm11
#define XTMP6 %xmm12
#define XTMP7 %xmm13
#define XTMP8 %xmm14

#define YBSWAP_REG %ymm15
#define XBSWAP_REG %xmm15

/* Stack structure */

#define STACK_IW_SIZE       (32 * 2 * 3)
#define STACK_XW_SIZE       (32 * 2 * 18)
#define STACK_NBLKS_SIZE    8
#define STACK_BURN_SIZE     8
#define STACK_OLDSTACK_SIZE 8

#define STACK_IW            (0)
#define STACK_XW            (STACK_IW + STACK_IW_SIZE)
#define STACK_NBLKS         (STACK_XW + STACK_XW_SIZE)
#define STACK_BURN          (STACK_NBLKS + STACK_NBLKS_SIZE)
#define STACK_OLDSTACK      (STACK_BURN + STACK_BURN_SIZE)
#define STACK_SIZE          (STACK_OLDSTACK + STACK_OLDSTACK_SIZE)

/* Instruction helpers. */

#define roll3(v, src, dst) \
        movl src, dst; \
        roll $(v), dst;

#define addl2(a, out) \
        leal (a, out), out;

#define addl3(a, b, out) \
        leal (b, a), out;

/* Round function macros. */

#define GG1(x, y, z, o, t) \
        movl x, o; \
        xorl y, o; \
        xorl z, o;

#define FF1(x, y, z, o, t) GG1(x, y, z, o, t)

#define GG2(x, y, z, o, t) \
        andnl z, x, o; \
        movl y, t; \
        andl x, t; \
        addl2(t, o);

#define FF2(x, y, z, o, t) \
        movl y, o; \
        xorl x, o; \
        movl y, t; \
        andl x, t; \
        andl z, o; \
        xorl t, o;

#define R(i, data_idx, a, b, c, d, e, f, g, h, round, widx, wtype) \
        /* rol(a, 12) => t0 */ \
          roll3(12, a, t0); \
        /* rol (t0 + e + t), 7) => t1 */ \
          leal K##round(t0, e, 1), t1; \
          roll $7, t1; \
        /* h + w1 => h */ \
          addl wtype##_W1_ADDR_##data_idx(round, widx), h; \
        /* h + t1 => h */ \
          addl2(t1, h); \
        /* t1 ^ t0 => t0 */ \
          xorl t1, t0; \
        /* w1w2 + d => d */ \
          addl wtype##_W1W2_ADDR_##data_idx(round, widx), d; \
        /* FF##i(a,b,c) => t1 */ \
          FF##i(a, b, c, t1, t2); \
        /* d + t1 => d */ \
          addl2(t1, d); \
        /* GG#i(e,f,g) => t2 */ \
          GG##i(e, f, g, t2, t1); \
        /* h + t2 => h */ \
          addl2(t2, h); \
        /* rol (f, 19) => f */ \
          roll $19, f; \
        /* d + t0 => d */ \
          addl2(t0, d); \
        /* rol (b, 9) => b */ \
          roll $9, b; \
        /* P0(h) => h */ \
          roll3(9, h, t2); \
          roll3(17, h, t1); \
          xorl t2, h; \
          xorl t1, h;

#define R1(data_idx, a, b, c, d, e, f, g, h, round, widx, wtype) \
        R(1, data_idx, a, b, c, d, e, f, g, h, round, widx, wtype)

#define R2(data_idx, a, b, c, d, e, f, g, h, round, widx, wtype) \
        R(2, data_idx, a, b, c, d, e, f, g, h, round, widx, wtype)

/* Input expansion macros. */

/* Byte-swapped input address. */
#define IW_W_ADDR(round, widx, offs) \
        (STACK_IW + ((round) / 4) * 64 + (offs) + ((widx) * 4))(%rsp)

/* Expanded input address. */
#define XW_W_ADDR(round, widx, offs) \
        (STACK_XW + (((round) / 3) - 4) * 64 + (offs) + ((widx) * 4))(%rsp)

/* Rounds 1-12, byte-swapped even input block addresses. */
#define IW_W1_ADDR_0(round, widx)   IW_W_ADDR(round, widx, 0)
#define IW_W1W2_ADDR_0(round, widx) IW_W_ADDR(round, widx, 32)

/* Rounds 1-12, byte-swapped odd input block addresses. */
#define IW_W1_ADDR_1(round, widx)   IW_W_ADDR(round, widx, 16)
#define IW_W1W2_ADDR_1(round, widx) IW_W_ADDR(round, widx, 48)

/* Rounds 1-12, expanded input block addresses. */
#define XW_W1_ADDR_0(round, widx)   XW_W_ADDR(round, widx, 0)
#define XW_W1W2_ADDR_0(round, widx) XW_W_ADDR(round, widx, 32)

/* Rounds 13-64, expanded input block addresses. */
#define XW_W1_ADDR_1(round, widx)   XW_W_ADDR(round, widx, 16)
#define XW_W1W2_ADDR_1(round, widx) XW_W_ADDR(round, widx, 48)

/* Double block loading. */
#define LOAD_W_YMM_1() \
        vmovdqu 0*32(RDATA), W0; \
        vmovdqu 1*32(RDATA), W1; \
        vmovdqu 2*32(RDATA), W2; \
        vmovdqu 3*32(RDATA), W3; \
        vpshufb YBSWAP_REG, W0, W0; \
        vpshufb YBSWAP_REG, W1, W1; \
        vpshufb YBSWAP_REG, W2, W2; \
        vpshufb YBSWAP_REG, W3, W3; \
        vperm2i128 $0x20, W2, W0, YTMP0; \
        vperm2i128 $0x31, W2, W0, YTMP1; \
        vperm2i128 $0x20, W3, W1, YTMP2; \
        vperm2i128 $0x31, W3, W1, YTMP3; \
        vpxor YTMP0, YTMP1, YTMP4; \
        vmovdqa YTMP0, IW_W1_ADDR_0(0, 0); \
        vmovdqa YTMP4, IW_W1W2_ADDR_0(0, 0);

#define LOAD_W_YMM_2() \
        vpxor YTMP1, YTMP2, YTMP5; \
        vpxor YTMP2, YTMP3, YTMP6; \
        vmovdqa YTMP1, IW_W1_ADDR_0(4, 0); \
        vmovdqa YTMP5, IW_W1W2_ADDR_0(4, 0); \
        vpshufd $0b00000000, YTMP0, W0; \
        vpshufd $0b11111001, YTMP0, W1; \
        vmovdqa YTMP1, W2; \
        vmovdqa YTMP2, IW_W1_ADDR_0(8, 0); \
        vmovdqa YTMP6, IW_W1W2_ADDR_0(8, 0); \
        vpalignr $12, YTMP1, YTMP2, W3; \
        vpalignr $8, YTMP2, YTMP3, W4; \
        vpshufd $0b11111001, YTMP3, W5;

/* Single block loading. */
#define LOAD_W_XMM_1() \
        vmovdqu 0*16(RDATA), XTMP0; \
        vmovdqu 1*16(RDATA), XTMP1; \
        vmovdqu 2*16(RDATA), XTMP2; \
        vmovdqu 3*16(RDATA), XTMP3; \
        vpshufb XBSWAP_REG, XTMP0, XTMP0; \
        vpshufb XBSWAP_REG, XTMP1, XTMP1; \
        vpshufb XBSWAP_REG, XTMP2, XTMP2; \
        vpshufb XBSWAP_REG, XTMP3, XTMP3; \
        vpxor XTMP0, XTMP1, XTMP4; \
        vmovdqa XTMP0, IW_W1_ADDR_0(0, 0); \
        vmovdqa XTMP4, IW_W1W2_ADDR_0(0, 0);

#define LOAD_W_XMM_2() LOAD_W_YMM_2()

/* Message scheduling. Note: 6 words per 256-bit YMM register. */
#define SCHED_W_0(round, w0, w1, w2, w3, w4, w5) \
        /* Load (w[i - 16]) => YTMP0 */ \
        vpshufd $0xbf, w0, YTMP0; \
        vpalignr $12, YTMP0, w1, YTMP0; \
        /* Load (w[i - 13]) => YTMP1 */ \
        vpshufd $0xbf, w1, YTMP1; \
        vpalignr $12, YTMP1, w2, YTMP1; \
        /* w[i - 9] == w3 */ \
        /* XMM3 ^ YTMP0 => YTMP0 */ \
        vpxor w3, YTMP0, YTMP0;

#define SCHED_W_1(round, w0, w1, w2, w3, w4, w5) \
        /* w[i - 3] == w5 */ \
        /* rol(XMM5, 15) ^ YTMP0 => YTMP0 */ \
        vpslld $15, w5, YTMP2; \
        vpsrld $(32-15), w5, YTMP3; \
        vpxor YTMP2, YTMP3, YTMP3; \
        vpxor YTMP3, YTMP0, YTMP0; \
        /* rol(YTMP1, 7) => YTMP1 */ \
        vpslld $7, YTMP1, YTMP5; \
        vpsrld $(32-7), YTMP1, YTMP1; \
        vpxor YTMP5, YTMP1, YTMP1; \
        /* XMM4 ^ YTMP1 => YTMP1 */ \
        vpxor w4, YTMP1, YTMP1; \
        /* w[i - 6] == XMM4 */ \
        /* P1(YTMP0) ^ YTMP1 => XMM0 */ \
        vpslld $15, YTMP0, YTMP5; \
        vpsrld $(32-15), YTMP0, YTMP6; \
        vpslld $23, YTMP0, YTMP2; \
        vpsrld $(32-23), YTMP0, YTMP3; \
        vpxor YTMP0, YTMP1, YTMP1; \
        vpxor YTMP6, YTMP5, YTMP5; \
        vpxor YTMP3, YTMP2, YTMP2; \
        vpxor YTMP2, YTMP5, YTMP5; \
        vpxor YTMP5, YTMP1, w0;

#define SCHED_W_2(round, w0, w1, w2, w3, w4, w5) \
        /* W1 in XMM12 */ \
        vpshufd $0xbf, w4, YTMP4; \
        vpalignr $12, YTMP4, w5, YTMP4; \
        vmovdqa YTMP4, XW_W1_ADDR_0((round), 0); \
        /* W1 ^ W2 => YTMP1 */ \
        vpxor w0, YTMP4, YTMP1; \
        vmovdqa YTMP1, XW_W1W2_ADDR_0((round), 0);

#define SCHED_W_0_p3(round, w0, w1, w2, w3, w4, w5) \
        SCHED_W_0((round) + 3, w1, w2, w3, w4, w5, w0)

#define SCHED_W_1_p3(round, w0, w1, w2, w3, w4, w5) \
        SCHED_W_1((round) + 3, w1, w2, w3, w4, w5, w0)

#define SCHED_W_2_p3(round, w0, w1, w2, w3, w4, w5) \
        SCHED_W_2((round) + 3, w1, w2, w3, w4, w5, w0)

#define DBG_REG(r) \
  movd r, %mm1; \
  movq %r9, %mm2; \
  movq %mm0, %r9; \
  movq %mm1, (%r9); \
  addq $8, %r9; \
  movq %r9, %mm0; \
  movq %mm2, %r9;

#define YMM_REG(y) \
  movq %r9, %mm2; \
  movq %mm0, %r9; \
  vmovdqu y, (%r9); \
  addq $32, %r9; \
  movq %r9, %mm0; \
  movq %mm2, %r9;

/*
 * Transform nblks*64 bytes (nblks*16 32-bit words) at DATA.
 *
 * unsigned int
 * _gcry_sm3_transform_amd64_avx2 (void *ctx, const unsigned char *data,
 *                                 size_t nblks)
 */
.globl _gcry_sm3_transform_amd64_avx2
ELF(.type _gcry_sm3_transform_amd64_avx2,@function)
.align 16
_gcry_sm3_transform_amd64_avx2:
  /* input:
   *	%rdi: ctx, CTX
   *	%rsi: data (64*nblks bytes)
   *	%rdx: nblks
   *    %rcx: out mem
   */
  CFI_STARTPROC();

  emms;
  movq %rcx, %mm0;

  xorl %eax, %eax;
  cmpq $0, %rdx;
  jz .Lret;

  pushq %rbx;
  CFI_PUSH(%rbx);
  pushq %r12;
  CFI_PUSH(%r12);
  pushq %r13;
  CFI_PUSH(%r13);
  pushq %r14;
  CFI_PUSH(%r14);
  pushq %r15;
  CFI_PUSH(%r15);

  movq %rdx, RNBLKS;

  movq %rsp, %rbx;
  CFI_DEF_CFA_REGISTER(%rbx);

  subq $STACK_SIZE, %rsp;
  andq $(~31), %rsp;

  movq %rbx, %rax;
  subq %rsp, %rax;
  movq %rax, STACK_BURN(%rsp);
  movq %rbx, STACK_OLDSTACK(%rsp);
  CFI_CFA_ON_STACK(STACK_OLDSTACK, 5 * 8);

  vbroadcasti128 .Lbe32mask rRIP, YBSWAP_REG;

  /* Get the values of the chaining variables. */
  movl state_h0(RSTATE), a;
  movl state_h1(RSTATE), b;
  movl state_h2(RSTATE), c;
  movl state_h3(RSTATE), d;
  movl state_h4(RSTATE), e;
  movl state_h5(RSTATE), f;
  movl state_h6(RSTATE), g;
  movl state_h7(RSTATE), h;

  cmpq $2, RNBLKS;
  jae .Lstart_load_double_block;
  cmpq $1, RNBLKS;
  jae .Lstart_load_single_block;
  jmp .Lend;

.align 8
.Lstart_load_single_block:
  /* Load data[0..15]. */
  LOAD_W_XMM_1();
  leaq 64(RDATA), RDATA;

  /* Transform 0-3 + Load data[32-47]. */
  R1(0, a, b, c, d, e, f, g, h, 0, 0, IW); LOAD_W_YMM_2();
  R1(0, d, a, b, c, h, e, f, g, 1, 1, IW);
  R1(0, c, d, a, b, g, h, e, f, 2, 2, IW);
  R1(0, b, c, d, a, f, g, h, e, 3, 3, IW);

  /* Transform 4-7 + Load data[48-63]. */
  R1(0, a, b, c, d, e, f, g, h, 4, 0, IW); SCHED_W_0(12, W0, W1, W2, W3, W4, W5);
  R1(0, d, a, b, c, h, e, f, g, 5, 1, IW); SCHED_W_1(12, W0, W1, W2, W3, W4, W5);
  R1(0, c, d, a, b, g, h, e, f, 6, 2, IW); SCHED_W_2(12, W0, W1, W2, W3, W4, W5);
  R1(0, b, c, d, a, f, g, h, e, 7, 3, IW);

  jmp .Loop_body;

.align 8
.Lstart_load_double_block:
  /* Load data[0..15]. */
  LOAD_W_YMM_1();
  leaq 2*64(RDATA), RDATA;

  /* Transform 0-3 + Load data[32-47]. */
  R1(0, a, b, c, d, e, f, g, h, 0, 0, IW); LOAD_W_YMM_2();
  R1(0, d, a, b, c, h, e, f, g, 1, 1, IW);
  R1(0, c, d, a, b, g, h, e, f, 2, 2, IW);
  R1(0, b, c, d, a, f, g, h, e, 3, 3, IW);

  /* Transform 4-7 + Load data[48-63]. */
  R1(0, a, b, c, d, e, f, g, h, 4, 0, IW); SCHED_W_0(12, W0, W1, W2, W3, W4, W5);
  R1(0, d, a, b, c, h, e, f, g, 5, 1, IW); SCHED_W_1(12, W0, W1, W2, W3, W4, W5);
  R1(0, c, d, a, b, g, h, e, f, 6, 2, IW); SCHED_W_2(12, W0, W1, W2, W3, W4, W5);
  R1(0, b, c, d, a, f, g, h, e, 7, 3, IW);

  jmp .Loop_body;

.align 8
.Lprocess_last_block:
  /* Load data[0..15]. */
  LOAD_W_XMM_1();
  leaq 64(RDATA), RDATA;

  /* Transform 63 */
  R2(1, b, c, d, a, f, g, h, e, 63, 0, XW);

  /* Update the chaining variables. */
  xorl state_h0(RSTATE), a;
  xorl state_h1(RSTATE), b;
  xorl state_h2(RSTATE), c;
  xorl state_h3(RSTATE), d;
  movl a, state_h0(RSTATE);
  movl b, state_h1(RSTATE);
  movl c, state_h2(RSTATE);
  movl d, state_h3(RSTATE);
  xorl state_h4(RSTATE), e;
  xorl state_h5(RSTATE), f;
  xorl state_h6(RSTATE), g;
  xorl state_h7(RSTATE), h;
  movl e, state_h4(RSTATE);
  movl f, state_h5(RSTATE);
  movl g, state_h6(RSTATE);
  movl h, state_h7(RSTATE);

  /* Transform 0-3 + Load data[32-47]. */
  R1(0, a, b, c, d, e, f, g, h, 0, 0, IW); LOAD_W_YMM_2();
  R1(0, d, a, b, c, h, e, f, g, 1, 1, IW);
  R1(0, c, d, a, b, g, h, e, f, 2, 2, IW);
  R1(0, b, c, d, a, f, g, h, e, 3, 3, IW);

  /* Transform 4-7 + Load data[48-63]. */
  R1(0, a, b, c, d, e, f, g, h, 4, 0, IW); SCHED_W_0(12, W0, W1, W2, W3, W4, W5);
  R1(0, d, a, b, c, h, e, f, g, 5, 1, IW); SCHED_W_1(12, W0, W1, W2, W3, W4, W5);
  R1(0, c, d, a, b, g, h, e, f, 6, 2, IW); SCHED_W_2(12, W0, W1, W2, W3, W4, W5);
  R1(0, b, c, d, a, f, g, h, e, 7, 3, IW);

  jmp .Loop_body;

.align 8
.Lprocess_two_blocks:
  /* Load data[0..15]. */
  LOAD_W_YMM_1();
  leaq 2*64(RDATA), RDATA;

  /* Transform 63 */
  R2(1, b, c, d, a, f, g, h, e, 63, 0, XW);

  /* Update the chaining variables. */
  xorl state_h0(RSTATE), a;
  xorl state_h1(RSTATE), b;
  xorl state_h2(RSTATE), c;
  xorl state_h3(RSTATE), d;
  movl a, state_h0(RSTATE);
  movl b, state_h1(RSTATE);
  movl c, state_h2(RSTATE);
  movl d, state_h3(RSTATE);
  xorl state_h4(RSTATE), e;
  xorl state_h5(RSTATE), f;
  xorl state_h6(RSTATE), g;
  xorl state_h7(RSTATE), h;
  movl e, state_h4(RSTATE);
  movl f, state_h5(RSTATE);
  movl g, state_h6(RSTATE);
  movl h, state_h7(RSTATE);

  /* Transform 0-3 + Load data[32-47]. */
  R1(0, a, b, c, d, e, f, g, h, 0, 0, IW); LOAD_W_YMM_2();
  R1(0, d, a, b, c, h, e, f, g, 1, 1, IW);
  R1(0, c, d, a, b, g, h, e, f, 2, 2, IW);
  R1(0, b, c, d, a, f, g, h, e, 3, 3, IW);

  /* Transform 4-7 + Load data[48-63]. */
  R1(0, a, b, c, d, e, f, g, h, 4, 0, IW); SCHED_W_0(12, W0, W1, W2, W3, W4, W5);
  R1(0, d, a, b, c, h, e, f, g, 5, 1, IW); SCHED_W_1(12, W0, W1, W2, W3, W4, W5);
  R1(0, c, d, a, b, g, h, e, f, 6, 2, IW); SCHED_W_2(12, W0, W1, W2, W3, W4, W5);
  R1(0, b, c, d, a, f, g, h, e, 7, 3, IW);

.Loop_body:
  /* Transform 8-11 + Precalc 12-14. */
  R1(0, a, b, c, d, e, f, g, h, 8, 0, IW);
  R1(0, d, a, b, c, h, e, f, g, 9, 1, IW); SCHED_W_0_p3(12, W0, W1, W2, W3, W4, W5);
  R1(0, c, d, a, b, g, h, e, f, 10, 2, IW); SCHED_W_1_p3(12, W0, W1, W2, W3, W4, W5);
  R1(0, b, c, d, a, f, g, h, e, 11, 3, IW); SCHED_W_2_p3(12, W0, W1, W2, W3, W4, W5);

  /* Transform 12-14 + Precalc 15-17 */
  R1(0, a, b, c, d, e, f, g, h, 12, 0, XW); SCHED_W_0_p3(15, W1, W2, W3, W4, W5, W0);
  R1(0, d, a, b, c, h, e, f, g, 13, 1, XW); SCHED_W_1_p3(15, W1, W2, W3, W4, W5, W0);
  R1(0, c, d, a, b, g, h, e, f, 14, 2, XW); SCHED_W_2_p3(15, W1, W2, W3, W4, W5, W0);

  /* Transform 15-17 + Precalc 18-20 */
  R1(0, b, c, d, a, f, g, h, e, 15, 0, XW); SCHED_W_0_p3(18, W2, W3, W4, W5, W0, W1);
  R2(0, a, b, c, d, e, f, g, h, 16, 1, XW); SCHED_W_1_p3(18, W2, W3, W4, W5, W0, W1);
  R2(0, d, a, b, c, h, e, f, g, 17, 2, XW); SCHED_W_2_p3(18, W2, W3, W4, W5, W0, W1);

  /* Transform 18-20 + Precalc 21-23 */
  R2(0, c, d, a, b, g, h, e, f, 18, 0, XW); SCHED_W_0_p3(21, W3, W4, W5, W0, W1, W2);
  R2(0, b, c, d, a, f, g, h, e, 19, 1, XW); SCHED_W_1_p3(21, W3, W4, W5, W0, W1, W2);
  R2(0, a, b, c, d, e, f, g, h, 20, 2, XW); SCHED_W_2_p3(21, W3, W4, W5, W0, W1, W2);

  /* Transform 21-23 + Precalc 24-26 */
  R2(0, d, a, b, c, h, e, f, g, 21, 0, XW); SCHED_W_0_p3(24, W4, W5, W0, W1, W2, W3);
  R2(0, c, d, a, b, g, h, e, f, 22, 1, XW); SCHED_W_1_p3(24, W4, W5, W0, W1, W2, W3);
  R2(0, b, c, d, a, f, g, h, e, 23, 2, XW); SCHED_W_2_p3(24, W4, W5, W0, W1, W2, W3);

  /* Transform 24-26 + Precalc 27-29 */
  R2(0, a, b, c, d, e, f, g, h, 24, 0, XW); SCHED_W_0_p3(27, W5, W0, W1, W2, W3, W4);
  R2(0, d, a, b, c, h, e, f, g, 25, 1, XW); SCHED_W_1_p3(27, W5, W0, W1, W2, W3, W4);
  R2(0, c, d, a, b, g, h, e, f, 26, 2, XW); SCHED_W_2_p3(27, W5, W0, W1, W2, W3, W4);

  /* Transform 27-29 + Precalc 30-32 */
  R2(0, b, c, d, a, f, g, h, e, 27, 0, XW); SCHED_W_0_p3(30, W0, W1, W2, W3, W4, W5);
  R2(0, a, b, c, d, e, f, g, h, 28, 1, XW); SCHED_W_1_p3(30, W0, W1, W2, W3, W4, W5);
  R2(0, d, a, b, c, h, e, f, g, 29, 2, XW); SCHED_W_2_p3(30, W0, W1, W2, W3, W4, W5);

  /* Transform 30-32 + Precalc 33-35 */
  R2(0, c, d, a, b, g, h, e, f, 30, 0, XW); SCHED_W_0_p3(33, W1, W2, W3, W4, W5, W0);
  R2(0, b, c, d, a, f, g, h, e, 31, 1, XW); SCHED_W_1_p3(33, W1, W2, W3, W4, W5, W0);
  R2(0, a, b, c, d, e, f, g, h, 32, 2, XW); SCHED_W_2_p3(33, W1, W2, W3, W4, W5, W0);

  /* Transform 33-35 + Precalc 36-38 */
  R2(0, d, a, b, c, h, e, f, g, 33, 0, XW); SCHED_W_0_p3(36, W2, W3, W4, W5, W0, W1);
  R2(0, c, d, a, b, g, h, e, f, 34, 1, XW); SCHED_W_1_p3(36, W2, W3, W4, W5, W0, W1);
  R2(0, b, c, d, a, f, g, h, e, 35, 2, XW); SCHED_W_2_p3(36, W2, W3, W4, W5, W0, W1);

  /* Transform 36-38 + Precalc 39-41 */
  R2(0, a, b, c, d, e, f, g, h, 36, 0, XW); SCHED_W_0_p3(39, W3, W4, W5, W0, W1, W2);
  R2(0, d, a, b, c, h, e, f, g, 37, 1, XW); SCHED_W_1_p3(39, W3, W4, W5, W0, W1, W2);
  R2(0, c, d, a, b, g, h, e, f, 38, 2, XW); SCHED_W_2_p3(39, W3, W4, W5, W0, W1, W2);

  /* Transform 39-41 + Precalc 42-44 */
  R2(0, b, c, d, a, f, g, h, e, 39, 0, XW); SCHED_W_0_p3(42, W4, W5, W0, W1, W2, W3);
  R2(0, a, b, c, d, e, f, g, h, 40, 1, XW); SCHED_W_1_p3(42, W4, W5, W0, W1, W2, W3);
  R2(0, d, a, b, c, h, e, f, g, 41, 2, XW); SCHED_W_2_p3(42, W4, W5, W0, W1, W2, W3);

  /* Transform 42-44 + Precalc 45-47 */
  R2(0, c, d, a, b, g, h, e, f, 42, 0, XW); SCHED_W_0_p3(45, W5, W0, W1, W2, W3, W4);
  R2(0, b, c, d, a, f, g, h, e, 43, 1, XW); SCHED_W_1_p3(45, W5, W0, W1, W2, W3, W4);
  R2(0, a, b, c, d, e, f, g, h, 44, 2, XW); SCHED_W_2_p3(45, W5, W0, W1, W2, W3, W4);

  /* Transform 45-47 + Precalc 48-50 */
  R2(0, d, a, b, c, h, e, f, g, 45, 0, XW); SCHED_W_0_p3(48, W0, W1, W2, W3, W4, W5);
  R2(0, c, d, a, b, g, h, e, f, 46, 1, XW); SCHED_W_1_p3(48, W0, W1, W2, W3, W4, W5);
  R2(0, b, c, d, a, f, g, h, e, 47, 2, XW); SCHED_W_2_p3(48, W0, W1, W2, W3, W4, W5);

  /* Transform 48-50 + Precalc 51-53 */
  R2(0, a, b, c, d, e, f, g, h, 48, 0, XW); SCHED_W_0_p3(51, W1, W2, W3, W4, W5, W0);
  R2(0, d, a, b, c, h, e, f, g, 49, 1, XW); SCHED_W_1_p3(51, W1, W2, W3, W4, W5, W0);
  R2(0, c, d, a, b, g, h, e, f, 50, 2, XW); SCHED_W_2_p3(51, W1, W2, W3, W4, W5, W0);

  /* Transform 51-53 + Precalc 54-56 */
  R2(0, b, c, d, a, f, g, h, e, 51, 0, XW); SCHED_W_0_p3(54, W2, W3, W4, W5, W0, W1);
  R2(0, a, b, c, d, e, f, g, h, 52, 1, XW); SCHED_W_1_p3(54, W2, W3, W4, W5, W0, W1);
  R2(0, d, a, b, c, h, e, f, g, 53, 2, XW); SCHED_W_2_p3(54, W2, W3, W4, W5, W0, W1);

  /* Transform 54-56 + Precalc 57-59 */
  R2(0, c, d, a, b, g, h, e, f, 54, 0, XW); SCHED_W_0_p3(57, W3, W4, W5, W0, W1, W2);
  R2(0, b, c, d, a, f, g, h, e, 55, 1, XW); SCHED_W_1_p3(57, W3, W4, W5, W0, W1, W2);
  R2(0, a, b, c, d, e, f, g, h, 56, 2, XW); SCHED_W_2_p3(57, W3, W4, W5, W0, W1, W2);

  /* Transform 57-59 + Precalc 60-62 */
  R2(0, d, a, b, c, h, e, f, g, 57, 0, XW); SCHED_W_0_p3(60, W4, W5, W0, W1, W2, W3);
  R2(0, c, d, a, b, g, h, e, f, 58, 1, XW); SCHED_W_1_p3(60, W4, W5, W0, W1, W2, W3);
  R2(0, b, c, d, a, f, g, h, e, 59, 2, XW); SCHED_W_2_p3(60, W4, W5, W0, W1, W2, W3);

  /* Transform 60-62 + Precalc 63-65 */
  R2(0, a, b, c, d, e, f, g, h, 60, 0, XW);
  R2(0, d, a, b, c, h, e, f, g, 61, 1, XW);
  R2(0, c, d, a, b, g, h, e, f, 62, 2, XW);

  /* Transform 63 */
  R2(0, b, c, d, a, f, g, h, e, 63, 0, XW);

  /* Update the chaining variables. */
  xorl state_h0(RSTATE), a;
  xorl state_h1(RSTATE), b;
  xorl state_h2(RSTATE), c;
  xorl state_h3(RSTATE), d;
  movl a, state_h0(RSTATE);
  movl b, state_h1(RSTATE);
  movl c, state_h2(RSTATE);
  movl d, state_h3(RSTATE);
  xorl state_h4(RSTATE), e;
  xorl state_h5(RSTATE), f;
  xorl state_h6(RSTATE), g;
  xorl state_h7(RSTATE), h;
  movl e, state_h4(RSTATE);
  movl f, state_h5(RSTATE);
  movl g, state_h6(RSTATE);
  movl h, state_h7(RSTATE);

  cmpq $1, RNBLKS;
  jbe .Lend;
  subq $2, RNBLKS;

  /* Transform 0-3 + Load data[32-47]. */
  R1(1, a, b, c, d, e, f, g, h, 0, 0, IW);
  R1(1, d, a, b, c, h, e, f, g, 1, 1, IW);
  R1(1, c, d, a, b, g, h, e, f, 2, 2, IW);
  R1(1, b, c, d, a, f, g, h, e, 3, 3, IW);

  /* Transform 4-7 + Load data[48-63]. */
  R1(1, a, b, c, d, e, f, g, h, 4, 0, IW);
  R1(1, d, a, b, c, h, e, f, g, 5, 1, IW);
  R1(1, c, d, a, b, g, h, e, f, 6, 2, IW);
  R1(1, b, c, d, a, f, g, h, e, 7, 3, IW);

  /* Transform 8-11 + Precalc 12-14. */
  R1(1, a, b, c, d, e, f, g, h, 8, 0, IW);
  R1(1, d, a, b, c, h, e, f, g, 9, 1, IW);
  R1(1, c, d, a, b, g, h, e, f, 10, 2, IW);
  R1(1, b, c, d, a, f, g, h, e, 11, 3, IW);

  /* Transform 12-14 + Precalc 15-17 */
  R1(1, a, b, c, d, e, f, g, h, 12, 0, XW);
  R1(1, d, a, b, c, h, e, f, g, 13, 1, XW);
  R1(1, c, d, a, b, g, h, e, f, 14, 2, XW);

  /* Transform 15-17 + Precalc 18-20 */
  R1(1, b, c, d, a, f, g, h, e, 15, 0, XW);
  R2(1, a, b, c, d, e, f, g, h, 16, 1, XW);
  R2(1, d, a, b, c, h, e, f, g, 17, 2, XW);

  /* Transform 18-20 + Precalc 21-23 */
  R2(1, c, d, a, b, g, h, e, f, 18, 0, XW);
  R2(1, b, c, d, a, f, g, h, e, 19, 1, XW);
  R2(1, a, b, c, d, e, f, g, h, 20, 2, XW);

  /* Transform 21-23 + Precalc 24-26 */
  R2(1, d, a, b, c, h, e, f, g, 21, 0, XW);
  R2(1, c, d, a, b, g, h, e, f, 22, 1, XW);
  R2(1, b, c, d, a, f, g, h, e, 23, 2, XW);

  /* Transform 24-26 + Precalc 27-29 */
  R2(1, a, b, c, d, e, f, g, h, 24, 0, XW);
  R2(1, d, a, b, c, h, e, f, g, 25, 1, XW);
  R2(1, c, d, a, b, g, h, e, f, 26, 2, XW);

  /* Transform 27-29 + Precalc 30-32 */
  R2(1, b, c, d, a, f, g, h, e, 27, 0, XW);
  R2(1, a, b, c, d, e, f, g, h, 28, 1, XW);
  R2(1, d, a, b, c, h, e, f, g, 29, 2, XW);

  /* Transform 30-32 + Precalc 33-35 */
  R2(1, c, d, a, b, g, h, e, f, 30, 0, XW);
  R2(1, b, c, d, a, f, g, h, e, 31, 1, XW);
  R2(1, a, b, c, d, e, f, g, h, 32, 2, XW);

  /* Transform 33-35 + Precalc 36-38 */
  R2(1, d, a, b, c, h, e, f, g, 33, 0, XW);
  R2(1, c, d, a, b, g, h, e, f, 34, 1, XW);
  R2(1, b, c, d, a, f, g, h, e, 35, 2, XW);

  /* Transform 36-38 + Precalc 39-41 */
  R2(1, a, b, c, d, e, f, g, h, 36, 0, XW);
  R2(1, d, a, b, c, h, e, f, g, 37, 1, XW);
  R2(1, c, d, a, b, g, h, e, f, 38, 2, XW);

  /* Transform 39-41 + Precalc 42-44 */
  R2(1, b, c, d, a, f, g, h, e, 39, 0, XW);
  R2(1, a, b, c, d, e, f, g, h, 40, 1, XW);
  R2(1, d, a, b, c, h, e, f, g, 41, 2, XW);

  /* Transform 42-44 + Precalc 45-47 */
  R2(1, c, d, a, b, g, h, e, f, 42, 0, XW);
  R2(1, b, c, d, a, f, g, h, e, 43, 1, XW);
  R2(1, a, b, c, d, e, f, g, h, 44, 2, XW);

  /* Transform 45-47 + Precalc 48-50 */
  R2(1, d, a, b, c, h, e, f, g, 45, 0, XW);
  R2(1, c, d, a, b, g, h, e, f, 46, 1, XW);
  R2(1, b, c, d, a, f, g, h, e, 47, 2, XW);

  /* Transform 48-50 + Precalc 51-53 */
  R2(1, a, b, c, d, e, f, g, h, 48, 0, XW);
  R2(1, d, a, b, c, h, e, f, g, 49, 1, XW);
  R2(1, c, d, a, b, g, h, e, f, 50, 2, XW);

  /* Transform 51-53 + Precalc 54-56 */
  R2(1, b, c, d, a, f, g, h, e, 51, 0, XW);
  R2(1, a, b, c, d, e, f, g, h, 52, 1, XW);
  R2(1, d, a, b, c, h, e, f, g, 53, 2, XW);

  /* Transform 54-56 + Precalc 57-59 */
  R2(1, c, d, a, b, g, h, e, f, 54, 0, XW);
  R2(1, b, c, d, a, f, g, h, e, 55, 1, XW);
  R2(1, a, b, c, d, e, f, g, h, 56, 2, XW);

  /* Transform 57-59 + Precalc 60-62 */
  R2(1, d, a, b, c, h, e, f, g, 57, 0, XW);
  R2(1, c, d, a, b, g, h, e, f, 58, 1, XW);
  R2(1, b, c, d, a, f, g, h, e, 59, 2, XW);

  /* Transform 60-62 + Precalc 63-65 */
  R2(1, a, b, c, d, e, f, g, h, 60, 0, XW);
  R2(1, d, a, b, c, h, e, f, g, 61, 1, XW);
  R2(1, c, d, a, b, g, h, e, f, 62, 2, XW);

  cmpq $2, RNBLKS;
  jae .Lprocess_two_blocks;
  cmpq $1, RNBLKS;
  jae .Lprocess_last_block;

  /* Transform 63 */
  R2(1, b, c, d, a, f, g, h, e, 63, 0, XW);

  /* Update the chaining variables. */
  xorl state_h0(RSTATE), a;
  xorl state_h1(RSTATE), b;
  xorl state_h2(RSTATE), c;
  xorl state_h3(RSTATE), d;
  movl a, state_h0(RSTATE);
  movl b, state_h1(RSTATE);
  movl c, state_h2(RSTATE);
  movl d, state_h3(RSTATE);
  xorl state_h4(RSTATE), e;
  xorl state_h5(RSTATE), f;
  xorl state_h6(RSTATE), g;
  xorl state_h7(RSTATE), h;
  movl e, state_h4(RSTATE);
  movl f, state_h5(RSTATE);
  movl g, state_h6(RSTATE);
  movl h, state_h7(RSTATE);

.align 8
.Lend:
  vzeroall;

  movq STACK_BURN(%rsp), %rax; /* stack burn depth */
  movq STACK_OLDSTACK(%rsp), %rsp;
  CFI_DEF_CFA_REGISTER(%rsp);

  popq %r15;
  CFI_POP(%r15);
  popq %r14;
  CFI_POP(%r14);
  popq %r13;
  CFI_POP(%r13);
  popq %r12;
  CFI_POP(%r12);
  popq %rbx;
  CFI_POP(%rbx);

.Lret:
  emms;
  ret;
  CFI_ENDPROC();

  YMM_REG(W0);
  YMM_REG(W1);
  YMM_REG(W2);
  YMM_REG(W3);
  YMM_REG(W4);
  YMM_REG(W5);
  DBG_REG(a);
  DBG_REG(b);
  DBG_REG(c);
  DBG_REG(d);
  DBG_REG(e);
  DBG_REG(f);
  DBG_REG(g);
  DBG_REG(h);
  jmp end;

ELF(.size _gcry_sm3_transform_amd64_avx2, .-_gcry_sm3_transform_amd64_avx2;)

#endif
#endif
