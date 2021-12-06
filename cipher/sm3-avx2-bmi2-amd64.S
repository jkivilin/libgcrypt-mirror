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
.LKarray:
  .long 0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb
  .long 0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc
  .long 0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce
  .long 0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6
  .long 0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c
  .long 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce
  .long 0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec
  .long 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
  .long 0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53
  .long 0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d
  .long 0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4
  .long 0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43
  .long 0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c
  .long 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce
  .long 0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec
  .long 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
.Lbe32mask:
  .long 0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f
ELF(.size _gcry_sm3_avx2_consts,.-_gcry_sm3_avx2_consts)


/* Register macros */

#define RSTATE    %rdi
#define RDATA     %rsi
#define ROLDSTACK %r8

#define RT0 %eax
#define RT1 %ebx
#define RT2 %rdx
#define RT3 %r15d

#define RA %ecx
#define RB %ebp
#define RC %r9d
#define RD %r10d
#define RE %r11d
#define RF %r12d
#define RG %r13d
#define RH %r14d

#define W0 %xmm0
#define W1 %xmm1
#define W2 %xmm2
#define W3 %xmm3
#define W4 %xmm4
#define W5 %xmm5

#define XTMP0 %xmm6
#define XTMP1 %xmm7
#define XTMP2 %xmm8
#define XTMP3 %xmm9
#define XTMP4 %xmm10
#define XTMP5 %xmm11

#define BSWAP_REG %xmm15

/* Stack structure */

#define STACK_W_SIZE     (16 * 2)
#define STACK_NBLKS_SIZE (8)
#define STACK_BURN_SIZE  (8)

#define STACK_W     (0)
#define STACK_NBLKS (STACK_W + STACK_W_SIZE)
#define STACK_BURN  (STACK_NBLKS + STACK_BURN_SIZE)
#define STACK_SIZE  (STACK_BURN + STACK_NBLKS_SIZE)


/* Round function macros. */


/* Input expansion macros. */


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
   */
  CFI_STARTPROC();

  xorl %eax, %eax;
  cmpq $0, %rdx;
  jz .Lret;

  leaq 8(%rsp), %eax;

  pushq %rbx;
  CFI_PUSH(%rbx);
  pushq %rbp;
  CFI_PUSH(%rbp);
  pushq %r12;
  CFI_PUSH(%r12);
  pushq %r13;
  CFI_PUSH(%r13);
  pushq %r14;
  CFI_PUSH(%r14);
  pushq %r15;
  CFI_PUSH(%r15);
  pushq %rdx;
  CFI_PUSH(%rdx);

  movq %rsp, ROLDSTACK;
  CFI_DEF_CFA_REGISTER(ROLDSTACK);

  subq $STACK_SIZE, %rsp;
  andq $(~31), %rsp;
  movq %rdx, STACK_NBLKS(%rsp);

  subq %rsp, %eax;
  movq %eax, STACK_BURN(%rsp);

  /* Get the values of the chaining variables. */
  movl state_h0(RSTATE), a;
  movl state_h1(RSTATE), b;
  movl state_h2(RSTATE), c;
  movl state_h3(RSTATE), d;
  movl state_h4(RSTATE), e;
  movl state_h5(RSTATE), f;
  movl state_h6(RSTATE), g;
  movl state_h7(RSTATE), h;

  vmovdqa .Lb32mask rRIP, BSWAP_REG;

.align 8
.Loop:
  /* Load data[0..15]. */
  LOAD_W_XMM_1();
  LOAD_W_XMM_2();

  /* Transform 0-3 + Load data[32-47]. */
  R1(0, a, b, c, d, e, f, g, h, 0, 0);
  R1(0, d, a, b, c, h, e, f, g, 1, 1);
  R1(0, c, d, a, b, g, h, e, f, 2, 2);
  R1(0, b, c, d, a, f, g, h, e, 3, 3); LOAD_W_XMM_3();

  /* Transform 4-7 + Load data[48-63]. */
  R1(0, a, b, c, d, e, f, g, h, 4, 0);
  R1(0, d, a, b, c, h, e, f, g, 5, 1);
  R1(0, c, d, a, b, g, h, e, f, 6, 2);
  R1(0, b, c, d, a, f, g, h, e, 7, 3); LOAD_W_XMM_4();

  leaq 64(RDATA), RDATA;

  /* Transform 8-11 + Precalc 12-14. */
  R1(0, a, b, c, d, e, f, g, h, 8, 0);
  R1(0, d, a, b, c, h, e, f, g, 9, 1); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R1(0, c, d, a, b, g, h, e, f, 10, 2); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R1(0, b, c, d, a, f, g, h, e, 11, 3); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 12-14 + Precalc 15-17 */
  R1(0, a, b, c, d, e, f, g, h, 12, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R1(0, d, a, b, c, h, e, f, g, 13, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R1(0, c, d, a, b, g, h, e, f, 14, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 15-17 + Precalc 18-20 */
  R1(0, b, c, d, a, f, g, h, e, 15, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, a, b, c, d, e, f, g, h, 16, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, d, a, b, c, h, e, f, g, 17, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 18-20 + Precalc 21-23 */
  R2(0, c, d, a, b, g, h, e, f, 18, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, b, c, d, a, f, g, h, e, 19, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, a, b, c, d, e, f, g, h, 20, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 21-23 + Precalc 24-26 */
  R2(0, d, a, b, c, h, e, f, g, 21, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, c, d, a, b, g, h, e, f, 22, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, b, c, d, a, f, g, h, e, 23, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 24-26 + Precalc 27-29 */
  R2(0, a, b, c, d, e, f, g, h, 24, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, d, a, b, c, h, e, f, g, 25, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, c, d, a, b, g, h, e, f, 26, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 27-29 + Precalc 30-32 */
  R2(0, b, c, d, a, f, g, h, e, 27, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, a, b, c, d, e, f, g, h, 28, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, d, a, b, c, h, e, f, g, 29, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 30-32 + Precalc 33-35 */
  R2(0, c, d, a, b, g, h, e, f, 30, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, b, c, d, a, f, g, h, e, 31, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, a, b, c, d, e, f, g, h, 32, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 33-35 + Precalc 36-38 */
  R2(0, d, a, b, c, h, e, f, g, 33, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, c, d, a, b, g, h, e, f, 34, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, b, c, d, a, f, g, h, e, 35, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 36-38 + Precalc 39-41 */
  R2(0, a, b, c, d, e, f, g, h, 36, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, d, a, b, c, h, e, f, g, 37, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, c, d, a, b, g, h, e, f, 38, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 39-41 + Precalc 42-44 */
  R2(0, b, c, d, a, f, g, h, e, 39, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, a, b, c, d, e, f, g, h, 40, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, d, a, b, c, h, e, f, g, 41, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 42-44 + Precalc 45-47 */
  R2(0, c, d, a, b, g, h, e, f, 42, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, b, c, d, a, f, g, h, e, 43, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, a, b, c, d, e, f, g, h, 44, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 45-47 + Precalc 48-50 */
  R2(0, d, a, b, c, h, e, f, g, 45, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, c, d, a, b, g, h, e, f, 46, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, b, c, d, a, f, g, h, e, 47, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 48-50 + Precalc 51-53 */
  R2(0, a, b, c, d, e, f, g, h, 48, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, d, a, b, c, h, e, f, g, 49, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, c, d, a, b, g, h, e, f, 50, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 51-53 + Precalc 54-56 */
  R2(0, b, c, d, a, f, g, h, e, 51, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, a, b, c, d, e, f, g, h, 52, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, d, a, b, c, h, e, f, g, 53, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 54-56 + Precalc 57-59 */
  R2(0, c, d, a, b, g, h, e, f, 54, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, b, c, d, a, f, g, h, e, 55, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, a, b, c, d, e, f, g, h, 56, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 57-59 + Precalc 60-62 */
  R2(0, d, a, b, c, h, e, f, g, 57, 0); SCHED_W_0(X0, X1, X2, X3, X4, X5);
  R2(0, c, d, a, b, g, h, e, f, 58, 1); SCHED_W_1(X1, X2, X3, X4, X5, X0);
  R2(0, b, c, d, a, f, g, h, e, 59, 2); SCHED_W_2(X2, X3, X4, X5, X0, X1);

  /* Transform 60-62 + Precalc 63-65 */
  R2(0, a, b, c, d, e, f, g, h, 60, 0); SCHED_W_0(X3, X4, X5, X0, X1, X2);
  R2(0, d, a, b, c, h, e, f, g, 61, 1); SCHED_W_1(X4, X5, X0, X1, X2, X3);
  R2(0, c, d, a, b, g, h, e, f, 62, 2); SCHED_W_2(X5, X0, X1, X2, X3, X4);

  /* Transform 63 */
  R2(0, b, c, d, a, f, g, h, e, 63, 0);

  /* Update the chaining variables. */
  xorl state_h0(RSTATE), a;
  xorl state_h1(RSTATE), b;
  xorl state_h2(RSTATE), c;
  xorl state_h3(RSTATE), d;
  xorl state_h4(RSTATE), e;
  xorl state_h5(RSTATE), f;
  xorl state_h6(RSTATE), g;
  xorl state_h7(RSTATE), h;

  movl a, state_h0(RSTATE);
  movl b, state_h1(RSTATE);
  movl c, state_h2(RSTATE);
  movl d, state_h3(RSTATE);
  movl e, state_h4(RSTATE);
  movl f, state_h5(RSTATE);
  movl g, state_h6(RSTATE);
  movl h, state_h7(RSTATE);

  decq STACK_NBLKS(%rsp);
  jnz .Loop;

.align 8
  vzeroall;

  movq STACK_BURN(%rsp), %eax; /* stack burn depth */
  movq ROLDSTACK, %rsp;
  CFI_REGISTER(ROLDSTACK, %rsp);
  CFI_DEF_CFA_REGISTER(%rsp);

  popq %r15;
  CFI_POP(%r15);
  popq %r14;
  CFI_POP(%r14);
  popq %r13;
  CFI_POP(%r13);
  popq %r12;
  CFI_POP(%r12);
  popq %rbp;
  CFI_POP(%rbp);
  popq %rbx;
  CFI_POP(%rbx);

.Lret:
  ret;
  CFI_ENDPROC();
ELF(.size _gcry_sm3_transform_amd64_avx2,
    .-_gcry_sm3_transform_amd64_avx2;)

#endif
#endif
