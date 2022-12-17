/* rmd160-amd64-avx512.S  -  AVX512 implementation of RIPE-MD160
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

#ifdef __x86_64__
#include <config.h>

#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(HAVE_GCC_INLINE_ASM_AVX512) && \
    defined(USE_RMD160)

#include "asm-common-amd64.h"


/* Context structure */

#define state_h0 0
#define state_h1 4
#define state_h2 8
#define state_h3 12
#define state_h4 16

/* Constants */

.text
.align 64
ELF(.type _gcry_rmd160_avx512_consts,@object)
_gcry_rmd160_avx512_consts:
.Lbe32mask:
  .long 0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f
.LK0:
  .long 0x00000000
.LK1:
  .long 0x5A827999
.LK2:
  .long 0x6ED9EBA1
.LK3:
  .long 0x8F1BBCDC
.LK4:
  .long 0xA953FD4E
.LKK0:
  .long 0x50A28BE6
.LKK1:
  .long 0x5C4DD124
.LKK2:
  .long 0x6D703EF3
.LKK3:
  .long 0x7A6D76E9
ELF(.size _gcry_rmd160_avx512_consts,.-_gcry_rmd160_avx512_consts)

/* RegistER maCRos */

#define RSTATE %rdi
#define RDATA  %rsi
#define RNBLKS %rdx

#define TMP %xmm0
#define AL %xmm1
#define BL %xmm2
#define CL %xmm3
#define DL %xmm4
#define EL %xmm5
#define AR %xmm6
#define BR %xmm7
#define CR %xmm8
#define DR %xmm9
#define ER %xmm10
#define K  %xmm11
#define KK %xmm12

#define IN0 %xmm16
#define IN1 %xmm17
#define IN2 %xmm18
#define IN3 %xmm19
#define IN4 %xmm20
#define IN5 %xmm21
#define IN6 %xmm22
#define IN7 %xmm23
#define IN8 %xmm24
#define IN9 %xmm25
#define IN10 %xmm26
#define IN11 %xmm27
#define IN12 %xmm28
#define IN13 %xmm29
#define IN14 %xmm30
#define IN15 %xmm31

/* Helper macros. */

#define clean_vec4(v0,v1,v2,v3) \
	vpxord v0, v0, v0; \
	vpxord v1, v1, v1; \
	vpxord v2, v2, v2; \
	vpxord v3, v3, v3;

#define clean_zmm16_zmm31() \
	clean_vec4(%xmm16, %xmm20, %xmm24, %xmm28); \
	clean_vec4(%xmm17, %xmm21, %xmm25, %xmm29); \
	clean_vec4(%xmm18, %xmm22, %xmm26, %xmm30); \
	clean_vec4(%xmm19, %xmm23, %xmm27, %xmm31);

/* Round function macros. */

#define KADD(k,a) vpaddd k, a, a;
#define K0(a) /*_*/
#define K1(a) KADD(K,a)
#define K2(a) KADD(K,a)
#define K3(a) KADD(K,a)
#define K4(a) KADD(K,a)
#define KK0(a) KADD(KK,a)
#define KK1(a) KADD(KK,a)
#define KK2(a) KADD(KK,a)
#define KK3(a) KADD(KK,a)
#define KK4(a) /*_*/

#define F0 0x96
#define F1 0xCA
#define F2 0x59
#define F3 0xE4
#define F4 0x2D

#define R(a,b,c,d,e,f,k,r,s) \
	vmovdqa b, TMP; \
	k(a); \
	vpternlogd $(f), d, c, TMP; \
	vpaddd IN##r, a, a; \
	vpaddd TMP, a, a; \
	vprold $10, c, c; \
	vprold $(s), a, a; \
	vpaddd e, a, a;

/*
 * Transform nblks*64 bytes (nblks*16 32-bit words) at DATA.
 *
 * unsigned int
 * _gcry_rmd160_transform_amd64_avx512 (void *ctx, const unsigned char *data,
 *                                      size_t nblks)
 */
.globl _gcry_rmd160_transform_amd64_avx512
ELF(.type _gcry_rmd160_transform_amd64_avx512,@function)
.align 64
_gcry_rmd160_transform_amd64_avx512:
  /* input:
   *	%rdi: ctx, CTX
   *	%rsi: data (64*nblks bytes)
   *	%rdx: nblks
   */
  CFI_STARTPROC();

.align 16
.Loop:
  vmovdqa .Lbe32mask rRIP, TMP;
  vmovdqu32 0*16(RDATA), IN3;
  vmovdqu32 1*16(RDATA), IN7;
  vmovdqu32 2*16(RDATA), IN11;
  vmovdqu32 3*16(RDATA), IN15;
  leaq 4*16(RDATA), RDATA;
  vpshufb TMP, IN3, IN3;
  vpshufb TMP, IN7, IN7;
  vpshufb TMP, IN11, IN11;
  vpshufb TMP, IN15, IN15;
  vpshufd $0, IN3, IN0;
  vpshufd $0, IN7, IN4;
  vpshufd $0, IN11, IN8;
  vpshufd $0, IN15, IN12;
  vmovdqu (RSTATE), DL;
  vpshufd $0, DL, AL;
  vmovdqa AL, AR;
  vpshufd $1, DL, AR;
  vmovdqa BL, BR;
  vpshufd $2, DL, BL;
  vmovdqa CL, CR;
  vpshufd $3, DL, CL;
  vmovdqa DL, DR;
  vmovd 16(RSTATE), EL;
  vmovdqa EL, ER;
  vpshufd $1, IN3, IN1;
  vpshufd $1, IN7, IN5;
  vpshufd $1, IN11, IN9;
  vpshufd $1, IN15, IN13;
  vpshufd $2, IN3, IN2;
  vpshufd $2, IN7, IN6;
  vpshufd $2, IN11, IN10;
  vpshufd $2, IN15, IN14;
  vpshufd $3, IN3, IN3;
  vpshufd $3, IN7, IN7;
  vpshufd $3, IN11, IN11;
  vpshufd $3, IN15, IN15;

  vmovd .LKK0 rRIP, KK;
  R( AL, BL, CL, DL, EL, F0, K0,  0, 11 );
  R( AR, BR, CR, DR, ER, F4, KK0, 5,  8);
  R( EL, AL, BL, CL, DL, F0, K0,  1, 14 );
  R( ER, AR, BR, CR, DR, F4, KK0, 14,  9);
  R( DL, EL, AL, BL, CL, F0, K0,  2, 15 );
  R( DR, ER, AR, BR, CR, F4, KK0, 7,  9);
  R( CL, DL, EL, AL, BL, F0, K0,  3, 12 );
  R( CR, DR, ER, AR, BR, F4, KK0, 0, 11);
  R( BL, CL, DL, EL, AL, F0, K0,  4,  5 );
  R( BR, CR, DR, ER, AR, F4, KK0, 9, 13);
  R( AL, BL, CL, DL, EL, F0, K0,  5,  8 );
  R( AR, BR, CR, DR, ER, F4, KK0, 2, 15);
  R( EL, AL, BL, CL, DL, F0, K0,  6,  7 );
  R( ER, AR, BR, CR, DR, F4, KK0, 11, 15);
  R( DL, EL, AL, BL, CL, F0, K0,  7,  9 );
  R( DR, ER, AR, BR, CR, F4, KK0, 4,  5);
  R( CL, DL, EL, AL, BL, F0, K0,  8, 11 );
  R( CR, DR, ER, AR, BR, F4, KK0, 13,  7);
  R( BL, CL, DL, EL, AL, F0, K0,  9, 13 );
  R( BR, CR, DR, ER, AR, F4, KK0, 6,  7);
  R( AL, BL, CL, DL, EL, F0, K0, 10, 14 );
  R( AR, BR, CR, DR, ER, F4, KK0, 15,  8);
  R( EL, AL, BL, CL, DL, F0, K0, 11, 15 );
  R( ER, AR, BR, CR, DR, F4, KK0, 8, 11);
  R( DL, EL, AL, BL, CL, F0, K0, 12,  6 );
  R( DR, ER, AR, BR, CR, F4, KK0, 1, 14);
  R( CL, DL, EL, AL, BL, F0, K0, 13,  7 );
  R( CR, DR, ER, AR, BR, F4, KK0, 10, 14);
  R( BL, CL, DL, EL, AL, F0, K0, 14,  9 );
  R( BR, CR, DR, ER, AR, F4, KK0, 3, 12);
  R( AL, BL, CL, DL, EL, F0, K0, 15,  8 );
  R( AR, BR, CR, DR, ER, F4, KK0, 12,  6);
  vmovd .LK1 rRIP, K;
  vmovd .LKK1 rRIP, KK;
  R( EL, AL, BL, CL, DL, F1, K1,  7,  7 );
  R( ER, AR, BR, CR, DR, F3, KK1, 6,  9);
  R( DL, EL, AL, BL, CL, F1, K1,  4,  6 );
  R( DR, ER, AR, BR, CR, F3, KK1, 11, 13);
  R( CL, DL, EL, AL, BL, F1, K1, 13,  8 );
  R( CR, DR, ER, AR, BR, F3, KK1, 3, 15);
  R( BL, CL, DL, EL, AL, F1, K1,  1, 13 );
  R( BR, CR, DR, ER, AR, F3, KK1, 7,  7);
  R( AL, BL, CL, DL, EL, F1, K1, 10, 11 );
  R( AR, BR, CR, DR, ER, F3, KK1, 0, 12);
  R( EL, AL, BL, CL, DL, F1, K1,  6,  9 );
  R( ER, AR, BR, CR, DR, F3, KK1, 13,  8);
  R( DL, EL, AL, BL, CL, F1, K1, 15,  7 );
  R( DR, ER, AR, BR, CR, F3, KK1, 5,  9);
  R( CL, DL, EL, AL, BL, F1, K1,  3, 15 );
  R( CR, DR, ER, AR, BR, F3, KK1, 10, 11);
  R( BL, CL, DL, EL, AL, F1, K1, 12,  7 );
  R( BR, CR, DR, ER, AR, F3, KK1, 14,  7);
  R( AL, BL, CL, DL, EL, F1, K1,  0, 12 );
  R( AR, BR, CR, DR, ER, F3, KK1, 15,  7);
  R( EL, AL, BL, CL, DL, F1, K1,  9, 15 );
  R( ER, AR, BR, CR, DR, F3, KK1, 8, 12);
  R( DL, EL, AL, BL, CL, F1, K1,  5,  9 );
  R( DR, ER, AR, BR, CR, F3, KK1, 12,  7);
  R( CL, DL, EL, AL, BL, F1, K1,  2, 11 );
  R( CR, DR, ER, AR, BR, F3, KK1, 4,  6);
  R( BL, CL, DL, EL, AL, F1, K1, 14,  7 );
  R( BR, CR, DR, ER, AR, F3, KK1, 9, 15);
  R( AL, BL, CL, DL, EL, F1, K1, 11, 13 );
  R( AR, BR, CR, DR, ER, F3, KK1, 1, 13);
  R( EL, AL, BL, CL, DL, F1, K1,  8, 12 );
  R( ER, AR, BR, CR, DR, F3, KK1, 2, 11);
  vmovd .LK2 rRIP, K;
  vmovd .LKK2 rRIP, KK;
  R( DL, EL, AL, BL, CL, F2, K2,  3, 11 );
  R( DR, ER, AR, BR, CR, F2, KK2, 15,  9);
  R( CL, DL, EL, AL, BL, F2, K2, 10, 13 );
  R( CR, DR, ER, AR, BR, F2, KK2, 5,  7);
  R( BL, CL, DL, EL, AL, F2, K2, 14,  6 );
  R( BR, CR, DR, ER, AR, F2, KK2, 1, 15);
  R( AL, BL, CL, DL, EL, F2, K2,  4,  7 );
  R( AR, BR, CR, DR, ER, F2, KK2, 3, 11);
  R( EL, AL, BL, CL, DL, F2, K2,  9, 14 );
  R( ER, AR, BR, CR, DR, F2, KK2, 7,  8);
  R( DL, EL, AL, BL, CL, F2, K2, 15,  9 );
  R( DR, ER, AR, BR, CR, F2, KK2, 14,  6);
  R( CL, DL, EL, AL, BL, F2, K2,  8, 13 );
  R( CR, DR, ER, AR, BR, F2, KK2, 6,  6);
  R( BL, CL, DL, EL, AL, F2, K2,  1, 15 );
  R( BR, CR, DR, ER, AR, F2, KK2, 9, 14);
  R( AL, BL, CL, DL, EL, F2, K2,  2, 14 );
  R( AR, BR, CR, DR, ER, F2, KK2, 11, 12);
  R( EL, AL, BL, CL, DL, F2, K2,  7,  8 );
  R( ER, AR, BR, CR, DR, F2, KK2, 8, 13);
  R( DL, EL, AL, BL, CL, F2, K2,  0, 13 );
  R( DR, ER, AR, BR, CR, F2, KK2, 12,  5);
  R( CL, DL, EL, AL, BL, F2, K2,  6,  6 );
  R( CR, DR, ER, AR, BR, F2, KK2, 2, 14);
  R( BL, CL, DL, EL, AL, F2, K2, 13,  5 );
  R( BR, CR, DR, ER, AR, F2, KK2, 10, 13);
  R( AL, BL, CL, DL, EL, F2, K2, 11, 12 );
  R( AR, BR, CR, DR, ER, F2, KK2, 0, 13);
  R( EL, AL, BL, CL, DL, F2, K2,  5,  7 );
  R( ER, AR, BR, CR, DR, F2, KK2, 4,  7);
  R( DL, EL, AL, BL, CL, F2, K2, 12,  5 );
  R( DR, ER, AR, BR, CR, F2, KK2, 13,  5);
  vmovd .LK3 rRIP, K;
  vmovd .LKK3 rRIP, KK;
  R( CL, DL, EL, AL, BL, F3, K3,  1, 11 );
  R( CR, DR, ER, AR, BR, F1, KK3, 8, 15);
  R( BL, CL, DL, EL, AL, F3, K3,  9, 12 );
  R( BR, CR, DR, ER, AR, F1, KK3, 6,  5);
  R( AL, BL, CL, DL, EL, F3, K3, 11, 14 );
  R( AR, BR, CR, DR, ER, F1, KK3, 4,  8);
  R( EL, AL, BL, CL, DL, F3, K3, 10, 15 );
  R( ER, AR, BR, CR, DR, F1, KK3, 1, 11);
  R( DL, EL, AL, BL, CL, F3, K3,  0, 14 );
  R( DR, ER, AR, BR, CR, F1, KK3, 3, 14);
  R( CL, DL, EL, AL, BL, F3, K3,  8, 15 );
  R( CR, DR, ER, AR, BR, F1, KK3, 11, 14);
  R( BL, CL, DL, EL, AL, F3, K3, 12,  9 );
  R( BR, CR, DR, ER, AR, F1, KK3, 15,  6);
  R( AL, BL, CL, DL, EL, F3, K3,  4,  8 );
  R( AR, BR, CR, DR, ER, F1, KK3, 0, 14);
  R( EL, AL, BL, CL, DL, F3, K3, 13,  9 );
  R( ER, AR, BR, CR, DR, F1, KK3, 5,  6);
  R( DL, EL, AL, BL, CL, F3, K3,  3, 14 );
  R( DR, ER, AR, BR, CR, F1, KK3, 12,  9);
  R( CL, DL, EL, AL, BL, F3, K3,  7,  5 );
  R( CR, DR, ER, AR, BR, F1, KK3, 2, 12);
  R( BL, CL, DL, EL, AL, F3, K3, 15,  6 );
  R( BR, CR, DR, ER, AR, F1, KK3, 13,  9);
  R( AL, BL, CL, DL, EL, F3, K3, 14,  8 );
  R( AR, BR, CR, DR, ER, F1, KK3, 9, 12);
  R( EL, AL, BL, CL, DL, F3, K3,  5,  6 );
  R( ER, AR, BR, CR, DR, F1, KK3, 7,  5);
  R( DL, EL, AL, BL, CL, F3, K3,  6,  5 );
  R( DR, ER, AR, BR, CR, F1, KK3, 10, 15);
  R( CL, DL, EL, AL, BL, F3, K3,  2, 12 );
  R( CR, DR, ER, AR, BR, F1, KK3, 14,  8);
  vmovd .LK4 rRIP, K;
  R( BL, CL, DL, EL, AL, F4, K4,  4,  9 );
  R( BR, CR, DR, ER, AR, F0, KK4, 12,  8);
  R( AL, BL, CL, DL, EL, F4, K4,  0, 15 );
  R( AR, BR, CR, DR, ER, F0, KK4, 15,  5);
  R( EL, AL, BL, CL, DL, F4, K4,  5,  5 );
  R( ER, AR, BR, CR, DR, F0, KK4, 10, 12);
  R( DL, EL, AL, BL, CL, F4, K4,  9, 11 );
  R( DR, ER, AR, BR, CR, F0, KK4, 4,  9);
  R( CL, DL, EL, AL, BL, F4, K4,  7,  6 );
  R( CR, DR, ER, AR, BR, F0, KK4, 1, 12);
  R( BL, CL, DL, EL, AL, F4, K4, 12,  8 );
  R( BR, CR, DR, ER, AR, F0, KK4, 5,  5);
  R( AL, BL, CL, DL, EL, F4, K4,  2, 13 );
  R( AR, BR, CR, DR, ER, F0, KK4, 8, 14);
  R( EL, AL, BL, CL, DL, F4, K4, 10, 12 );
  R( ER, AR, BR, CR, DR, F0, KK4, 7,  6);
  R( DL, EL, AL, BL, CL, F4, K4, 14,  5 );
  R( DR, ER, AR, BR, CR, F0, KK4, 6,  8);
  R( CL, DL, EL, AL, BL, F4, K4,  1, 12 );
  R( CR, DR, ER, AR, BR, F0, KK4, 2, 13);
  R( BL, CL, DL, EL, AL, F4, K4,  3, 13 );
  R( BR, CR, DR, ER, AR, F0, KK4, 13,  6);
  R( AL, BL, CL, DL, EL, F4, K4,  8, 14 );
  R( AR, BR, CR, DR, ER, F0, KK4, 14,  5);
  R( EL, AL, BL, CL, DL, F4, K4, 11, 11 );
  R( ER, AR, BR, CR, DR, F0, KK4, 0, 15);
  R( DL, EL, AL, BL, CL, F4, K4,  6,  8 );
  R( DR, ER, AR, BR, CR, F0, KK4, 3, 13);
  R( CL, DL, EL, AL, BL, F4, K4, 15,  5 );
  R( CR, DR, ER, AR, BR, F0, KK4, 9, 11);
  R( BL, CL, DL, EL, AL, F4, K4, 13,  6 );
  R( BR, CR, DR, ER, AR, F0, KK4, 11, 11);

  vmovdqu (RSTATE), TMP;
  vpshufd $1, TMP, K;
  vpshufd $2, TMP, KK;
  vpaddd BL, CR, CR;
  vpaddd TMP, CR, CR;
  vpshufd $3, TMP, TMP;
  vpaddd CL, DR, DR;
  vpaddd K, DR, DR;
  vmovd 4*4(RSTATE), K;
  vpaddd DL, ER, ER;
  vpaddd KK, ER, ER;
  vpaddd EL, AR, AR;
  vpaddd TMP, AR, AR;
  vpaddd AL, BR, BR;
  vpaddd K, BR, BR;
  vmovd DR, 0*4(RSTATE);
  vmovd ER, 1*4(RSTATE);
  vmovd AR, 2*4(RSTATE);
  vmovd BR, 3*4(RSTATE);
  vmovd CR, 4*4(RSTATE);

  subq $1, RNBLKS;
  jnz .Loop;

  vzeroall;
  clean_zmm16_zmm31();

  xorl %eax, %eax;
  ret_spec_stop;
  CFI_ENDPROC();
ELF(.size _gcry_rmd160_transform_amd64_avx512,
          .-_gcry_rmd160_transform_amd64_avx512;)

#endif
#endif
