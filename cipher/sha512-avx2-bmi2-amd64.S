/*
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
; Copyright (c) 2012, Intel Corporation
;
; All rights reserved.
;
; Redistribution and use in source and binary forms, with or without
; modification, are permitted provided that the following conditions are
; met:
;
; * Redistributions of source code must retain the above copyright
;   notice, this list of conditions and the following disclaimer.
;
; * Redistributions in binary form must reproduce the above copyright
;   notice, this list of conditions and the following disclaimer in the
;   documentation and/or other materials provided with the
;   distribution.
;
; * Neither the name of the Intel Corporation nor the names of its
;   contributors may be used to endorse or promote products derived from
;   this software without specific prior written permission.
;
;
; THIS SOFTWARE IS PROVIDED BY INTEL CORPORATION "AS IS" AND ANY
; EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
; IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
; PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL INTEL CORPORATION OR
; CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
; EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
; PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
; PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
; LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
; NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
; SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
; This code schedules 1 blocks at a time, with 4 lanes per block
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
*/
/*
 * Conversion to GAS assembly and integration to libgcrypt
 *  by Jussi Kivilinna <jussi.kivilinna@iki.fi>
 */

#ifdef __x86_64
#include <config.h>
#if (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)) && \
    defined(HAVE_INTEL_SYNTAX_PLATFORM_AS) && \
    defined(HAVE_GCC_INLINE_ASM_AVX2) && defined(HAVE_GCC_INLINE_ASM_BMI2) && \
    defined(USE_SHA512)

#include "asm-common-amd64.h"

.intel_syntax noprefix

.text

/* Virtual Registers */
#define Y_0 ymm4
#define Y_1 ymm5
#define Y_2 ymm6
#define Y_3 ymm7
#define zY_0 zmm4
#define zY_1 zmm5
#define zY_2 zmm6
#define zY_3 zmm7

#define YTMP0 ymm0
#define YTMP1 ymm1
#define YTMP2 ymm2
#define YTMP3 ymm3
#define YTMP4 ymm8
#define XFER YTMP0
#define zYTMP0 zmm0
#define zYTMP1 zmm1
#define zYTMP2 zmm2
#define zYTMP3 zmm3
#define zYTMP4 zmm8
#define zXFER zYTMP0

#define BYTE_FLIP_MASK   ymm9
#define zBYTE_FLIP_MASK  zmm9
#define PERM_VPALIGNR_8  ymm10
#define zPERM_VPALIGNR_8 zmm10

#define MASK_DC_00 k1

#define INP rdi /* 1st arg */
#define CTX rsi /* 2nd arg */
#define NUM_BLKS rdx /* 3rd arg */
#define c rcx
#define d r8
#define e rdx
#define y3 rdi

#define TBL rbp
#define SRND CTX

#define a rax
#define b rbx

#define f r9
#define g r10
#define h r11

#define T1 r12
#define y0 r13
#define y1 r14
#define y2 r15

#define y4 r12

#define xa xmm11
#define xb xmm12
#define xc xmm13
#define xd xmm14
#define xe xmm15
#define xf xmm16
#define xg xmm17
#define xh xmm18

#define xy0 xmm19
#define xy1 xmm20
#define xy2 xmm21
#define xy3 xmm22

/* Local variables (stack frame) */
#define frame_XFER      0
#define frame_XFER_size (2*80*8) /* 2 blocks, 80 rounds, 8 bytes/round */
#define frame_CTX      (frame_XFER + frame_XFER_size)
#define frame_CTX_size (1*8)
#define frame_INP      (frame_CTX + frame_CTX_size)
#define frame_INP_size (1*8)
#define frame_NBLKS      (frame_INP + frame_INP_size)
#define frame_NBLKS_size (1*8)
#define frame_RSPSAVE      (frame_NBLKS + frame_NBLKS_size)
#define frame_RSPSAVE_size (1*8)
#define frame_GPRSAVE      (frame_RSPSAVE + frame_RSPSAVE_size)
#define frame_GPRSAVE_size (6*8)
#define frame_size (frame_GPRSAVE + frame_GPRSAVE_size)

#define	VMOVDQ vmovdqu /*; assume buffers not aligned  */

/* addm [mem], reg */
/* Add reg to mem using reg-mem add and store */
#define addm(p1, p2) \
	add	p2, p1; \
	mov	p1, p2;


/* COPY_YMM_AND_BSWAP ymm, [mem], byte_flip_mask */
/* Load ymm with mem and byte swap each dword */
#define COPY_YMM_AND_BSWAP(p1, p2, p3) \
	vmovdqu p1, p2; \
	vpshufb p1, p1, p3

#define ONE_ROUND_PART1(XFERIN, a, b, c, d, e, f, g, h) \
	/* h += Sum1 (e) + Ch (e, f, g) + (k[t] + w[0]); \
	 * d += h; \
	 * h += Sum0 (a) + Maj (a, b, c); \
	 * \
	 * Ch(x, y, z) => ((x & y) + (~x & z)) \
	 * Maj(x, y, z) => ((x & y) + (z & (x ^ y))) \
	 */ \
	\
	mov y3, e; \
	add h, [XFERIN]; \
	and y3, f; \
	rorx y0, e, 41; \
	rorx y1, e, 18; \
	lea h, [h + y3]; \
	andn y3, e, g; \
	rorx T1, a, 34; \
	xor y0, y1; \
	lea h, [h + y3]

#define ONE_ROUND_PART2(a, b, c, d, e, f, g, h) \
	rorx y2, a, 39; \
	rorx y1, e, 14; \
	mov y3, a; \
	xor T1, y2; \
	xor y0, y1; \
	xor y3, b; \
	lea h, [h + y0]; \
	mov y0, a; \
	rorx y2, a, 28; \
	add d, h; \
	and y3, c; \
	xor T1, y2; \
	lea h, [h + y3]; \
	lea h, [h + T1]; \
	and y0, b; \
	lea h, [h + y0]

#define ONE_ROUND(XFERIN, a, b, c, d, e, f, g, h) \
	ONE_ROUND_PART1(XFERIN, a, b, c, d, e, f, g, h); \
	ONE_ROUND_PART2(a, b, c, d, e, f, g, h)


#define FOUR_ROUNDS_AND_SCHED(XFERIN, XFEROUT, Y_0, Y_1, Y_2, Y_3, a, b, c, d, e, f, g, h) \
	/*;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; RND N + 0 ;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; */; \
		vmovdqa64	zYTMP0, z##Y_3; \
		vmovdqa64	zYTMP1, z##Y_1; \
		/* Extract w[t-7] */; \
		vpermt2q	zYTMP0, zPERM_VPALIGNR_8, z##Y_2	/* YTMP0 = W[-7] */; \
		/* Calculate w[t-16] + w[t-7] */; \
		vpaddq		zYTMP0, zYTMP0, z##Y_0			/* YTMP0 = W[-7] + W[-16] */; \
		/* Extract w[t-15] */; \
		vpermt2q	zYTMP1, zPERM_VPALIGNR_8, z##Y_0	/* YTMP1 = W[-15] */; \
	ONE_ROUND_PART1(rsp+frame_XFER+0*8+XFERIN, a, b, c, d, e, f, g, h); \
		\
		/* Calculate sigma0 */; \
		\
		/* Calculate w[t-15] ror 1 */; \
		vprorq		zYTMP3, zYTMP1, 1;			/* YTMP3 = W[-15] ror 1 */; \
		/* Calculate w[t-15] shr 7 */; \
		vpsrlq		zYTMP4, zYTMP1, 7			/* YTMP4 = W[-15] >> 7 */; \
	\
	ONE_ROUND_PART2(a, b, c, d, e, f, g, h); \
	\
	/*;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; RND N + 1 ;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; */; \
		/* Calculate w[t-15] ror 8 */; \
		vprorq		zYTMP1, zYTMP1, 8			/* YTMP1 = W[-15] ror 8 */; \
		/* XOR the three components */; \
		vpternlogq	zYTMP1, zYTMP3, zYTMP4, 0x96		/* YTMP1 = s0 = W[-15] ror 1 ^ W[-15] >> 7 ^ W[-15] ror 8 */; \
		\
		/* Add three components, w[t-16], w[t-7] and sigma0 */; \
		vpaddq		zYTMP0, zYTMP0, zYTMP1			/* YTMP0 = W[-16] + W[-7] + s0 */; \
	ONE_ROUND_PART1(rsp+frame_XFER+1*8+XFERIN, h, a, b, c, d, e, f, g); \
		/* Move to appropriate lanes for calculating w[16] and w[17] */; \
		vpermq		z##Y_0, zYTMP0, 0b01000100		/* Y_0 = W[-16] + W[-7] + s0 {BABA} */; \
		\
		/* Calculate w[16] and w[17] in both 128 bit lanes */; \
		\
		/* Calculate sigma1 for w[16] and w[17] on both 128 bit lanes */; \
		vpermq		zYTMP2, z##Y_3, 0b11101110		/* YTMP2 = W[-2] {BABA} */; \
		vpsrlq		zYTMP4, zYTMP2, 6			/* YTMP4 = W[-2] >> 6 {BABA} */; \
	\
	ONE_ROUND_PART2(h, a, b, c, d, e, f, g); \
	\
	/*;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; RND N + 2 ;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; */; \
		vprorq		zYTMP3, zYTMP2, 19			/* YTMP3 = W[-2] ror 19 {BABA} */; \
		vprorq		zYTMP1, zYTMP2, 61			/* YTMP3 = W[-2] ror 61 {BABA} */; \
		vpternlogq	zYTMP4, zYTMP3, zYTMP1, 0x96		/* YTMP4 = s1 = (W[-2] ror 19) ^ (W[-2] ror 61) ^ (W[-2] >> 6) {BABA} */; \
		\
	ONE_ROUND_PART1(rsp+frame_XFER+2*8+XFERIN, g, h, a, b, c, d, e, f); \
		/* Add sigma1 to the other compunents to get w[16] and w[17] */; \
		vpaddq		z##Y_0, z##Y_0, zYTMP4			/* Y_0 = {W[1], W[0], W[1], W[0]} */; \
		\
		/* Calculate sigma1 for w[18] and w[19] for upper 128 bit lane */; \
		vpsrlq		zYTMP4, z##Y_0, 6			/* YTMP4 = W[-2] >> 6 {DC--} */; \
	\
	ONE_ROUND_PART2(g, h, a, b, c, d, e, f); \
	\
	/*;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; RND N + 3 ;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; */; \
		vprorq		zYTMP3, z##Y_0, 19			/* YTMP3 = W[-2] ror 19 {DC--} */; \
		vprorq		zYTMP1, z##Y_0, 61			/* YTMP1 = W[-2] ror 61 {DC--} */; \
		vpternlogq	zYTMP4, zYTMP3, zYTMP1, 0x96		/* YTMP4 = s1 = (W[-2] ror 19) ^ (W[-2] ror 61) ^ (W[-2] >> 6) {DC--} */; \
		\
	ONE_ROUND_PART1(rsp+frame_XFER+3*8+XFERIN, f, g, h, a, b, c, d, e); \
		/* Add the sigma0 + w[t-7] + w[t-16] for w[18] and w[19] to newly calculated sigma1 to get w[18] and w[19] */; \
		/* Form w[19, w[18], w17], w[16] */; \
		vpaddq		z##Y_0{MASK_DC_00}, zYTMP0, zYTMP4	/* YTMP2 = {W[3], W[2], W[1], W[0]} */; \
		\
		vpaddq		zXFER, z##Y_0, [TBL + XFEROUT]; \
		vmovdqa64		[rsp + frame_XFER + XFEROUT], zXFER; \
	ONE_ROUND_PART2(f, g, h, a, b, c, d, e)

#define DO_4ROUNDS(XFERIN, a, b, c, d, e, f, g, h) \
	ONE_ROUND(rsp+frame_XFER+0*8+XFERIN, a, b, c, d, e, f, g, h); \
	ONE_ROUND(rsp+frame_XFER+1*8+XFERIN, h, a, b, c, d, e, f, g); \
	ONE_ROUND(rsp+frame_XFER+2*8+XFERIN, g, h, a, b, c, d, e, f); \
	ONE_ROUND(rsp+frame_XFER+3*8+XFERIN, f, g, h, a, b, c, d, e)

#define ONE_ROUND_AVX512(XFERIN, a, b, c, d, e, f, g, h) \
	/* h += Sum1 (e) + Ch (e, f, g) + (k[t] + w[0]); \
	 * d += h; \
	 * h += Sum0 (a) + Maj (a, b, c); \
	 * \
	 * Ch(x, y, z) => ((x & y) + (~x & z)) \
	 * Maj(x, y, z) => ((x & y) + (z & (x ^ y))) \
	 */ \
	\
	vmovq xy3, [XFERIN]; \
	vmovdqa64 xy2, e; \
	vpaddq h, h, xy3; \
	vprorq xy0, e, 41; \
	vpternlogq xy2, f, g, 0xca; /* Ch (e, f, g) */ \
	vprorq xy1, e, 18; \
	vprorq xy3, e, 14; \
	vpaddq h, h, xy2; \
	vpternlogq xy0, xy1, xy3, 0x96; /* Sum1 (e) */ \
	vpaddq h, h, xy0; /* h += Sum1 (e) + Ch (e, f, g) + (k[t] + w[0]) */ \
	vpaddq d, d, h; /* d += h */ \
	vmovdqa64 xy1, a; \
	vprorq xy0, a, 39; \
	vpternlogq xy1, b, c, 0xe8; /* Maj (a, b, c) */ \
	vprorq xy2, a, 34; \
	vprorq xy3, a, 28; \
	vpternlogq xy0, xy2, xy3, 0x96; /* Sum0 (a) */ \
	vpaddq h, h, xy1; \
	vpaddq h, h, xy0; /* h += Sum0 (a) + Maj (a, b, c) */

#define DO_4ROUNDS_AVX512(XFERIN, a, b, c, d, e, f, g, h) \
	ONE_ROUND_AVX512(rsp+frame_XFER+0*8+XFERIN, a, b, c, d, e, f, g, h); \
	ONE_ROUND_AVX512(rsp+frame_XFER+1*8+XFERIN, h, a, b, c, d, e, f, g); \
	ONE_ROUND_AVX512(rsp+frame_XFER+2*8+XFERIN, g, h, a, b, c, d, e, f); \
	ONE_ROUND_AVX512(rsp+frame_XFER+3*8+XFERIN, f, g, h, a, b, c, d, e)
/*
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
; void sha512_rorx(const void* M, void* D, uint64_t L);
; Purpose: Updates the SHA512 digest stored at D with the message stored in M.
; The size of the message pointed to by M must be an integer multiple of SHA512
;   message blocks.
; L is the message length in SHA512 blocks
*/
.globl _gcry_sha512_transform_amd64_avx2
ELF(.type _gcry_sha512_transform_amd64_avx2,@function;)
.align 16
_gcry_sha512_transform_amd64_avx2:
	CFI_STARTPROC()
	xor eax, eax

	cmp rdx, 0
	je .Lnowork

	/* Setup mask register for DC:BA merging. */
	mov	eax, 0b11001100
	kmovd	MASK_DC_00, eax

	/* Allocate Stack Space */
	mov	rax, rsp
	CFI_DEF_CFA_REGISTER(rax);
	sub	rsp, frame_size
	and	rsp, ~(64 - 1)
	mov	[rsp + frame_RSPSAVE], rax
	CFI_CFA_ON_STACK(frame_RSPSAVE, 0)

	vbroadcasti64x2	zBYTE_FLIP_MASK, [.LPSHUFFLE_BYTE_FLIP_MASK ADD_RIP]
	vpmovzxbq 	zPERM_VPALIGNR_8, [.LPERM_VPALIGNR_8 ADD_RIP]

	/* Save GPRs */
	mov	[rsp + frame_GPRSAVE + 8 * 0], rbp
	mov	[rsp + frame_GPRSAVE + 8 * 1], rbx
	mov	[rsp + frame_GPRSAVE + 8 * 2], r12
	mov	[rsp + frame_GPRSAVE + 8 * 3], r13
	mov	[rsp + frame_GPRSAVE + 8 * 4], r14
	mov	[rsp + frame_GPRSAVE + 8 * 5], r15
	CFI_REG_ON_STACK(rbp, frame_GPRSAVE + 8 * 0)
	CFI_REG_ON_STACK(rbx, frame_GPRSAVE + 8 * 1)
	CFI_REG_ON_STACK(r12, frame_GPRSAVE + 8 * 2)
	CFI_REG_ON_STACK(r13, frame_GPRSAVE + 8 * 3)
	CFI_REG_ON_STACK(r14, frame_GPRSAVE + 8 * 4)
	CFI_REG_ON_STACK(r15, frame_GPRSAVE + 8 * 5)

	/* Check if only one block of input. Note: Loading initial digest
	 * only uses 'mov' instruction and does not change condition
	 * flags. */
	cmp	NUM_BLKS, 1

	mov	[rsp + frame_NBLKS], NUM_BLKS

	/*; load initial digest */
	mov	a,[8*0 + CTX]
	mov	b,[8*1 + CTX]
	mov	c,[8*2 + CTX]
	mov	d,[8*3 + CTX]
	mov	e,[8*4 + CTX]
	mov	f,[8*5 + CTX]
	mov	g,[8*6 + CTX]
	mov	h,[8*7 + CTX]

	mov	[rsp + frame_CTX], CTX

	je	.Ldo_last_block

.align 16
.Ldo_two_blocks:
	lea	TBL, [.LK512 ADD_RIP]

	/* load first block to lower 256-bits */
	vmovdqu64 Y_0, [INP + 0*32]
	vmovdqu64 Y_1, [INP + 1*32]
	vmovdqu64 Y_2, [INP + 2*32]
	vmovdqu64 Y_3, [INP + 3*32]

	/* load second block to higher 256-bits */
	vinserti64x4 zY_0, zY_0, [INP + 128 + 0*32], 1
	vinserti64x4 zY_1, zY_1, [INP + 128 + 1*32], 1
	vinserti64x4 zY_2, zY_2, [INP + 128 + 2*32], 1
	vinserti64x4 zY_3, zY_3, [INP + 128 + 3*32], 1

	/* byte swap data */
	vpshufb	zY_0, zY_0, zBYTE_FLIP_MASK
	vpshufb	zY_1, zY_1, zBYTE_FLIP_MASK
	vpshufb	zY_2, zY_2, zBYTE_FLIP_MASK
	vpshufb	zY_3, zY_3, zBYTE_FLIP_MASK

.Last_block_enter:
	add	INP, 256
	mov	[rsp + frame_INP], INP

	vpaddq	zXFER, zY_0, [TBL + 0*64]
	vmovdqa64 [rsp + frame_XFER + 0*64], zXFER
	vpaddq	zXFER, zY_1, [TBL + 1*64]
	vmovdqa64 [rsp + frame_XFER + 1*64], zXFER
	vpaddq	zXFER, zY_2, [TBL + 2*64]
	vmovdqa64 [rsp + frame_XFER + 2*64], zXFER
	vpaddq	zXFER, zY_3, [TBL + 3*64]
	vmovdqa64 [rsp + frame_XFER + 3*64], zXFER

	/*; schedule 64 input dwords, by doing 12 rounds of 4 each */
	xor	SRND, SRND
.align 16
.Lfirst_block_loop:
	FOUR_ROUNDS_AND_SCHED(SRND + 0*64, SRND + 4*64, Y_0, Y_1, Y_2, Y_3, a, b, c, d, e, f, g, h)
	FOUR_ROUNDS_AND_SCHED(SRND + 1*64, SRND + 5*64, Y_1, Y_2, Y_3, Y_0, e, f, g, h, a, b, c, d)
	FOUR_ROUNDS_AND_SCHED(SRND + 2*64, SRND + 6*64, Y_2, Y_3, Y_0, Y_1, a, b, c, d, e, f, g, h)
	FOUR_ROUNDS_AND_SCHED(SRND + 3*64, SRND + 7*64, Y_3, Y_0, Y_1, Y_2, e, f, g, h, a, b, c, d)
	lea	SRND, [SRND + 4*64]
	cmp	SRND, 4 * 4*64
	jb	.Lfirst_block_loop

	DO_4ROUNDS((4*4*64 + 0*64), a, b, c, d, e, f, g, h)
	DO_4ROUNDS((4*4*64 + 1*64), e, f, g, h, a, b, c, d)
	DO_4ROUNDS((4*4*64 + 2*64), a, b, c, d, e, f, g, h)
	DO_4ROUNDS((4*4*64 + 3*64), e, f, g, h, a, b, c, d)

	mov	CTX, [rsp + frame_CTX]
	add [8*0 + CTX], a
	add [8*1 + CTX], b
	add [8*2 + CTX], c
	add [8*3 + CTX], d
	add [8*4 + CTX], e
	add [8*5 + CTX], f
	add [8*6 + CTX], g
	add [8*7 + CTX], h

	sub	qword ptr [rsp + frame_NBLKS], 1
	jz	.Ldone_hash
	sub	qword ptr [rsp + frame_NBLKS], 1

	vmovq xa, [8*0 + CTX]
	vmovq xb, [8*1 + CTX]
	vmovq xc, [8*2 + CTX]
	vmovq xd, [8*3 + CTX]
	vmovq xe, [8*4 + CTX]
	vmovq xf, [8*5 + CTX]
	vmovq xg, [8*6 + CTX]
	vmovq xh, [8*7 + CTX]

	/* Do second block using previously scheduled results and by
	 * utilizing vector registers for round function. */
	xor	SRND, SRND
.align 16
.Lsecond_block_loop:
	DO_4ROUNDS_AVX512(SRND + 0*64 + 32, xa, xb, xc, xd, xe, xf, xg, xh)
	DO_4ROUNDS_AVX512(SRND + 1*64 + 32, xe, xf, xg, xh, xa, xb, xc, xd)
	lea	SRND, [SRND + 2*64]
	cmp	SRND, 5 * 4*64
	jb	.Lsecond_block_loop

	mov	CTX, [rsp + frame_CTX]
	vmovq a, xa
	vmovq b, xb
	vmovq c, xc
	vmovq d, xd
	vmovq e, xe
	vmovq f, xf
	vmovq g, xg
	vmovq h, xh
	addm([8*0 + CTX],a)
	addm([8*1 + CTX],b)
	addm([8*2 + CTX],c)
	addm([8*3 + CTX],d)
	addm([8*4 + CTX],e)
	addm([8*5 + CTX],f)
	addm([8*6 + CTX],g)
	addm([8*7 + CTX],h)
	mov	INP, [rsp + frame_INP]

	cmp	qword ptr [rsp + frame_NBLKS], 1
	ja	.Ldo_two_blocks
	je	.Ldo_last_block

.align 16
.Ldone_hash:
	vzeroall

	/* Restore GPRs */
	mov	rbp, [rsp + frame_GPRSAVE + 8 * 0]
	mov	rbx, [rsp + frame_GPRSAVE + 8 * 1]
	mov	r12, [rsp + frame_GPRSAVE + 8 * 2]
	mov	r13, [rsp + frame_GPRSAVE + 8 * 3]
	mov	r14, [rsp + frame_GPRSAVE + 8 * 4]
	mov	r15, [rsp + frame_GPRSAVE + 8 * 5]
	CFI_RESTORE(rbp)
	CFI_RESTORE(rbx)
	CFI_RESTORE(r12)
	CFI_RESTORE(r13)
	CFI_RESTORE(r14)
	CFI_RESTORE(r15)

	/* Restore stack pointer, return stack burn depth */
	mov     rax, [rsp + frame_RSPSAVE]
	sub	rax, rsp
	add	rax, 8
	mov	rsp, [rsp + frame_RSPSAVE]
	CFI_DEF_CFA_REGISTER(rsp)

.Lnowork:
	ret_spec_stop

.Ldo_last_block:
	lea	TBL, [.LK512 ADD_RIP]

	/*; byte swap first 16 dwords */
	COPY_YMM_AND_BSWAP(Y_0, [INP + 0*32], BYTE_FLIP_MASK)
	COPY_YMM_AND_BSWAP(Y_1, [INP + 1*32], BYTE_FLIP_MASK)
	COPY_YMM_AND_BSWAP(Y_2, [INP + 2*32], BYTE_FLIP_MASK)
	COPY_YMM_AND_BSWAP(Y_3, [INP + 3*32], BYTE_FLIP_MASK)

	jmp	.Last_block_enter

	CFI_ENDPROC()

/*;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;; */
/*;; Binary Data */

.align 64
/* K[t] used in SHA512 hashing */
.LK512:
	.quad	0x428a2f98d728ae22,0x7137449123ef65cd
	.quad	0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc
	.quad	0x428a2f98d728ae22,0x7137449123ef65cd
	.quad	0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc
	.quad	0x3956c25bf348b538,0x59f111f1b605d019
	.quad	0x923f82a4af194f9b,0xab1c5ed5da6d8118
	.quad	0x3956c25bf348b538,0x59f111f1b605d019
	.quad	0x923f82a4af194f9b,0xab1c5ed5da6d8118
	.quad	0xd807aa98a3030242,0x12835b0145706fbe
	.quad	0x243185be4ee4b28c,0x550c7dc3d5ffb4e2
	.quad	0xd807aa98a3030242,0x12835b0145706fbe
	.quad	0x243185be4ee4b28c,0x550c7dc3d5ffb4e2
	.quad	0x72be5d74f27b896f,0x80deb1fe3b1696b1
	.quad	0x9bdc06a725c71235,0xc19bf174cf692694
	.quad	0x72be5d74f27b896f,0x80deb1fe3b1696b1
	.quad	0x9bdc06a725c71235,0xc19bf174cf692694
	.quad	0xe49b69c19ef14ad2,0xefbe4786384f25e3
	.quad	0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65
	.quad	0xe49b69c19ef14ad2,0xefbe4786384f25e3
	.quad	0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65
	.quad	0x2de92c6f592b0275,0x4a7484aa6ea6e483
	.quad	0x5cb0a9dcbd41fbd4,0x76f988da831153b5
	.quad	0x2de92c6f592b0275,0x4a7484aa6ea6e483
	.quad	0x5cb0a9dcbd41fbd4,0x76f988da831153b5
	.quad	0x983e5152ee66dfab,0xa831c66d2db43210
	.quad	0xb00327c898fb213f,0xbf597fc7beef0ee4
	.quad	0x983e5152ee66dfab,0xa831c66d2db43210
	.quad	0xb00327c898fb213f,0xbf597fc7beef0ee4
	.quad	0xc6e00bf33da88fc2,0xd5a79147930aa725
	.quad	0x06ca6351e003826f,0x142929670a0e6e70
	.quad	0xc6e00bf33da88fc2,0xd5a79147930aa725
	.quad	0x06ca6351e003826f,0x142929670a0e6e70
	.quad	0x27b70a8546d22ffc,0x2e1b21385c26c926
	.quad	0x4d2c6dfc5ac42aed,0x53380d139d95b3df
	.quad	0x27b70a8546d22ffc,0x2e1b21385c26c926
	.quad	0x4d2c6dfc5ac42aed,0x53380d139d95b3df
	.quad	0x650a73548baf63de,0x766a0abb3c77b2a8
	.quad	0x81c2c92e47edaee6,0x92722c851482353b
	.quad	0x650a73548baf63de,0x766a0abb3c77b2a8
	.quad	0x81c2c92e47edaee6,0x92722c851482353b
	.quad	0xa2bfe8a14cf10364,0xa81a664bbc423001
	.quad	0xc24b8b70d0f89791,0xc76c51a30654be30
	.quad	0xa2bfe8a14cf10364,0xa81a664bbc423001
	.quad	0xc24b8b70d0f89791,0xc76c51a30654be30
	.quad	0xd192e819d6ef5218,0xd69906245565a910
	.quad	0xf40e35855771202a,0x106aa07032bbd1b8
	.quad	0xd192e819d6ef5218,0xd69906245565a910
	.quad	0xf40e35855771202a,0x106aa07032bbd1b8
	.quad	0x19a4c116b8d2d0c8,0x1e376c085141ab53
	.quad	0x2748774cdf8eeb99,0x34b0bcb5e19b48a8
	.quad	0x19a4c116b8d2d0c8,0x1e376c085141ab53
	.quad	0x2748774cdf8eeb99,0x34b0bcb5e19b48a8
	.quad	0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb
	.quad	0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3
	.quad	0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb
	.quad	0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3
	.quad	0x748f82ee5defb2fc,0x78a5636f43172f60
	.quad	0x84c87814a1f0ab72,0x8cc702081a6439ec
	.quad	0x748f82ee5defb2fc,0x78a5636f43172f60
	.quad	0x84c87814a1f0ab72,0x8cc702081a6439ec
	.quad	0x90befffa23631e28,0xa4506cebde82bde9
	.quad	0xbef9a3f7b2c67915,0xc67178f2e372532b
	.quad	0x90befffa23631e28,0xa4506cebde82bde9
	.quad	0xbef9a3f7b2c67915,0xc67178f2e372532b
	.quad	0xca273eceea26619c,0xd186b8c721c0c207
	.quad	0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178
	.quad	0xca273eceea26619c,0xd186b8c721c0c207
	.quad	0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178
	.quad	0x06f067aa72176fba,0x0a637dc5a2c898a6
	.quad	0x113f9804bef90dae,0x1b710b35131c471b
	.quad	0x06f067aa72176fba,0x0a637dc5a2c898a6
	.quad	0x113f9804bef90dae,0x1b710b35131c471b
	.quad	0x28db77f523047d84,0x32caab7b40c72493
	.quad	0x3c9ebe0a15c9bebc,0x431d67c49c100d4c
	.quad	0x28db77f523047d84,0x32caab7b40c72493
	.quad	0x3c9ebe0a15c9bebc,0x431d67c49c100d4c
	.quad	0x4cc5d4becb3e42b6,0x597f299cfc657e2a
	.quad	0x5fcb6fab3ad6faec,0x6c44198c4a475817
	.quad	0x4cc5d4becb3e42b6,0x597f299cfc657e2a
	.quad	0x5fcb6fab3ad6faec,0x6c44198c4a475817

.align 32

/* Mask for byte-swapping a couple of qwords in an XMM register using (v)pshufb. */
.LPSHUFFLE_BYTE_FLIP_MASK: .octa 0x08090a0b0c0d0e0f0001020304050607
			   .octa 0x18191a1b1c1d1e1f1011121314151617

.align 4
/*
   [0,1,2,3][4,5,6,7] -> [5,6,7,0]
   [0,1,2,3:4,5,6,7][8,9,10,11:12,13,14,15] -> [9,10,11,0:13,14,15,4]
 */
.LPERM_VPALIGNR_8:	   .byte 9, 10, 11, 0, 13, 14, 15, 4

#endif
#endif
