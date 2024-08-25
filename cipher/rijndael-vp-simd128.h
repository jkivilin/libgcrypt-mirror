/* SIMD128 intrinsics implementation vector permutation AES for Libgcrypt
 * Copyright (C) 2024 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
 *
 *
 * The code is based on the public domain library libvpaes version 0.5
 * available at http://crypto.stanford.edu/vpaes/ and which carries
 * this notice:
 *
 *     libvpaes: constant-time SSSE3 AES encryption and decryption.
 *     version 0.5
 *
 *     By Mike Hamburg, Stanford University, 2009.  Public domain.
 *     I wrote essentially all of this code.  I did not write the test
 *     vectors; they are the NIST known answer tests.  I hereby release all
 *     the code and documentation here that I wrote into the public domain.
 *
 *     This is an implementation of AES following my paper,
 *       "Accelerating AES with Vector Permute Instructions"
 *       CHES 2009; http://shiftleft.org/papers/vector_aes/
 */

#include <config.h>
#include "types.h"
#include "bufhelp.h"

#define ALWAYS_INLINE inline __attribute__((always_inline))
#define NO_INLINE __attribute__((noinline))
#define NO_INSTRUMENT_FUNCTION __attribute__((no_instrument_function))

#define ASM_FUNC_ATTR          NO_INSTRUMENT_FUNCTION
#define ASM_FUNC_ATTR_INLINE   ASM_FUNC_ATTR ALWAYS_INLINE
#define ASM_FUNC_ATTR_NOINLINE ASM_FUNC_ATTR NO_INLINE SIMD128_OPT_ATTR

/**********************************************************************
  helper macros
 **********************************************************************/

#define SWAP_LE64(x) (x)

#define M128I_BYTE(a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7) \
	{ \
	  SWAP_LE64((((a0) & 0xffULL) << 0) | \
		    (((a1) & 0xffULL) << 8) | \
		    (((a2) & 0xffULL) << 16) | \
		    (((a3) & 0xffULL) << 24) | \
		    (((a4) & 0xffULL) << 32) | \
		    (((a5) & 0xffULL) << 40) | \
		    (((a6) & 0xffULL) << 48) | \
		    (((a7) & 0xffULL) << 56)), \
	  SWAP_LE64((((b0) & 0xffULL) << 0) | \
		    (((b1) & 0xffULL) << 8) | \
		    (((b2) & 0xffULL) << 16) | \
		    (((b3) & 0xffULL) << 24) | \
		    (((b4) & 0xffULL) << 32) | \
		    (((b5) & 0xffULL) << 40) | \
		    (((b6) & 0xffULL) << 48) | \
		    (((b7) & 0xffULL) << 56)) \
	}

#define PSHUFD_MASK_TO_PSHUFB_MASK(m32) \
	M128I_BYTE(((((m32) >> 0) & 0x03) * 4) + 0, \
		   ((((m32) >> 0) & 0x03) * 4) + 1, \
		   ((((m32) >> 0) & 0x03) * 4) + 2, \
		   ((((m32) >> 0) & 0x03) * 4) + 3, \
		   ((((m32) >> 2) & 0x03) * 4) + 0, \
		   ((((m32) >> 2) & 0x03) * 4) + 1, \
		   ((((m32) >> 2) & 0x03) * 4) + 2, \
		   ((((m32) >> 2) & 0x03) * 4) + 3, \
		   ((((m32) >> 4) & 0x03) * 4) + 0, \
		   ((((m32) >> 4) & 0x03) * 4) + 1, \
		   ((((m32) >> 4) & 0x03) * 4) + 2, \
		   ((((m32) >> 4) & 0x03) * 4) + 3, \
		   ((((m32) >> 6) & 0x03) * 4) + 0, \
		   ((((m32) >> 6) & 0x03) * 4) + 1, \
		   ((((m32) >> 6) & 0x03) * 4) + 2, \
		   ((((m32) >> 6) & 0x03) * 4) + 3)

#define M128I_U64(a0, a1) { a0, a1 }

#ifdef __ARM_NEON

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros (ARM)
 **********************************************************************/

#include <arm_neon.h>

#define __m128i uint64x2_t

#define pand128(a, o)           (o = vandq_u64(o, a))
#define vpand128(a, b, o)       (o = vandq_u64(b, a))
#define vpor128(a, b, o)        (o = vorrq_u64(b, a))
#define pandn128(a, o)          (o = vbicq_u64(a, o))
#define pxor128(a, o)           (o = veorq_u64(o, a))
#define vpxor128(a, b, o)       (o = veorq_u64(b, a))
#define paddq128(a, o)          (o = vaddq_u64(o, a))
#define paddb128(a, o)          (o = (__m128i)vaddq_u8((uint8x16_t)o, (uint8x16_t)a))

#define psrld128(s, o)          (o = (__m128i)vshrq_n_u32((uint32x4_t)o, s))
#define pslld128(s, o)          (o = (__m128i)vshlq_n_u32((uint32x4_t)o, s))
#define psrldq128(s, o)         ({ uint64x2_t __tmp = { 0, 0 }; \
				   o = (__m128i)vextq_u8((uint8x16_t)o, \
				                         (uint8x16_t)__tmp, (s) & 15);})
#define pslldq128(s, o)         ({ uint64x2_t __tmp = { 0, 0 }; \
                                   o = (__m128i)vextq_u8((uint8x16_t)__tmp, \
                                                         (uint8x16_t)o, (16 - (s)) & 15);})

#define pshufb128(m8, o)        (o = (__m128i)vqtbl1q_u8((uint8x16_t)o, (uint8x16_t)m8))
#define vpshufb128(m8, a, o)    (o = (__m128i)vqtbl1q_u8((uint8x16_t)a, (uint8x16_t)m8))
#define pshufd128(m32, a, o)    ({ static const __m128i __tmp = PSHUFD_MASK_TO_PSHUFB_MASK(m32); \
				   vpshufb128(__tmp, a, o); })
#define pshufd128_0x93(a, o)    (o = (__m128i)vextq_u8((uint8x16_t)a, (uint8x16_t)a, 12))
#define pshufd128_0xFF(a, o)    (o = (__m128i)vdupq_laneq_u32((uint32x4_t)a, 3))
#define pshufd128_0xFE(a, o)    pshufd128(0xFE, a, o)

#define palignr128(s, a, o)     (o = (__m128i)vextq_u8((uint8x16_t)a, (uint8x16_t)o, s))

#define movdqa128(a, o)         (o = a)

#define pxor128_amemld(m, o)    pxor128(*(const __m128i *)(m), o)

/* Following operations may have unaligned memory input */
#define movdqu128_memld(a, o)   (o = (__m128i)vld1q_u8((const uint8_t *)(a)))

/* Following operations may have unaligned memory output */
#define movdqu128_memst(a, o)   vst1q_u8((uint8_t *)(o), (uint8x16_t)a)

#define memory_barrier_with_vec(a) __asm__("" : "+w"(a) :: "memory")

#define clear_vec_regs() __asm__ volatile("movi v0.4s, #0;\n" \
					  "mov v1.16b, v0.16b;\n" \
					  "mov v2.16b, v0.16b;\n" \
					  "mov v3.16b, v0.16b;\n" \
					  "mov v4.16b, v0.16b;\n" \
					  "mov v5.16b, v0.16b;\n" \
					  "mov v6.16b, v0.16b;\n" \
					  "mov v7.16b, v0.16b;\n" \
					  /* v8-v15 are ABI callee saved and \
					   * get cleared by function \
					   * epilog when used. */ \
					  "mov v16.16b, v0.16b;\n" \
					  "mov v17.16b, v0.16b;\n" \
					  "mov v18.16b, v0.16b;\n" \
					  "mov v19.16b, v0.16b;\n" \
					  "mov v20.16b, v0.16b;\n" \
					  "mov v21.16b, v0.16b;\n" \
					  "mov v22.16b, v0.16b;\n" \
					  "mov v23.16b, v0.16b;\n" \
					  "mov v24.16b, v0.16b;\n" \
					  "mov v25.16b, v0.16b;\n" \
					  "mov v26.16b, v0.16b;\n" \
					  "mov v27.16b, v0.16b;\n" \
					  "mov v28.16b, v0.16b;\n" \
					  "mov v29.16b, v0.16b;\n" \
					  "mov v30.16b, v0.16b;\n" \
					  "mov v31.16b, v0.16b;\n" \
					  ::: "memory", "v0", "v1", "v2", \
					      "v3", "v4", "v5", "v6", "v7", \
					      "v16", "v17", "v18", "v19", \
					      "v20", "v21", "v22", "v23", \
					      "v24", "v25", "v26", "v27", \
					      "v28", "v29", "v30", "v31")

#endif /* __ARM_NEON */

#if defined(__x86_64__) || defined(__i386__)

/**********************************************************************
  AT&T x86 asm to intrinsics conversion macros
 **********************************************************************/

#include <x86intrin.h>

#define pand128(a, o)           (o = _mm_and_si128(o, a))
#define pandn128(a, o)          (o = _mm_andnot_si128(o, a))
#define pxor128(a, o)           (o = _mm_xor_si128(o, a))
#define paddq128(a, o)          (o = _mm_add_epi64(o, a))
#define vpaddb128(a, o)         (o = _mm_add_epi8(o, a))

#define psrld128(s, o)          (o = _mm_srli_epi32(o, s))
#define pslld128(s, o)          (o = _mm_slli_epi32(o, s))
#define psrldq128(s, o)         (o = _mm_srli_si128(o, s))
#define pslldq128(s, o)         (o = _mm_slli_si128(o, s))

#define pshufb128(m8, o)        (o = _mm_shuffle_epi8(o, m8))
#define vpshufb128(m8, a, o)    (o = _mm_shuffle_epi8(a, m8))
#define pshufd128(m32, a, o)    (o = _mm_shuffle_epi32(a, m32))
#define pshufd128_0x93(a, o)    pshufd128(0x93, a, o)
#define pshufd128_0xFF(a, o)    pshufd128(0xFF, a, o)
#define pshufd128_0xFE(a, o)    pshufd128(0xFE, a, o)

#define palignr128(s, a, o)     (o = _mm_alignr_epi8(o, a, s))

#define movdqa128(a, o)         (o = a)

#define pxor128_amemld(m, o)    pxor128(*(const __m128i *)(m), o)

/* Following operations may have unaligned memory input */
#define movdqu128_memld(a, o)   (o = _mm_loadu_si128((const __m128i *)(a)))

/* Following operations may have unaligned memory output */
#define movdqu128_memst(a, o)   _mm_storeu_si128((__m128i *)(o), a)

#define memory_barrier_with_vec(a) __asm__("" : "+x"(a) :: "memory")

#ifdef __WIN64__
#define clear_vec_regs() __asm__ volatile("pxor %%xmm0, %%xmm0\n" \
					  "pxor %%xmm1, %%xmm1\n" \
					  "pxor %%xmm2, %%xmm2\n" \
					  "pxor %%xmm3, %%xmm3\n" \
					  "pxor %%xmm4, %%xmm4\n" \
					  "pxor %%xmm5, %%xmm5\n" \
					  /* xmm6-xmm15 are ABI callee \
					   * saved and get cleared by \
					   * function epilog when used. */ \
					  ::: "memory", "xmm0", "xmm1", \
					      "xmm2", "xmm3", "xmm4", "xmm5")
#else
#define clear_vec_regs() __asm__ volatile("pxor %%xmm0, %%xmm0\n" \
					  "pxor %%xmm1, %%xmm1\n" \
					  "pxor %%xmm2, %%xmm2\n" \
					  "pxor %%xmm3, %%xmm3\n" \
					  "pxor %%xmm4, %%xmm4\n" \
					  "pxor %%xmm5, %%xmm5\n" \
					  "pxor %%xmm6, %%xmm6\n" \
					  "pxor %%xmm7, %%xmm7\n" \
					  "pxor %%xmm8, %%xmm8\n" \
					  "pxor %%xmm9, %%xmm9\n" \
					  "pxor %%xmm10, %%xmm10\n" \
					  "pxor %%xmm11, %%xmm11\n" \
					  "pxor %%xmm12, %%xmm12\n" \
					  "pxor %%xmm13, %%xmm13\n" \
					  "pxor %%xmm14, %%xmm14\n" \
					  "pxor %%xmm15, %%xmm15\n" \
					  ::: "memory", "xmm0", "xmm1", \
					      "xmm2", "xmm3", "xmm4", "xmm5", \
					      "xmm6", "xmm7", "xmm8", "xmm9", \
					      "xmm10", "xmm11", "xmm12", \
					      "xmm13", "xmm14", "xmm15")
#endif

#endif /* x86 */

/**********************************************************************
  vector permutate AES constant data
 **********************************************************************/

static const __m128i k_s0F =
	M128I_U64(
		0x0F0F0F0F0F0F0F0F,
		0x0F0F0F0F0F0F0F0F
	);

static const __m128i k_iptlo =
	M128I_U64(
		0xC2B2E8985A2A7000,
		0xCABAE09052227808
	);

static const __m128i k_ipthi =
	M128I_U64(
		0x4C01307D317C4D00,
		0xCD80B1FCB0FDCC81
	);

static const __m128i k_inv =
	M128I_U64(
		0x0E05060F0D080180,
		0x040703090A0B0C02
	);

static const __m128i k_inva =
	M128I_U64(
		0x01040A060F0B0780,
		0x030D0E0C02050809
	);

static const __m128i k_sb1u =
	M128I_U64(
		0xB19BE18FCB503E00,
		0xA5DF7A6E142AF544
	);

static const __m128i k_sb1t =
	M128I_U64(
		0x3618D415FAE22300,
		0x3BF7CCC10D2ED9EF
	);

static const __m128i k_sb2u =
	M128I_U64(
		0xE27A93C60B712400,
		0x5EB7E955BC982FCD
	);

static const __m128i k_sb2t =
	M128I_U64(
		0x69EB88400AE12900,
		0xC2A163C8AB82234A
	);

static const __m128i k_sbou =
	M128I_U64(
		0xD0D26D176FBDC700,
		0x15AABF7AC502A878
	);

static const __m128i k_sbot =
	M128I_U64(
		0xCFE474A55FBB6A00,
		0x8E1E90D1412B35FA
	);

static const __m128i k_mc_forward[4] =
{
	M128I_U64(
		0x0407060500030201,
		0x0C0F0E0D080B0A09
	),
	M128I_U64(
		0x080B0A0904070605,
		0x000302010C0F0E0D
	),
	M128I_U64(
		0x0C0F0E0D080B0A09,
		0x0407060500030201
	),
	M128I_U64(
		0x000302010C0F0E0D,
		0x080B0A0904070605
	)
};

static const __m128i k_mc_backward[4] =
{
	M128I_U64(
		0x0605040702010003,
		0x0E0D0C0F0A09080B
	),
	M128I_U64(
		0x020100030E0D0C0F,
		0x0A09080B06050407
	),
	M128I_U64(
		0x0E0D0C0F0A09080B,
		0x0605040702010003
	),
	M128I_U64(
		0x0A09080B06050407,
		0x020100030E0D0C0F
	)
};

static const __m128i k_sr[4] =
{
	M128I_U64(
		0x0706050403020100,
		0x0F0E0D0C0B0A0908
	),
	M128I_U64(
		0x030E09040F0A0500,
		0x0B06010C07020D08
	),
	M128I_U64(
		0x0F060D040B020900,
		0x070E050C030A0108
	),
	M128I_U64(
		0x0B0E0104070A0D00,
		0x0306090C0F020508
	)
};

static const __m128i k_rcon =
	M128I_U64(
		0x1F8391B9AF9DEEB6,
		0x702A98084D7C7D81
	);

static const __m128i k_s63 =
	M128I_U64(
		0x5B5B5B5B5B5B5B5B,
		0x5B5B5B5B5B5B5B5B
	);

static const __m128i k_opt[2] =
{
	M128I_U64(
		0xFF9F4929D6B66000,
		0xF7974121DEBE6808
	),
	M128I_U64(
		0x01EDBD5150BCEC00,
		0xE10D5DB1B05C0CE0
	)
};

static const __m128i k_deskew[2] =
{
	M128I_U64(
		0x07E4A34047A4E300,
		0x1DFEB95A5DBEF91A
	),
	M128I_U64(
		0x5F36B5DC83EA6900,
		0x2841C2ABF49D1E77
	)
};

static const __m128i k_dks_1[2] =
{
	M128I_U64(
		0xB6116FC87ED9A700,
		0x4AED933482255BFC
	),
	M128I_U64(
		0x4576516227143300,
		0x8BB89FACE9DAFDCE
	)
};

static const __m128i k_dks_2[2] =
{
	M128I_U64(
		0x27438FEBCCA86400,
		0x4622EE8AADC90561
	),
	M128I_U64(
		0x815C13CE4F92DD00,
		0x73AEE13CBD602FF2
	)
};

static const __m128i k_dks_3[2] =
{
	M128I_U64(
		0x03C4C50201C6C700,
		0xF83F3EF9FA3D3CFB
	),
	M128I_U64(
		0xEE1921D638CFF700,
		0xA5526A9D7384BC4B
	)
};

static const __m128i k_dks_4[2] =
{
	M128I_U64(
		0xE3C390B053732000,
		0xA080D3F310306343
	),
	M128I_U64(
		0xA0CA214B036982E8,
		0x2F45AEC48CE60D67
	)
};

static const __m128i k_dipt[2] =
{
	M128I_U64(
		0x0F505B040B545F00,
		0x154A411E114E451A
	),
	M128I_U64(
		0x86E383E660056500,
		0x12771772F491F194
	)
};

static const __m128i k_dsb9[2] =
{
	M128I_U64(
		0x851C03539A86D600,
		0xCAD51F504F994CC9
	),
	M128I_U64(
		0xC03B1789ECD74900,
		0x725E2C9EB2FBA565
	)
};

static const __m128i k_dsbd[2] =
{
	M128I_U64(
		0x7D57CCDFE6B1A200,
		0xF56E9B13882A4439
	),
	M128I_U64(
		0x3CE2FAF724C6CB00,
		0x2931180D15DEEFD3
	)
};

static const __m128i k_dsbb[2] =
{
	M128I_U64(
		0xD022649296B44200,
		0x602646F6B0F2D404
	),
	M128I_U64(
		0xC19498A6CD596700,
		0xF3FF0C3E3255AA6B
	)
};

static const __m128i k_dsbe[2] =
{
	M128I_U64(
		0x46F2929626D4D000,
		0x2242600464B4F6B0
	),
	M128I_U64(
		0x0C55A6CDFFAAC100,
		0x9467F36B98593E32
	)
};

static const __m128i k_dsbo[2] =
{
	M128I_U64(
		0x1387EA537EF94000,
		0xC7AA6DB9D4943E2D
	),
	M128I_U64(
		0x12D7560F93441D00,
		0xCA4B8159D8C58E9C
	)
};

/**********************************************************************
  vector permutate AES functions
 **********************************************************************/

static ASM_FUNC_ATTR_INLINE void
aes_schedule_round(__m128i *pxmm0, __m128i *pxmm7, __m128i *pxmm8,
		   __m128i xmm9, __m128i xmm10, __m128i xmm11,
		   int low_round_only)
{
  /* aes_schedule_round
   *
   * Runs one main round of the key schedule on %xmm0, %xmm7
   *
   * Specifically, runs subbytes on the high dword of %xmm0
   * then rotates it by one byte and xors into the low dword of
   * %xmm7.
   *
   * Adds rcon from low byte of %xmm8, then rotates %xmm8 for
   * next rcon.
   *
   * Smears the dwords of %xmm7 by xoring the low into the
   * second low, result into third, result into highest.
   *
   * Returns results in %xmm7 = %xmm0.
   */

  __m128i xmm1, xmm2, xmm3, xmm4;
  __m128i xmm0 = *pxmm0;
  __m128i xmm7 = *pxmm7;
  __m128i xmm8 = *pxmm8;

  if (!low_round_only)
    {
      /* extract rcon from xmm8 */
      pxor128(xmm1, xmm1);
      palignr128(15, xmm8, xmm1);
      palignr128(15, xmm8, xmm8);
      pxor128(xmm1, xmm7);

      /* rotate */
      pshufd128_0xFF(xmm0, xmm0);
      palignr128(1, xmm0, xmm0);
    }

  /* smear xmm7 */
  movdqa128(xmm7, xmm1);
  pslldq128(4, xmm7);
  pxor128(xmm1, xmm7);
  movdqa128(xmm7, xmm1);
  pslldq128(8, xmm7);
  pxor128(xmm1, xmm7);
  pxor128(k_s63, xmm7);

  /* subbytes */
  movdqa128(xmm9, xmm1);
  pandn128(xmm0, xmm1);
  psrld128(4, xmm1);            /* 1 = i */
  pand128(xmm9, xmm0);          /* 0 = k */
  movdqa128(xmm11, xmm2);       /* 2 : a/k */
  pshufb128(xmm0, xmm2);        /* 2 = a/k */
  pxor128(xmm1, xmm0);          /* 0 = j */
  movdqa128(xmm10, xmm3);       /* 3 : 1/i */
  pshufb128(xmm1, xmm3);        /* 3 = 1/i */
  pxor128(xmm2, xmm3);          /* 3 = iak = 1/i + a/k */
  movdqa128(xmm10, xmm4);       /* 4 : 1/j */
  pshufb128(xmm0, xmm4);        /* 4 = 1/j */
  pxor128(xmm2, xmm4);          /* 4 = jak = 1/j + a/k */
  movdqa128(xmm10, xmm2);       /* 2 : 1/iak */
  pshufb128(xmm3, xmm2);        /* 2 = 1/iak */
  pxor128(xmm0, xmm2);          /* 2 = io */
  movdqa128(xmm10, xmm3);       /* 3 : 1/jak */
  pshufb128(xmm4, xmm3);        /* 3 = 1/jak */
  pxor128(xmm1, xmm3);          /* 3 = jo */
  movdqa128(k_sb1u, xmm4);      /* 4 : sbou */
  pshufb128(xmm2, xmm4);        /* 4 = sbou */
  movdqa128(k_sb1t, xmm0);      /* 0 : sbot */
  pshufb128(xmm3, xmm0);        /* 0 = sb1t */
  pxor128(xmm4, xmm0);          /* 0 = sbox output */

  /* add in smeared stuff */
  pxor128(xmm7, xmm0);
  movdqa128(xmm0, xmm7);

  *pxmm0 = xmm0;
  *pxmm7 = xmm7;
  *pxmm8 = xmm8;
}

static ASM_FUNC_ATTR_INLINE __m128i
aes_schedule_transform(__m128i xmm0, const __m128i xmm9,
		       const __m128i tablelo, const __m128i tablehi)
{
  /* aes_schedule_transform
   *
   * Linear-transform %xmm0 according to tablelo:tablehi
   *
   * Requires that %xmm9 = 0x0F0F... as in preheat
   * Output in %xmm0
   */

  __m128i xmm1, xmm2;

  movdqa128(xmm9, xmm1);
  pandn128(xmm0, xmm1);
  psrld128(4, xmm1);
  pand128(xmm9, xmm0);
  movdqa128(tablelo, xmm2);
  pshufb128(xmm0, xmm2);
  movdqa128(tablehi, xmm0);
  pshufb128(xmm1, xmm0);
  pxor128(xmm2, xmm0);

  return xmm0;
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_mangle(__m128i xmm0, byte **pkeysched, int decrypt,
		    unsigned int *protoffs, __m128i xmm9)
{
  /* aes_schedule_mangle
   *
   * Mangle xmm0 from (basis-transformed) standard version
   * to our version.
   *
   * On encrypt,
   *     xor with 0x63
   *     multiply by circulant 0,1,1,1
   *     apply shiftrows transform
   *
   * On decrypt,
   *    xor with 0x63
   *    multiply by 'inverse mixcolumns' circulant E,B,D,9
   *    deskew
   *    apply shiftrows transform
   *
   * Writes out to (keysched), and increments or decrements it
   * Keeps track of round number mod 4 in (rotoffs)
   */
  __m128i xmm3, xmm4, xmm5;
  byte *keysched = *pkeysched;
  unsigned int rotoffs = *protoffs;

  movdqa128(xmm0, xmm4);
  movdqa128(k_mc_forward[0], xmm5);

  if (!decrypt)
    {
      keysched += 16;
      pxor128(k_s63, xmm4);
      pshufb128(xmm5, xmm4);
      movdqa128(xmm4, xmm3);
      pshufb128(xmm5, xmm4);
      pxor128(xmm4, xmm3);
      pshufb128(xmm5, xmm4);
      pxor128(xmm4, xmm3);
    }
  else
    {
      /* first table: *9 */
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_dks_1[0], k_dks_1[1]);
      movdqa128(xmm0, xmm3);
      pshufb128(xmm5, xmm3);

      /* next table:  *B */
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_dks_2[0], k_dks_2[1]);
      pxor128(xmm0, xmm3);
      pshufb128(xmm5, xmm3);

      /* next table:  *D */
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_dks_3[0], k_dks_3[1]);
      pxor128(xmm0, xmm3);
      pshufb128(xmm5, xmm3);

      /* next table:  *E */
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_dks_4[0], k_dks_4[1]);
      pxor128(xmm0, xmm3);
      pshufb128(xmm5, xmm3);

      keysched -= 16;
    }

  pshufb128(k_sr[rotoffs], xmm3);
  rotoffs -= 16 / 16;
  rotoffs &= 48 / 16;
  movdqu128_memst(xmm3, keysched);

  *pkeysched = keysched;
  *protoffs = rotoffs;
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_mangle_last(__m128i xmm0, byte *keysched, int decrypt,
			 unsigned int rotoffs, __m128i xmm9)
{
  /* aes_schedule_mangle_last
   *
   * Mangler for last round of key schedule
   *
   * Mangles %xmm0
   *     when encrypting, outputs out(%xmm0) ^ 63
   *     when decrypting, outputs unskew(%xmm0)
   */

  if (!decrypt)
    {
      pshufb128(k_sr[rotoffs], xmm0); /* output permute */
      keysched += 16;
      pxor128(k_s63, xmm0);
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_opt[0], k_opt[1]);
    }
  else
    {
      keysched -= 16;
      pxor128(k_s63, xmm0);
      xmm0 = aes_schedule_transform(xmm0, xmm9, k_deskew[0], k_deskew[1]);
    }

  movdqu128_memst(xmm0, keysched); /* save last key */
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_128(byte *keysched, int decrypt, unsigned int rotoffs,
		 __m128i xmm0, __m128i xmm7, __m128i xmm8, __m128i xmm9,
		 __m128i xmm10, __m128i xmm11)
{
  /* aes_schedule_128
   *
   * 128-bit specific part of key schedule.
   *
   * This schedule is really simple, because all its parts
   * are accomplished by the subroutines.
   */

  int r = 10;

  while (1)
    {
      aes_schedule_round(&xmm0, &xmm7, &xmm8, xmm9, xmm10, xmm11, 0);

      if (--r == 0)
	break;

      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9);
    }

  aes_schedule_mangle_last(xmm0, keysched, decrypt, rotoffs, xmm9);
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_192_smear(__m128i *pxmm0, __m128i *pxmm6, __m128i xmm7)
{
  /*
   * aes_schedule_192_smear
   *
   * Smear the short, low side in the 192-bit key schedule.
   *
   * Inputs:
   *    %xmm7: high side, b  a  x  y
   *    %xmm6:  low side, d  c  0  0
   *
   * Outputs:
   *    %xmm6: b+c+d  b+c  0  0
   *    %xmm0: b+c+d  b+c  b  a
   */

  __m128i xmm0 = *pxmm0;
  __m128i xmm6 = *pxmm6;

  movdqa128(xmm6, xmm0);
  pslldq128(4, xmm0);           /* d c 0 0 -> c 0 0 0 */
  pxor128(xmm0, xmm6);          /* -> c+d c 0 0 */
  pshufd128_0xFE(xmm7, xmm0);   /* b a _ _ -> b b b a */
  pxor128(xmm6, xmm0);          /* -> b+c+d b+c b a */
  movdqa128(xmm0, xmm6);
  psrldq128(8, xmm6);
  pslldq128(8, xmm6);           /* clobber low side with zeros */

  *pxmm0 = xmm0;
  *pxmm6 = xmm6;
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_192(const byte *key, byte *keysched, int decrypt,
		 unsigned int rotoffs, __m128i xmm0, __m128i xmm7,
		 __m128i xmm8, __m128i xmm9, __m128i xmm10, __m128i xmm11)
{
  /* aes_schedule_192
   *
   * 192-bit specific part of key schedule.
   *
   * The main body of this schedule is the same as the 128-bit
   * schedule, but with more smearing.  The long, high side is
   * stored in %xmm7 as before, and the short, low side is in
   * the high bits of %xmm6.
   *
   * This schedule is somewhat nastier, however, because each
   * round produces 192 bits of key material, or 1.5 round keys.
   * Therefore, on each cycle we do 2 rounds and produce 3 round
   * keys.
   */

  __m128i xmm6;
  int r = 4;

  movdqu128_memld(key + 8, xmm0); /* load key part 2 (very unaligned) */
  xmm0 = aes_schedule_transform(xmm0, xmm9, k_iptlo, k_ipthi); /* input transform */
  movdqa128(xmm0, xmm6);
  psrldq128(8, xmm6);
  pslldq128(8, xmm6); /* clobber low side with zeros */

  while (1)
    {
      aes_schedule_round(&xmm0, &xmm7, &xmm8, xmm9, xmm10, xmm11, 0);
      palignr128(8, xmm6, xmm0);
      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9); /* save key n */
      aes_schedule_192_smear(&xmm0, &xmm6, xmm7);
      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9); /* save key n+1 */
      aes_schedule_round(&xmm0, &xmm7, &xmm8, xmm9, xmm10, xmm11, 0);
      if (--r == 0)
	break;
      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9); /* save key n+2 */
      aes_schedule_192_smear(&xmm0, &xmm6, xmm7);
    }

  aes_schedule_mangle_last(xmm0, keysched, decrypt, rotoffs, xmm9);
}

static ASM_FUNC_ATTR_INLINE void
aes_schedule_256(const byte *key, byte *keysched, int decrypt,
		 unsigned int rotoffs, __m128i xmm0, __m128i xmm7,
		 __m128i xmm8, __m128i xmm9, __m128i xmm10, __m128i xmm11)
{
  /* aes_schedule_256
   *
   * 256-bit specific part of key schedule.
   *
   * The structure here is very similar to the 128-bit
   * schedule, but with an additional 'low side' in
   * %xmm6.  The low side's rounds are the same as the
   * high side's, except no rcon and no rotation.
   */

  __m128i xmm5, xmm6;

  int r = 7;

  movdqu128_memld(key + 16, xmm0); /* load key part 2 (unaligned) */
  xmm0 = aes_schedule_transform(xmm0, xmm9, k_iptlo, k_ipthi); /* input transform */

  while (1)
    {
      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9); /* output low result */
      movdqa128(xmm0, xmm6); /* save cur_lo in xmm6 */

      /* high round */
      aes_schedule_round(&xmm0, &xmm7, &xmm8, xmm9, xmm10, xmm11, 0);

      if (--r == 0)
	break;

      aes_schedule_mangle(xmm0, &keysched, decrypt, &rotoffs, xmm9);

      /* low round. swap xmm7 and xmm6 */
      pshufd128_0xFF(xmm0, xmm0);
      movdqa128(xmm7, xmm5);
      movdqa128(xmm6, xmm7);
      aes_schedule_round(&xmm0, &xmm7, &xmm8, xmm9, xmm10, xmm11, 1);
      movdqa128(xmm5, xmm7);
    }

  aes_schedule_mangle_last(xmm0, keysched, decrypt, rotoffs, xmm9);
}

ASM_FUNC_ATTR_NOINLINE static void
aes_schedule_core(const byte *key, unsigned int keybits, byte *keysched,
		  int decrypt, unsigned int rotoffs)
{
  __m128i xmm0, xmm3, xmm7, xmm8, xmm9, xmm10, xmm11;

  movdqa128(k_s0F, xmm9);
  movdqa128(k_inv, xmm10);
  movdqa128(k_inva, xmm11);
  movdqa128(k_rcon, xmm8);

  movdqu128_memld(key, xmm0);

  /* input transform */
  movdqa128(xmm0, xmm3);
  xmm0 = aes_schedule_transform(xmm0, xmm9, k_iptlo, k_ipthi);
  movdqa128(xmm0, xmm7);

  if (!decrypt)
    {
      /* encrypting, output zeroth round key after transform */
      movdqu128_memst(xmm0, keysched);
    }
  else
    {
      /* decrypting, output zeroth round key after shiftrows */
      pshufb128(k_sr[rotoffs], xmm3);
      movdqu128_memst(xmm3, keysched);
      rotoffs ^= 48 / 16;
    }

  if (keybits < 192)
    {
      aes_schedule_128(keysched, decrypt, rotoffs, xmm0, xmm7, xmm8, xmm9,
		       xmm10, xmm11);
    }
  else if (keybits == 192)
    {
      aes_schedule_192(key, keysched, decrypt, rotoffs, xmm0, xmm7, xmm8, xmm9,
		       xmm10, xmm11);
    }
  else
    {
      aes_schedule_256(key, keysched, decrypt, rotoffs, xmm0, xmm7, xmm8, xmm9,
		       xmm10, xmm11);
    }
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_SETKEY (RIJNDAEL_context *ctx, const byte *key)
{
  unsigned int keybits = (ctx->rounds - 10) * 32 + 128;
  __m128i xmm0, xmm1;

  aes_schedule_core(key, keybits, (byte *)&ctx->keyschenc32[0][0], 0, 48 / 16);

  /* Save key for setting up decryption. */
  switch (keybits)
    {
    default:
    case 128:
      movdqu128_memld(key, xmm0);
      movdqu128_memst(xmm0, ((byte *)&ctx->keyschdec32[0][0]));
      break;

    case 192:
      movdqu128_memld(key, xmm0);
      movdqu128_memld(key + 8, xmm1);
      movdqu128_memst(xmm0, ((byte *)&ctx->keyschdec32[0][0]));
      movdqu128_memst(xmm1, ((byte *)&ctx->keyschdec32[0][0]) + 8);
      break;

    case 256:
      movdqu128_memld(key, xmm0);
      movdqu128_memld(key + 16, xmm1);
      movdqu128_memst(xmm0, ((byte *)&ctx->keyschdec32[0][0]));
      movdqu128_memst(xmm1, ((byte *)&ctx->keyschdec32[0][0]) + 16);
      break;
    }

  clear_vec_regs();
}


ASM_FUNC_ATTR_NOINLINE void
FUNC_PREPARE_DEC (RIJNDAEL_context *ctx)
{
  unsigned int keybits = (ctx->rounds - 10) * 32 + 128;

  aes_schedule_core((byte *)&ctx->keyschdec32[0][0], keybits,
		    (byte *)&ctx->keyschdec32[ctx->rounds][0], 1,
		    ((keybits == 192) ? 0 : 32) / 16);

  clear_vec_regs();
}

#define vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15) \
	movdqa128(k_s0F, xmm9); \
	movdqa128(k_inv, xmm10); \
	movdqa128(k_inva, xmm11); \
	movdqa128(k_sb1u, xmm13); \
	movdqa128(k_sb1t, xmm12); \
	movdqa128(k_sb2u, xmm15); \
	movdqa128(k_sb2t, xmm14); \
	memory_barrier_with_vec(xmm9); \
	memory_barrier_with_vec(xmm10); \
	memory_barrier_with_vec(xmm11); \
	memory_barrier_with_vec(xmm12); \
	memory_barrier_with_vec(xmm13); \
	memory_barrier_with_vec(xmm14); \
	memory_barrier_with_vec(xmm15);

#define vp_dec_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8) \
	movdqa128(k_s0F, xmm9); \
	movdqa128(k_inv, xmm10); \
	movdqa128(k_inva, xmm11); \
	movdqa128(k_dsb9[0], xmm13); \
	movdqa128(k_dsb9[1], xmm12); \
	movdqa128(k_dsbd[0], xmm15); \
	movdqa128(k_dsbb[0], xmm14); \
	movdqa128(k_dsbe[0], xmm8); \
	memory_barrier_with_vec(xmm9); \
	memory_barrier_with_vec(xmm10); \
	memory_barrier_with_vec(xmm11); \
	memory_barrier_with_vec(xmm12); \
	memory_barrier_with_vec(xmm13); \
	memory_barrier_with_vec(xmm14); \
	memory_barrier_with_vec(xmm15); \
	memory_barrier_with_vec(xmm8);

static ASM_FUNC_ATTR_INLINE __m128i
aes_encrypt_core(__m128i xmm0, const byte *sched_keys, unsigned int nround,
		 __m128i xmm9, __m128i xmm10, __m128i xmm11, __m128i xmm12,
		 __m128i xmm13, __m128i xmm14, __m128i xmm15)
{
  __m128i xmm1, xmm2, xmm3, xmm4;
  const byte *end_keys = sched_keys + 16 * nround;
  unsigned int mc_pos = 1;

  movdqa128(k_iptlo, xmm2);
  movdqa128(xmm9, xmm1);
  pandn128(xmm0, xmm1);
  psrld128(4, xmm1);
  pand128(xmm9, xmm0);
  pshufb128(xmm0, xmm2);
  movdqa128(k_ipthi, xmm0);

  pshufb128(xmm1, xmm0);
  pxor128_amemld(sched_keys, xmm2);
  pxor128(xmm2, xmm0);

  sched_keys += 16;

  while (1)
    {
      /* top of round */
      movdqa128(xmm9, xmm1);                  /* 1 : i */
      pandn128(xmm0, xmm1);                   /* 1 = i<<4 */
      psrld128(4, xmm1);                      /* 1 = i */
      pand128(xmm9, xmm0);                    /* 0 = k */
      movdqa128(xmm11, xmm2);                 /* 2 : a/k */
      pshufb128(xmm0, xmm2);                  /* 2 = a/k */
      pxor128(xmm1, xmm0);                    /* 0 = j */
      movdqa128(xmm10, xmm3);                 /* 3 : 1/i */
      pshufb128(xmm1, xmm3);                  /* 3 = 1/i */
      pxor128(xmm2, xmm3);                    /* 3 = iak = 1/i + a/k */
      movdqa128(xmm10, xmm4);                 /* 4 : 1/j */
      pshufb128(xmm0,  xmm4);                 /* 4 = 1/j */
      pxor128(xmm2, xmm4);                    /* 4 = jak = 1/j + a/k */
      movdqa128(xmm10, xmm2);                 /* 2 : 1/iak */
      pshufb128(xmm3, xmm2);                  /* 2 = 1/iak */
      pxor128(xmm0, xmm2);                    /* 2 = io */
      movdqa128(xmm10, xmm3);                 /* 3 : 1/jak */
      pshufb128(xmm4, xmm3);                  /* 3 = 1/jak */
      pxor128(xmm1, xmm3);                    /* 3 = jo */

      if (sched_keys == end_keys)
	break;

      /* middle of middle round */
      movdqa128(xmm13, xmm4);                 /* 4 : sb1u */
      pshufb128(xmm2, xmm4);                  /* 4 = sb1u */
      pxor128_amemld(sched_keys, xmm4);       /* 4 = sb1u + k */
      movdqa128(xmm12, xmm0);                 /* 0 : sb1t */
      pshufb128(xmm3, xmm0);                  /* 0 = sb1t */
      pxor128(xmm4, xmm0);                    /* 0 = A */
      movdqa128(xmm15, xmm4);                 /* 4 : sb2u */
      pshufb128(xmm2, xmm4);                  /* 4 = sb2u */
      movdqa128(k_mc_forward[mc_pos], xmm1);
      movdqa128(xmm14, xmm2);                 /* 2 : sb2t */
      pshufb128(xmm3, xmm2);                  /* 2 = sb2t */
      pxor128(xmm4, xmm2);                    /* 2 = 2A */
      movdqa128(xmm0, xmm3);                  /* 3 = A */
      pshufb128(xmm1, xmm0);                  /* 0 = B */
      pxor128(xmm2, xmm0);                    /* 0 = 2A+B */
      pshufb128(k_mc_backward[mc_pos], xmm3); /* 3 = D */
      pxor128(xmm0, xmm3);                    /* 3 = 2A+B+D */
      pshufb128(xmm1, xmm0);                  /* 0 = 2B+C */
      pxor128(xmm3, xmm0);                    /* 0 = 2A+3B+C+D */

      sched_keys += 16;
      mc_pos = (mc_pos + 1) % 4; /* next mc mod 4 */
    }

  /* middle of last round */
  movdqa128(k_sbou, xmm4);          /* 3 : sbou */
  pshufb128(xmm2, xmm4);            /* 4 = sbou */
  pxor128_amemld(sched_keys, xmm4); /* 4 = sb1u + k */
  movdqa128(k_sbot, xmm0);          /* 0 : sbot */
  pshufb128(xmm3, xmm0);            /* 0 = sb1t */
  pxor128(xmm4, xmm0);              /* 0 = A */
  pshufb128(k_sr[mc_pos], xmm0);

  return xmm0;
}

static ASM_FUNC_ATTR_INLINE __m128i
aes_decrypt_core(__m128i xmm0, const byte *sched_keys, unsigned int nround,
		 __m128i xmm9, __m128i xmm10, __m128i xmm11, __m128i xmm12,
		 __m128i xmm13, __m128i xmm14, __m128i xmm15, __m128i xmm8)
{
  __m128i xmm1, xmm2, xmm3, xmm4, xmm5;
  const byte *end_keys = sched_keys + 16 * nround;
  unsigned int mc_pos = nround % 4;

  movdqa128(k_dipt[0], xmm2);
  movdqa128(xmm9, xmm1);
  pandn128(xmm0, xmm1);
  psrld128(4, xmm1);
  pand128(xmm9, xmm0);
  pshufb128(xmm0, xmm2);
  movdqa128(k_dipt[1], xmm0);
  pshufb128(xmm1, xmm0);
  pxor128_amemld(sched_keys, xmm2);
  pxor128(xmm2, xmm0);
  movdqa128(k_mc_forward[3], xmm5);

  sched_keys += 16;

  while (1)
    {
      /* top of round */
      movdqa128(xmm9, xmm1);                  /* 1 : i */
      pandn128(xmm0, xmm1);                   /* 1 = i<<4 */
      psrld128(4, xmm1);                      /* 1 = i */
      pand128(xmm9, xmm0);                    /* 0 = k */
      movdqa128(xmm11, xmm2);                 /* 2 : a/k */
      pshufb128(xmm0, xmm2);                  /* 2 = a/k */
      pxor128(xmm1, xmm0);                    /* 0 = j */
      movdqa128(xmm10, xmm3);                 /* 3 : 1/i */
      pshufb128(xmm1, xmm3);                  /* 3 = 1/i */
      pxor128(xmm2, xmm3);                    /* 3 = iak = 1/i + a/k */
      movdqa128(xmm10, xmm4);                 /* 4 : 1/j */
      pshufb128(xmm0,  xmm4);                 /* 4 = 1/j */
      pxor128(xmm2, xmm4);                    /* 4 = jak = 1/j + a/k */
      movdqa128(xmm10, xmm2);                 /* 2 : 1/iak */
      pshufb128(xmm3, xmm2);                  /* 2 = 1/iak */
      pxor128(xmm0, xmm2);                    /* 2 = io */
      movdqa128(xmm10, xmm3);                 /* 3 : 1/jak */
      pshufb128(xmm4, xmm3);                  /* 3 = 1/jak */
      pxor128(xmm1, xmm3);                    /* 3 = jo */

      if (sched_keys == end_keys)
	break;

      /* Inverse mix columns */
      movdqa128(xmm13, xmm4);                 /* 4 : sb9u */
      pshufb128(xmm2, xmm4);                  /* 4 = sb9u */
      pxor128_amemld(sched_keys, xmm4);
      movdqa128(xmm12, xmm0);                 /* 0 : sb9t */
      pshufb128(xmm3, xmm0);                  /* 0 = sb9t */
      movdqa128(k_dsbd[1], xmm1);             /* 1 : sbdt */
      pxor128(xmm4, xmm0);                    /* 0 = ch */

      pshufb128(xmm5, xmm0);                  /* MC ch */
      movdqa128(xmm15, xmm4);                 /* 4 : sbdu */
      pshufb128(xmm2, xmm4);                  /* 4 = sbdu */
      pxor128(xmm0, xmm4);                    /* 4 = ch */
      pshufb128(xmm3, xmm1);                  /* 1 = sbdt */
      pxor128(xmm4, xmm1);                    /* 1 = ch */

      pshufb128(xmm5, xmm1);                  /* MC ch */
      movdqa128(xmm14, xmm4);                 /* 4 : sbbu */
      pshufb128(xmm2, xmm4);                  /* 4 = sbbu */
      pxor128(xmm1, xmm4);                    /* 4 = ch */
      movdqa128(k_dsbb[1], xmm0);             /* 0 : sbbt */
      pshufb128(xmm3, xmm0);                  /* 0 = sbbt */
      pxor128(xmm4, xmm0);                    /* 0 = ch */

      pshufb128(xmm5, xmm0);                  /* MC ch */
      movdqa128(xmm8, xmm4);                  /* 4 : sbeu */
      pshufb128(xmm2, xmm4);                  /* 4 = sbeu */
      pshufd128_0x93(xmm5, xmm5);
      pxor128(xmm0, xmm4);                    /* 4 = ch */
      movdqa128(k_dsbe[1], xmm0);             /* 0 : sbet */
      pshufb128(xmm3, xmm0);                  /* 0 = sbet */
      pxor128(xmm4, xmm0);                    /* 0 = ch */

      sched_keys += 16;
    }

  /* middle of last round */
  movdqa128(k_dsbo[0], xmm4);       /* 3 : sbou */
  pshufb128(xmm2, xmm4);            /* 4 = sbou */
  pxor128_amemld(sched_keys, xmm4); /* 4 = sb1u + k */
  movdqa128(k_dsbo[1], xmm0);       /* 0 : sbot */
  pshufb128(xmm3, xmm0);            /* 0 = sb1t */
  pxor128(xmm4, xmm0);              /* 0 = A */
  pshufb128(k_sr[mc_pos], xmm0);

  return xmm0;
}

/***********************************************************************
 * 8-way bitsliced AES constant data
 ***********************************************************************/

static const __m128i be_mask =
  M128I_BYTE(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);

static const __m128i shiftrow_shuf =
  M128I_BYTE(0x00, 0x05, 0x0a, 0x0f, 0x04, 0x09, 0x0e, 0x03,
	     0x08, 0x0d, 0x02, 0x07, 0x0c, 0x01, 0x06, 0x0b);

static const __m128i shiftrow_inv_shuf =
  M128I_BYTE(0x00, 0x0d, 0x0a, 0x07, 0x04, 0x01, 0x0e, 0x0b,
	     0x08, 0x05, 0x02, 0x0f, 0x0c, 0x09, 0x06, 0x03);

static const __m128i ror_byte_1_shuf =
  M128I_BYTE(0x01, 0x02, 0x03, 0x00, 0x05, 0x06, 0x07, 0x04,
	     0x09, 0x0a, 0x0b, 0x08, 0x0d, 0x0e, 0x0f, 0x0c);

static const __m128i ror_byte_2_shuf =
  M128I_BYTE(0x02, 0x03, 0x00, 0x01, 0x06, 0x07, 0x04, 0x05,
	     0x0a, 0x0b, 0x08, 0x09, 0x0e, 0x0f, 0x0c, 0x0d);

static const __m128i affinetransform_const =
  M128I_BYTE(0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63,
	     0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63);

static const __m128i bs0_const =
	M128I_U64(0x5555555555555555, 0x5555555555555555);

static const __m128i bs1_const =
	M128I_U64(0x3333333333333333, 0x3333333333333333);

#define bs2_const k_s0F

/***********************************************************************
 * 8-way bitsliced AES functions & macros
 ***********************************************************************/

/*
 * Based on article "Faster and Timing-Attach Resistant AES-GCM" by
 * Emilia Käsper and implementation by Peter Schwabe, available at
 * http://cryptojedi.org/crypto/index.shtml#aesbs
 *
 * Original source header:
 * # Author: Peter Schwabe, ported from an assembly implementation by Emilia \
 * Käsper
 * # Date: 2009-03-19
 * # Public domain
 */

/*
 * input bitslicing/output debitslicing
 */
#define swapmove(a, b, n, m, t) \
	movdqa128(b, t); \
	psrld128(n, t); \
	pxor128(a, t); \
	pand128(m, t); \
	pxor128(t, a); \
	pslld128(n, t); \
	pxor128(t, b)

#define bitslice(x0, x1, x2, x3, x4, x5, x6, x7, t0, t1) \
	movdqa128(bs0_const, t0); \
	swapmove(x7, x6, 1, t0, t1); \
	swapmove(x5, x4, 1, t0, t1); \
	swapmove(x3, x2, 1, t0, t1); \
	swapmove(x1, x0, 1, t0, t1); \
	\
	movdqa128(bs1_const, t0); \
	swapmove(x7, x5, 2, t0, t1); \
	swapmove(x6, x4, 2, t0, t1); \
	swapmove(x3, x1, 2, t0, t1); \
	swapmove(x2, x0, 2, t0, t1); \
	\
	movdqa128(bs2_const, t0); \
	swapmove(x7, x3, 4, t0, t1); \
	swapmove(x6, x2, 4, t0, t1); \
	swapmove(x5, x1, 4, t0, t1); \
	swapmove(x4, x0, 4, t0, t1)

/*
 * addroundkey
 */

#define addroundkey(x0, x1, x2, x3, x4, x5, x6, x7, bs_key) \
	pxor128(bs_key[0], x0); \
	pxor128(bs_key[1], x1); \
	pxor128(bs_key[2], x2); \
	pxor128(bs_key[3], x3); \
	pxor128(bs_key[4], x4); \
	pxor128(bs_key[5], x5); \
	pxor128(bs_key[6], x6); \
	pxor128(bs_key[7], x7)

/*
 * shiftrow / shiftrow_inv
 */
#define pshufb_state(x0, x1, x2, x3, x4, x5, x6, x7, t0) \
	pshufb128(t0, x0); \
	pshufb128(t0, x1); \
	pshufb128(t0, x2); \
	pshufb128(t0, x3); \
	pshufb128(t0, x4); \
	pshufb128(t0, x5); \
	pshufb128(t0, x6); \
	pshufb128(t0, x7)

#define shiftrow(x0, x1, x2, x3, x4, x5, x6, x7, t0) \
	movdqa128(shiftrow_shuf, t0); \
	pshufb_state(x0, x1, x2, x3, x4, x5, x6, x7, t0)

#define shiftrow_inv(x0, x1, x2, x3, x4, x5, x6, x7, t0) \
	movdqa128(shiftrow_inv_shuf, t0); \
	pshufb_state(x0, x1, x2, x3, x4, x5, x6, x7, t0)

/*
 * mixcolumns
 */
#define mixcolumns(x0, x1, x2, x3, x4, x5, x6, x7, \
		   t0, t1, t2, t3, t4, t5, t6, t7) \
	movdqa128(ror_byte_1_shuf, t6); \
	movdqa128(ror_byte_2_shuf, t7); \
	\
	vpshufb128(t6, x0, t0); \
	pxor128(t0, x0); \
	\
	vpshufb128(t6, x1, t1); \
	pxor128(t1, x1); \
	\
	vpshufb128(t6, x2, t2); \
	pxor128(t2, x2); \
	\
	vpshufb128(t6, x3, t3); \
	pxor128(t3, x3); \
	\
	pxor128(x0, t1); \
	pshufb128(t7, x0); \
	\
	pxor128(x1, t2); \
	pshufb128(t7, x1); \
	\
	pxor128(x2, t3); \
	pshufb128(t7, x2); \
	pxor128(t2, x2); \
	\
	vpshufb128(t6, x7, t2); \
	pxor128(t2, x7); \
	\
	vpshufb128(t6, x4, t4); \
	pxor128(t4, x4); \
	\
	vpshufb128(t6, x5, t5); \
	pxor128(t5, x5); \
	\
	vpshufb128(t6, x6, t6); \
	pxor128(t6, x6); \
	\
	pxor128(x3, t4); \
	pshufb128(t7, x3); \
	\
	pxor128(x4, t5); \
	pshufb128(t7, x4); \
	\
	pxor128(x5, t6); \
	pshufb128(t7, x5); \
	pxor128(t5, x5); \
	\
	pxor128(x6, t2); \
	pshufb128(t7, x6); \
	pxor128(t6, x6); \
	\
	pxor128(x7, t0); \
	pxor128(t0, x0); \
	\
	pxor128(x7, t1); \
	pxor128(t1, x1); \
	\
	pxor128(x7, t3); \
	pxor128(t3, x3); \
	\
	pxor128(x7, t4); \
	pxor128(t4, x4); \
	\
	pshufb128(t7, x7); \
	pxor128(t2, x7)

/*
 * mixcolumns_inv
 *
 * InvMixColumns optimization from "The Design of Rijndael: AES - The Advanced
 * Encryption Standard", 4.1.3.
 *
 * mix-columns: c(x)
 * inv-mix-columns: d(x)
 *
 * d(x) = {4*x² + 5} * c(x)
 */
#define mixcolumns_inv(x0, x1, x2, x3, x4, x5, x6, x7, \
		       t0, t1, t2, t3, t4, t5, t6, t7) \
	movdqa128(ror_byte_2_shuf, t7); \
	\
	vpshufb128(t7, x0, t0); \
	pxor128(x0, t0); \
	\
	vpshufb128(t7, x1, t1); \
	pxor128(x1, t1); \
	\
	vpshufb128(t7, x2, t2); \
	pxor128(x2, t2); \
	\
	vpshufb128(t7, x3, t3); \
	pxor128(x3, t3); \
	\
	vpshufb128(t7, x4, t4); \
	pxor128(x4, t4); \
	\
	vpshufb128(t7, x5, t5); \
	pxor128(x5, t5); \
	\
	vpshufb128(t7, x6, t6); \
	pxor128(x6, t6); \
	\
	vpshufb128(t7, x7, t7); \
	pxor128(x7, t7); \
	\
	pxor128(t6, x0); \
	\
	pxor128(t6, x1); \
	pxor128(t7, x1); \
	\
	pxor128(t0, x2); \
	pxor128(t7, x2); \
	\
	pxor128(t1, x3); \
	pxor128(t6, x3); \
	\
	pxor128(t2, x4); \
	pxor128(t6, x4); \
	pxor128(t7, x4); \
	\
	pxor128(t3, x5); \
	pxor128(t7, x5); \
	\
	pxor128(t4, x6); \
	\
	pxor128(t5, x7); \
	\
	mixcolumns(x0, x1, x2, x3, x4, x5, x6, x7, \
		   t0, t1, t2, t3, t4, t5, t6, t7)

/*
 * subbytes, based on Käsper's paper
 */

#define subbytes(b0, b1, b2, b3, b4, b5, b6, b7, \
		 t0, t1, t2, t3, s0, s1, s2, s3) \
	InBasisChange(b0, b1, b2, b3, b4, b5, b6, b7, t0); \
	Inv_GF256(b6, t0, b0, b3, b7, b1, b4, b2, b5, t1, t2, t3, s0, s1, s2, s3); \
	OutBasisChange(b7, b1, b4, b2, b6, t0, b0, b3, b5, t1, t2, t3, s0, s1, s2, s3)

#define OutBasisChange(b7, b1, b4, b2, b6, b5, b0, b3, \
		       t0, t1, t2, t3, t4, t5, t6, t7) \
	vpxor128(b7, b0, t0); \
	vpxor128(b1, b6, t1); \
	vpxor128(b4, t0, t2); \
	vpxor128(b6, b0, t4); \
	vpxor128(b0, t1, b0); \
	\
	vpxor128(b5, t1, b1); \
	vpxor128(b5, b2, b7); \
	vpxor128(b2, b3, b6); \
	vpxor128(t2, b7, b2); \
	vpxor128(b3, b7, b4); \
	\
	vpxor128(t4, b4, b3)

#define InBasisChange(b0, b1, b2, b3, b4, b5, b6, b7, t5) \
	vpxor128(b6, b5, b5); \
	vpxor128(b1, b2, b2); \
	vpxor128(b0, b5, t5); \
	vpxor128(b2, b6, b6); \
	vpxor128(b0, b3, b3); \
	\
	vpxor128(b3, b6, b6); \
	vpxor128(b7, b3, b3); \
	vpxor128(t5, b7, b7); \
	vpxor128(b4, b3, b3); \
	vpxor128(t5, b4, b4); \
	\
	vpxor128(b1, b3, b3); \
	vpxor128(b7, b2, b2); \
	vpxor128(t5, b1, b1)

#define Mul_GF4_N(x0, x1, y0, y1, t0) \
	vpxor128(y0, y1, t0); \
	vpand128(x0, t0, t0); \
	vpxor128(x1, x0, x0); \
	vpand128(y1, x0, x0); \
	vpand128(y0, x1, x1); \
	vpxor128(x0, x1, x1); \
	vpxor128(t0, x0, x0)

#define Mul_GF4(x0, x1, i0, i1, y0, y1, t0) \
	vpxor128(y0, y1, t0); \
	vpand128(i0, t0, t0); \
	vpxor128(i0, i1, x0); \
	vpand128(y1, x0, x0); \
	vpand128(i1, y0, x1); \
	vpxor128(x1, x0, x0); \
	vpxor128(t0, x1, x1)

#define Mul_GF16_2(x0, x1, x2, x3, x4, x5, x6, x7, \
		   y0, y1, y2, y3, t0, t1, t2, t3) \
	Mul_GF4(t0, t1, x0, x1, y0, y1, t2);\
	vpxor128(x2, x0, x0); \
	vpxor128(x3, x1, x1); \
	vpxor128(y2, y0, y0); \
	vpxor128(y3, y1, y1); \
	Mul_GF4_N(x0, x1, y0, y1, t3); \
	Mul_GF4(x2, x3, x2, x3, y2, y3, t2); \
	vpxor128(x0, x2, x2); \
	vpxor128(t0, x0, x0); \
	vpxor128(x1, x3, x3); \
	vpxor128(t1, x1, x1); \
	vpxor128(x4, x6, t0); \
	vpxor128(x5, x7, t1); \
	Mul_GF4_N(t0, t1, y0, y1, t3); \
	Mul_GF4(x6, x7, x6, x7, y2, y3, t2); \
	vpxor128(y2, y0, y0); \
	vpxor128(y3, y1, y1); \
	Mul_GF4(x4, x5, x4, x5, y0, y1, t3); \
	vpxor128(t0, x4, x4); \
	vpxor128(t0, x6, x6); \
	vpxor128(t1, x5, x5); \
	vpxor128(t1, x7, x7)

#define Inv_GF256(x0,  x1, x2, x3, x4, x5, x6, x7, \
		  t0, t1, t2, t3, s0, s1, s2, s3) \
	vpxor128(x4, x6, t3); \
	vpxor128(x5, x7, t2); \
	vpxor128(x1, x3, t1); \
	vpxor128(x7, x6, s1); \
	vpxor128(x0, x2, s0); \
	\
	vpxor128(t3, t2, s3); \
	vpand128(t2, t1, t0); \
	vpor128(t1, t2, t2); \
	vpand128(t3, s0, s2); \
	vpor128(s0, t3, t3); \
	vpxor128(t1, s0, s0); \
	vpand128(s0, s3, s3); \
	vpxor128(x3, x2, s0); \
	vpand128(s0, s1, s1); \
	vpxor128(s1, t3, t3); \
	vpxor128(s1, t2, t2); \
	vpxor128(x4, x5, s1); \
	vpxor128(x1, x0, s0); \
	vpor128(s1, s0, t1); \
	vpand128(s0, s1, s1); \
	vpxor128(s1, t0, t0); \
	vpxor128(s3, t3, t3); \
	vpxor128(s2, t2, t2); \
	vpxor128(s3, t1, t1); \
	vpxor128(s2, t0, t0); \
	vpxor128(s2, t1, t1); \
	vpand128(x7, x3, s0); \
	vpand128(x6, x2, s1); \
	vpand128(x5, x1, s2); \
	vpor128(x4, x0, s3); \
	vpxor128(s0, t3, t3); \
	vpxor128(s1, t2, t2); \
	vpxor128(s2, t1, t1); \
	vpxor128(s3, t0, t0); \
	\
	vpxor128(t3, t2, s0); \
	vpand128(t1, t3, t3); \
	vpxor128(t0, t3, s2); \
	vpand128(s0, s2, s3); \
	vpxor128(t2, s3, s3); \
	vpxor128(t1, t0, s1); \
	vpxor128(t2, t3, t3); \
	vpand128(t3, s1, s1); \
	vpxor128(t0, s1, s1); \
	vpxor128(s1, t1, t1); \
	vpxor128(s2, s1, t2); \
	vpand128(t0, t2, t2); \
	vpxor128(t2, t1, t1); \
	vpxor128(t2, s2, s2); \
	vpand128(s3, s2, s2); \
	vpxor128(s0, s2, s2); \
	\
	Mul_GF16_2(x0, x1, x2, x3, x4, x5, x6, x7, \
		   s3, s2, s1, t1, s0, t0, t2, t3)

static ASM_FUNC_ATTR_INLINE void
keysched_bitslice(__m128i bs_keysched[15][8], const byte *sched_keys,
		  unsigned int nrounds)
{
  __m128i xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9;
  unsigned int i = 0;

  movdqu128_memld(sched_keys, xmm0);
  pxor128(affinetransform_const, xmm0);
  sched_keys += 16;

  while (1)
    {
      movdqa128(xmm0, xmm1);
      movdqa128(xmm0, xmm2);
      movdqa128(xmm0, xmm3);
      movdqa128(xmm0, xmm4);
      movdqa128(xmm0, xmm5);
      movdqa128(xmm0, xmm6);
      movdqa128(xmm0, xmm7);

      bitslice(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9);

      movdqa128(xmm0, bs_keysched[i][0]);
      movdqa128(xmm1, bs_keysched[i][1]);
      movdqa128(xmm2, bs_keysched[i][2]);
      movdqa128(xmm3, bs_keysched[i][3]);
      movdqa128(xmm4, bs_keysched[i][4]);
      movdqa128(xmm5, bs_keysched[i][5]);
      movdqa128(xmm6, bs_keysched[i][6]);
      movdqa128(xmm7, bs_keysched[i][7]);
      i++;

      if (i >= nrounds + 1)
	break;

      movdqu128_memld(sched_keys, xmm0);
      sched_keys += 16;
    }

  asm volatile (""::"r"(bs_keysched):"memory","cc");
}

static ASM_FUNC_ATTR_INLINE void
keysched_bitslice_clear(__m128i bs_keysched[15][8], unsigned int nrounds)
{
  __m128i xmm0 = { 0 };
  unsigned int i;

  for (i = 0; i < nrounds + 1; i++)
    {
      movdqa128(xmm0, bs_keysched[i][0]);
      movdqa128(xmm0, bs_keysched[i][1]);
      movdqa128(xmm0, bs_keysched[i][2]);
      movdqa128(xmm0, bs_keysched[i][3]);
      movdqa128(xmm0, bs_keysched[i][4]);
      movdqa128(xmm0, bs_keysched[i][5]);
      movdqa128(xmm0, bs_keysched[i][6]);
      movdqa128(xmm0, bs_keysched[i][7]);
    }

  asm volatile (""::"r"(bs_keysched):"memory","cc");
}

static ASM_FUNC_ATTR_INLINE void
aes_bitsliced_enc_blk8(__m128i blocks[8], __m128i bs_keysched[15][8],
		       unsigned int nrounds)
{
  __m128i xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9;
  __m128i xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  unsigned int i;
  unsigned int j;

  movdqa128(blocks[0], xmm0);
  movdqa128(blocks[1], xmm1);
  movdqa128(blocks[2], xmm2);
  movdqa128(blocks[3], xmm3);
  movdqa128(blocks[4], xmm4);
  movdqa128(blocks[5], xmm5);
  movdqa128(blocks[6], xmm6);
  movdqa128(blocks[7], xmm7);

  bitslice(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9);

  for (i = nrounds - 1, j = 0; i > 0; i--, j++)
    {
      addroundkey(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
		  bs_keysched[j]);

      shiftrow(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8);

      subbytes(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
		 xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      mixcolumns(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
		 xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);
    }

  addroundkey(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
	      bs_keysched[j]);
  j++;

  shiftrow(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8);

  subbytes(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
	   xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  addroundkey(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
	      bs_keysched[j]);

  bitslice(xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9);

  movdqa128(xmm0, blocks[0]);
  movdqa128(xmm1, blocks[1]);
  movdqa128(xmm2, blocks[2]);
  movdqa128(xmm3, blocks[3]);
  movdqa128(xmm4, blocks[4]);
  movdqa128(xmm5, blocks[5]);
  movdqa128(xmm6, blocks[6]);
  movdqa128(xmm7, blocks[7]);
}

/**********************************************************************
  libgcrypt AES crypto functions
 **********************************************************************/

ASM_FUNC_ATTR_NOINLINE unsigned int
FUNC_ENCRYPT (const RIJNDAEL_context *ctx, unsigned char *dst,
              const unsigned char *src)
{
  __m128i xmm0, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  movdqu128_memld(src, xmm0);

  xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], ctx->rounds,
			  xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  movdqu128_memst(xmm0, dst);

  clear_vec_regs();

  return 0;
}

ASM_FUNC_ATTR_NOINLINE unsigned int
FUNC_DECRYPT (const RIJNDAEL_context *ctx, unsigned char *dst,
              const unsigned char *src)
{
  __m128i xmm0, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8;

  vp_dec_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8);

  movdqu128_memld(src, xmm0);

  xmm0 = aes_decrypt_core(xmm0, ctx->keyschdec[0][0], ctx->rounds,
			  xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8);

  movdqu128_memst(xmm0, dst);

  clear_vec_regs();

  return 0;
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_CFB_ENC (RIJNDAEL_context *ctx, unsigned char *iv,
	      unsigned char *outbuf, const unsigned char *inbuf,
	      size_t nblocks)
{
  __m128i xmm0, xmm1, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  unsigned int rounds = ctx->rounds;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  movdqu128_memld(iv, xmm0);

  for (; nblocks; nblocks--)
    {
      xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      movdqu128_memld(inbuf, xmm1);
      pxor128(xmm1, xmm0);
      movdqu128_memst(xmm0, outbuf);

      outbuf += BLOCKSIZE;
      inbuf  += BLOCKSIZE;
    }

  movdqu128_memst(xmm0, iv);

  clear_vec_regs();
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_CBC_ENC (RIJNDAEL_context *ctx, unsigned char *iv,
	      unsigned char *outbuf, const unsigned char *inbuf,
	      size_t nblocks, int cbc_mac)
{
  __m128i xmm0, xmm7, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  unsigned int rounds = ctx->rounds;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  movdqu128_memld(iv, xmm7);

  for (; nblocks; nblocks--)
    {
      movdqu128_memld(inbuf, xmm0);
      pxor128(xmm7, xmm0);

      xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      movdqa128(xmm0, xmm7);
      movdqu128_memst(xmm0, outbuf);

      inbuf += BLOCKSIZE;
      if (!cbc_mac)
        outbuf += BLOCKSIZE;
    }

  movdqu128_memst(xmm7, iv);

  clear_vec_regs();
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_CTR_ENC (RIJNDAEL_context *ctx, unsigned char *ctr,
	      unsigned char *outbuf, const unsigned char *inbuf,
	      size_t nblocks)
{
  __m128i xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8;
  __m128i xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  unsigned int rounds = ctx->rounds;
  u64 ctrlow = buf_get_be64(ctr + 8);

  movdqu128_memld(ctr, xmm7); /* Preload CTR */
  movdqa128(be_mask, xmm6); /* Preload mask */

  if (nblocks >= 8)
    {
      __m128i bs_keys[15][8];
      __m128i blocks[8];

      keysched_bitslice(bs_keys, ctx->keyschenc[0][0], rounds);

      for (; nblocks >= 8 ; nblocks -= 8)
	{
	  unsigned int ctrlow_8bit_overflow = (ctrlow & 0xff) + 8;

	  if (ctrlow_8bit_overflow <= 0x100)
	    {
	      static const __m128i bigendian_add[8] =
		{
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7),
		  M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8)
		};

	      /* no 8-bit carry overflow */
	      movdqa128(xmm7, blocks[0]);
	      movdqa128(xmm7, blocks[1]);
	      movdqa128(xmm7, blocks[2]);
	      movdqa128(xmm7, blocks[3]);
	      movdqa128(xmm7, blocks[4]);
	      movdqa128(xmm7, blocks[5]);
	      movdqa128(xmm7, blocks[6]);
	      movdqa128(xmm7, blocks[7]);
	      paddb128(bigendian_add[0], blocks[1]);
	      paddb128(bigendian_add[1], blocks[2]);
	      paddb128(bigendian_add[2], blocks[3]);
	      paddb128(bigendian_add[3], blocks[4]);
	      paddb128(bigendian_add[4], blocks[5]);
	      paddb128(bigendian_add[5], blocks[6]);
	      paddb128(bigendian_add[6], blocks[7]);

	      if (ctrlow_8bit_overflow < 0x100)
		{
		  paddb128(bigendian_add[7], xmm7);
		}
	      else
		{
		  /* overflow happens at CTR+8 */
		  movdqu128_memst(xmm7, ctr);
		  cipher_block_add(ctr, 8, BLOCKSIZE);
		  ctrlow = buf_get_be64(ctr + 8);
		  movdqu128_memld(ctr, xmm7);
		}
	    }
	  else
	    {
	      movdqa128(xmm7, blocks[0]);

	      movdqu128_memst(xmm7, ctr);
	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[1]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[2]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[3]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[4]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[5]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[6]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      movdqu128_memld(ctr, blocks[7]);

	      cipher_block_add(ctr, 1, BLOCKSIZE);
	      ctrlow = buf_get_be64(ctr + 8);
	      movdqu128_memld(ctr, xmm7);
	    }

	  aes_bitsliced_enc_blk8(blocks, bs_keys, rounds);

	  movdqu128_memld(inbuf + 0 * 16, xmm0);
	  movdqu128_memld(inbuf + 1 * 16, xmm1);
	  movdqu128_memld(inbuf + 2 * 16, xmm2);
	  movdqu128_memld(inbuf + 3 * 16, xmm3);
	  movdqu128_memld(inbuf + 4 * 16, xmm4);
	  movdqu128_memld(inbuf + 5 * 16, xmm5);
	  movdqu128_memld(inbuf + 6 * 16, xmm6);
	  movdqu128_memld(inbuf + 7 * 16, xmm7);
	  pxor128(blocks[0], xmm0);
	  pxor128(blocks[1], xmm1);
	  pxor128(blocks[2], xmm2);
	  pxor128(blocks[3], xmm3);
	  pxor128(blocks[4], xmm4);
	  pxor128(blocks[5], xmm5);
	  pxor128(blocks[6], xmm6);
	  pxor128(blocks[7], xmm7);
	  movdqu128_memst(xmm0, outbuf + 0 * 16);
	  movdqu128_memst(xmm1, outbuf + 1 * 16);
	  movdqu128_memst(xmm2, outbuf + 2 * 16);
	  movdqu128_memst(xmm3, outbuf + 3 * 16);
	  movdqu128_memst(xmm4, outbuf + 4 * 16);
	  movdqu128_memst(xmm5, outbuf + 5 * 16);
	  movdqu128_memst(xmm6, outbuf + 6 * 16);
	  movdqu128_memst(xmm7, outbuf + 7 * 16);

	  inbuf  += 8 * 16;
	  outbuf += 8 * 16;
	  ctrlow += 8;
	}

      keysched_bitslice_clear(bs_keys, rounds);
    }

  if (nblocks > 0)
    {
      static const __m128i bigendian_add =
	M128I_BYTE(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
      movdqa128(bigendian_add, xmm8); /* Preload byte add */

      vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      for (; nblocks; nblocks--)
	{
	  movdqa128(xmm7, xmm0);

	  /* detect if 8-bit carry handling is needed */
	  if ((++ctrlow & 0xff) == 0)
	    {
	      pshufb128(xmm6, xmm7);

	      /* detect if 64-bit carry handling is needed */
	      if (ctrlow == 0)
		{
		  static const __m128i carry_add = M128I_U64(1, 1);
		  paddq128(carry_add, xmm7);
		}
	      else
		{
		  static const __m128i nocarry_add = M128I_U64(1, 0);
		  paddq128(nocarry_add, xmm7);
		}

	      pshufb128(xmm6, xmm7);
	    }
	  else
	    {
	      paddb128(xmm8, xmm7);
	    }

	  xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
				  xmm9, xmm10, xmm11, xmm12, xmm13, xmm14,
				  xmm15);

	  movdqu128_memld(inbuf, xmm1);
	  pxor128(xmm1, xmm0);
	  movdqu128_memst(xmm0, outbuf);

	  outbuf += BLOCKSIZE;
	  inbuf  += BLOCKSIZE;
	}
    }

  movdqu128_memst(xmm7, ctr);

  clear_vec_regs();
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_CFB_DEC (RIJNDAEL_context *ctx, unsigned char *iv,
	      unsigned char *outbuf, const unsigned char *inbuf,
	      size_t nblocks)
{
  __m128i xmm0, xmm6, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  unsigned int rounds = ctx->rounds;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  movdqu128_memld(iv, xmm0);

  for (; nblocks; nblocks--)
    {
      xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      movdqa128(xmm0, xmm6);
      movdqu128_memld(inbuf, xmm0);
      pxor128(xmm0, xmm6);
      movdqu128_memst(xmm6, outbuf);

      outbuf += BLOCKSIZE;
      inbuf  += BLOCKSIZE;
    }

  movdqu128_memst(xmm0, iv);

  clear_vec_regs();
}

ASM_FUNC_ATTR_NOINLINE void
FUNC_CBC_DEC (RIJNDAEL_context *ctx, unsigned char *iv,
	      unsigned char *outbuf, const unsigned char *inbuf,
	      size_t nblocks)
{
  __m128i xmm0, xmm6, xmm7;
  __m128i xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8;
  unsigned int rounds = ctx->rounds;

  if (!ctx->decryption_prepared)
    {
      FUNC_PREPARE_DEC (ctx);
      ctx->decryption_prepared = 1;
    }

  vp_dec_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8);

  movdqu128_memld(iv, xmm7);

  for (; nblocks; nblocks--)
    {
      movdqu128_memld(inbuf, xmm0);
      movdqa128(xmm0, xmm6);

      xmm0 = aes_decrypt_core(xmm0, ctx->keyschdec[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
			      xmm8);

      pxor128(xmm7, xmm0);
      movdqu128_memst(xmm0, outbuf);
      movdqa128(xmm6, xmm7);

      outbuf += BLOCKSIZE;
      inbuf  += BLOCKSIZE;
    }

  movdqu128_memst(xmm7, iv);

  clear_vec_regs();
}

static ASM_FUNC_ATTR_NOINLINE size_t
aes_simd128_ocb_enc (gcry_cipher_hd_t c, void *outbuf_arg,
		     const void *inbuf_arg, size_t nblocks)
{
  __m128i xmm0, xmm1, xmm6, xmm7;
  __m128i xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  RIJNDAEL_context *ctx = (void *)&c->context.c;
  unsigned char *outbuf = outbuf_arg;
  const unsigned char *inbuf = inbuf_arg;
  u64 n = c->u_mode.ocb.data_nblocks;
  unsigned int rounds = ctx->rounds;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  /* Preload Offset and Checksum */
  movdqu128_memld(c->u_iv.iv, xmm7);
  movdqu128_memld(c->u_ctr.ctr, xmm6);

  for (; nblocks; nblocks--)
    {
      const unsigned char *l;

      l = ocb_get_l(c, ++n);

      /* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
      /* Checksum_i = Checksum_{i-1} xor P_i  */
      /* C_i = Offset_i xor ENCIPHER(K, P_i xor Offset_i)  */
      movdqu128_memld(l, xmm1);
      movdqu128_memld(inbuf, xmm0);
      pxor128(xmm1, xmm7);
      pxor128(xmm0, xmm6);
      pxor128(xmm7, xmm0);

      xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      pxor128(xmm7, xmm0);
      movdqu128_memst(xmm0, outbuf);

      inbuf += BLOCKSIZE;
      outbuf += BLOCKSIZE;
    }

  c->u_mode.ocb.data_nblocks = n;
  movdqu128_memst(xmm7, c->u_iv.iv);
  movdqu128_memst(xmm6, c->u_ctr.ctr);

  clear_vec_regs();

  return 0;
}

static ASM_FUNC_ATTR_NOINLINE size_t
aes_simd128_ocb_dec (gcry_cipher_hd_t c, void *outbuf_arg,
		     const void *inbuf_arg, size_t nblocks)
{
  __m128i xmm0, xmm1, xmm6, xmm7;
  __m128i xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8;
  RIJNDAEL_context *ctx = (void *)&c->context.c;
  unsigned char *outbuf = outbuf_arg;
  const unsigned char *inbuf = inbuf_arg;
  u64 n = c->u_mode.ocb.data_nblocks;
  unsigned int rounds = ctx->rounds;

  if (!ctx->decryption_prepared)
    {
      FUNC_PREPARE_DEC (ctx);
      ctx->decryption_prepared = 1;
    }

  vp_dec_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15, xmm8);

  /* Preload Offset and Checksum */
  movdqu128_memld(c->u_iv.iv, xmm7);
  movdqu128_memld(c->u_ctr.ctr, xmm6);

  for (; nblocks; nblocks--)
    {
      const unsigned char *l;

      l = ocb_get_l(c, ++n);

      /* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
      /* P_i = Offset_i xor DECIPHER(K, C_i xor Offset_i)  */
      /* Checksum_i = Checksum_{i-1} xor P_i  */
      movdqu128_memld(l, xmm1);
      movdqu128_memld(inbuf, xmm0);
      pxor128(xmm1, xmm7);
      pxor128(xmm7, xmm0);

      xmm0 = aes_decrypt_core(xmm0, ctx->keyschdec[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
			      xmm8);

      pxor128(xmm7, xmm0);
      pxor128(xmm0, xmm6);
      movdqu128_memst(xmm0, outbuf);

      inbuf += BLOCKSIZE;
      outbuf += BLOCKSIZE;
    }

  c->u_mode.ocb.data_nblocks = n;
  movdqu128_memst(xmm7, c->u_iv.iv);
  movdqu128_memst(xmm6, c->u_ctr.ctr);

  clear_vec_regs();

  return 0;
}

ASM_FUNC_ATTR_NOINLINE size_t
FUNC_OCB_CRYPT(gcry_cipher_hd_t c, void *outbuf_arg,
	       const void *inbuf_arg, size_t nblocks, int encrypt)
{
  if (encrypt)
    return aes_simd128_ocb_enc(c, outbuf_arg, inbuf_arg, nblocks);
  else
    return aes_simd128_ocb_dec(c, outbuf_arg, inbuf_arg, nblocks);
}

ASM_FUNC_ATTR_NOINLINE size_t
FUNC_OCB_AUTH(gcry_cipher_hd_t c, const void *abuf_arg, size_t nblocks)
{
  __m128i xmm0, xmm1, xmm6, xmm7;
  __m128i xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;
  RIJNDAEL_context *ctx = (void *)&c->context.c;
  const unsigned char *abuf = abuf_arg;
  u64 n = c->u_mode.ocb.aad_nblocks;
  unsigned int rounds = ctx->rounds;

  vp_enc_preload(xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

  /* Preload Offset and Sum */
  movdqu128_memld(c->u_mode.ocb.aad_offset, xmm7);
  movdqu128_memld(c->u_mode.ocb.aad_sum, xmm6);

  for (; nblocks; nblocks--)
    {
      const unsigned char *l;

      l = ocb_get_l(c, ++n);

      /* Offset_i = Offset_{i-1} xor L_{ntz(i)} */
      /* Sum_i = Sum_{i-1} xor ENCIPHER(K, A_i xor Offset_i)  */
      movdqu128_memld(l, xmm1);
      movdqu128_memld(abuf, xmm0);
      pxor128(xmm1, xmm7);
      pxor128(xmm7, xmm0);

      xmm0 = aes_encrypt_core(xmm0, ctx->keyschenc[0][0], rounds,
			      xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15);

      pxor128(xmm0, xmm6);

      abuf += BLOCKSIZE;
    }

  c->u_mode.ocb.aad_nblocks = n;
  movdqu128_memst(xmm7, c->u_mode.ocb.aad_offset);
  movdqu128_memst(xmm6, c->u_mode.ocb.aad_sum);

  clear_vec_regs();

  return 0;
}
