/* keccakx4-avx2-x86.c  -  AVX2 implementation of 4-way Keccak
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

/* Keccak-p[1600]x4 permutation is based on public-domain/CC0
 * KeccakP-1600-times4-SIMD256.c from XKCP, as included in pq-crystals
 * Kyber AVX2 implementation, with following notice:
 */
/*
Implementation by the Keccak, Keyak and Ketje Teams, namely, Guido Bertoni,
Joan Daemen, Michaël Peeters, Gilles Van Assche and Ronny Van Keer, hereby
denoted as "the implementer".

For more information, feedback or questions, please refer to our websites:
http://keccak.noekeon.org/
http://keyak.noekeon.org/
http://ketje.noekeon.org/

To the extent possible under law, the implementer has waived all copyright
and related or neighboring rights to the source code in this file.
http://creativecommons.org/publicdomain/zero/1.0/
*/

/* Two-round loop of the permutation is from public-domain/CC0
 * KeccakP-1600-unrolling.macros from XKCP, with following notice:
 */
/*
The eXtended Keccak Code Package (XKCP)
https://github.com/XKCP/XKCP

The Keccak-p permutations, designed by Guido Bertoni, Joan Daemen, Michaël Peeters and Gilles Van Assche.

Implementation by Gilles Van Assche and Ronny Van Keer, hereby denoted as "the implementer".

For more information, feedback or questions, please refer to the Keccak Team website:
https://keccak.team/

To the extent possible under law, the implementer has waived all copyright
and related or neighboring rights to the source code in this file.
http://creativecommons.org/publicdomain/zero/1.0/
*/

#include <config.h>

#if defined(__x86_64) || defined(__i386)
#if defined(HAVE_COMPATIBLE_CC_X86_AVX2_INTRINSICS) && \
    defined(USE_SHA3) && defined(ENABLE_AVX2_SUPPORT)

#include <immintrin.h>
#include <string.h>

#include "g10lib.h"
#include "types.h"
#include "bufhelp.h"
#include "keccakx4.h"

#define ALWAYS_INLINE inline __attribute__((always_inline))

/* Covers spilled state of keccakx4_permute.  */
#define BURN_DEPTH (64 * sizeof (V256))

typedef __m256i V256;

#define ANDnu256(a, b)          _mm256_andnot_si256(a, b)
#define CONST256(a)             _mm256_load_si256((const V256 *)&(a))
#define CONST256_64(a)          _mm256_set1_epi64x(a)
#define LOAD256(a)              _mm256_load_si256((const V256 *)&(a))
#define ROL64in256(d, a, o)     d = _mm256_or_si256(_mm256_slli_epi64(a, o), _mm256_srli_epi64(a, 64-(o)))
#define ROL64in256_8(d, a)      d = _mm256_shuffle_epi8(a, CONST256(rho8))
#define ROL64in256_56(d, a)     d = _mm256_shuffle_epi8(a, CONST256(rho56))
#define STORE256(a, b)          _mm256_store_si256((V256 *)&(a), b)
#define XOR256(a, b)            _mm256_xor_si256(a, b)
#define XOReq256(a, b)          a = _mm256_xor_si256(a, b)

static const u64 rho8[4] KECCAKX4_ATTR_ALIGNED_32 =
  {
    U64_C(0x0605040302010007), U64_C(0x0E0D0C0B0A09080F),
    U64_C(0x1615141312111017), U64_C(0x1E1D1C1B1A19181F)
  };
static const u64 rho56[4] KECCAKX4_ATTR_ALIGNED_32 =
  {
    U64_C(0x0007060504030201), U64_C(0x080F0E0D0C0B0A09),
    U64_C(0x1017161514131211), U64_C(0x181F1E1D1C1B1A19)
  };

#define declareABCDE \
    V256 Aba, Abe, Abi, Abo, Abu; \
    V256 Aga, Age, Agi, Ago, Agu; \
    V256 Aka, Ake, Aki, Ako, Aku; \
    V256 Ama, Ame, Ami, Amo, Amu; \
    V256 Asa, Ase, Asi, Aso, Asu; \
    V256 Bba, Bbe, Bbi, Bbo, Bbu; \
    V256 Bga, Bge, Bgi, Bgo, Bgu; \
    V256 Bka, Bke, Bki, Bko, Bku; \
    V256 Bma, Bme, Bmi, Bmo, Bmu; \
    V256 Bsa, Bse, Bsi, Bso, Bsu; \
    V256 Ca, Ce, Ci, Co, Cu; \
    V256 Ca1, Ce1, Ci1, Co1, Cu1; \
    V256 Da, De, Di, Do, Du; \
    V256 Eba, Ebe, Ebi, Ebo, Ebu; \
    V256 Ega, Ege, Egi, Ego, Egu; \
    V256 Eka, Eke, Eki, Eko, Eku; \
    V256 Ema, Eme, Emi, Emo, Emu; \
    V256 Esa, Ese, Esi, Eso, Esu; \

#define copyFromState(X, state) \
    X##ba = LOAD256(state[ 0]); \
    X##be = LOAD256(state[ 1]); \
    X##bi = LOAD256(state[ 2]); \
    X##bo = LOAD256(state[ 3]); \
    X##bu = LOAD256(state[ 4]); \
    X##ga = LOAD256(state[ 5]); \
    X##ge = LOAD256(state[ 6]); \
    X##gi = LOAD256(state[ 7]); \
    X##go = LOAD256(state[ 8]); \
    X##gu = LOAD256(state[ 9]); \
    X##ka = LOAD256(state[10]); \
    X##ke = LOAD256(state[11]); \
    X##ki = LOAD256(state[12]); \
    X##ko = LOAD256(state[13]); \
    X##ku = LOAD256(state[14]); \
    X##ma = LOAD256(state[15]); \
    X##me = LOAD256(state[16]); \
    X##mi = LOAD256(state[17]); \
    X##mo = LOAD256(state[18]); \
    X##mu = LOAD256(state[19]); \
    X##sa = LOAD256(state[20]); \
    X##se = LOAD256(state[21]); \
    X##si = LOAD256(state[22]); \
    X##so = LOAD256(state[23]); \
    X##su = LOAD256(state[24]); \

#define copyToState(state, X) \
    STORE256(state[ 0], X##ba); \
    STORE256(state[ 1], X##be); \
    STORE256(state[ 2], X##bi); \
    STORE256(state[ 3], X##bo); \
    STORE256(state[ 4], X##bu); \
    STORE256(state[ 5], X##ga); \
    STORE256(state[ 6], X##ge); \
    STORE256(state[ 7], X##gi); \
    STORE256(state[ 8], X##go); \
    STORE256(state[ 9], X##gu); \
    STORE256(state[10], X##ka); \
    STORE256(state[11], X##ke); \
    STORE256(state[12], X##ki); \
    STORE256(state[13], X##ko); \
    STORE256(state[14], X##ku); \
    STORE256(state[15], X##ma); \
    STORE256(state[16], X##me); \
    STORE256(state[17], X##mi); \
    STORE256(state[18], X##mo); \
    STORE256(state[19], X##mu); \
    STORE256(state[20], X##sa); \
    STORE256(state[21], X##se); \
    STORE256(state[22], X##si); \
    STORE256(state[23], X##so); \
    STORE256(state[24], X##su); \

#define prepareTheta \
    Ca = XOR256(Aba, XOR256(Aga, XOR256(Aka, XOR256(Ama, Asa)))); \
    Ce = XOR256(Abe, XOR256(Age, XOR256(Ake, XOR256(Ame, Ase)))); \
    Ci = XOR256(Abi, XOR256(Agi, XOR256(Aki, XOR256(Ami, Asi)))); \
    Co = XOR256(Abo, XOR256(Ago, XOR256(Ako, XOR256(Amo, Aso)))); \
    Cu = XOR256(Abu, XOR256(Agu, XOR256(Aku, XOR256(Amu, Asu)))); \

/* --- Theta Rho Pi Chi Iota Prepare-theta */
/* --- 64-bit lanes mapped to 64-bit words */
#define thetaRhoPiChiIotaPrepareTheta(i, A, E) \
    ROL64in256(Ce1, Ce, 1); \
    Da = XOR256(Cu, Ce1); \
    ROL64in256(Ci1, Ci, 1); \
    De = XOR256(Ca, Ci1); \
    ROL64in256(Co1, Co, 1); \
    Di = XOR256(Ce, Co1); \
    ROL64in256(Cu1, Cu, 1); \
    Do = XOR256(Ci, Cu1); \
    ROL64in256(Ca1, Ca, 1); \
    Du = XOR256(Co, Ca1); \
\
    XOReq256(A##ba, Da); \
    Bba = A##ba; \
    XOReq256(A##ge, De); \
    ROL64in256(Bbe, A##ge, 44); \
    XOReq256(A##ki, Di); \
    ROL64in256(Bbi, A##ki, 43); \
    E##ba = XOR256(Bba, ANDnu256(Bbe, Bbi)); \
    XOReq256(E##ba, CONST256_64(_gcry_keccak_round_consts_64bit[i])); \
    Ca = E##ba; \
    XOReq256(A##mo, Do); \
    ROL64in256(Bbo, A##mo, 21); \
    E##be = XOR256(Bbe, ANDnu256(Bbi, Bbo)); \
    Ce = E##be; \
    XOReq256(A##su, Du); \
    ROL64in256(Bbu, A##su, 14); \
    E##bi = XOR256(Bbi, ANDnu256(Bbo, Bbu)); \
    Ci = E##bi; \
    E##bo = XOR256(Bbo, ANDnu256(Bbu, Bba)); \
    Co = E##bo; \
    E##bu = XOR256(Bbu, ANDnu256(Bba, Bbe)); \
    Cu = E##bu; \
\
    XOReq256(A##bo, Do); \
    ROL64in256(Bga, A##bo, 28); \
    XOReq256(A##gu, Du); \
    ROL64in256(Bge, A##gu, 20); \
    XOReq256(A##ka, Da); \
    ROL64in256(Bgi, A##ka, 3); \
    E##ga = XOR256(Bga, ANDnu256(Bge, Bgi)); \
    XOReq256(Ca, E##ga); \
    XOReq256(A##me, De); \
    ROL64in256(Bgo, A##me, 45); \
    E##ge = XOR256(Bge, ANDnu256(Bgi, Bgo)); \
    XOReq256(Ce, E##ge); \
    XOReq256(A##si, Di); \
    ROL64in256(Bgu, A##si, 61); \
    E##gi = XOR256(Bgi, ANDnu256(Bgo, Bgu)); \
    XOReq256(Ci, E##gi); \
    E##go = XOR256(Bgo, ANDnu256(Bgu, Bga)); \
    XOReq256(Co, E##go); \
    E##gu = XOR256(Bgu, ANDnu256(Bga, Bge)); \
    XOReq256(Cu, E##gu); \
\
    XOReq256(A##be, De); \
    ROL64in256(Bka, A##be, 1); \
    XOReq256(A##gi, Di); \
    ROL64in256(Bke, A##gi, 6); \
    XOReq256(A##ko, Do); \
    ROL64in256(Bki, A##ko, 25); \
    E##ka = XOR256(Bka, ANDnu256(Bke, Bki)); \
    XOReq256(Ca, E##ka); \
    XOReq256(A##mu, Du); \
    ROL64in256_8(Bko, A##mu); \
    E##ke = XOR256(Bke, ANDnu256(Bki, Bko)); \
    XOReq256(Ce, E##ke); \
    XOReq256(A##sa, Da); \
    ROL64in256(Bku, A##sa, 18); \
    E##ki = XOR256(Bki, ANDnu256(Bko, Bku)); \
    XOReq256(Ci, E##ki); \
    E##ko = XOR256(Bko, ANDnu256(Bku, Bka)); \
    XOReq256(Co, E##ko); \
    E##ku = XOR256(Bku, ANDnu256(Bka, Bke)); \
    XOReq256(Cu, E##ku); \
\
    XOReq256(A##bu, Du); \
    ROL64in256(Bma, A##bu, 27); \
    XOReq256(A##ga, Da); \
    ROL64in256(Bme, A##ga, 36); \
    XOReq256(A##ke, De); \
    ROL64in256(Bmi, A##ke, 10); \
    E##ma = XOR256(Bma, ANDnu256(Bme, Bmi)); \
    XOReq256(Ca, E##ma); \
    XOReq256(A##mi, Di); \
    ROL64in256(Bmo, A##mi, 15); \
    E##me = XOR256(Bme, ANDnu256(Bmi, Bmo)); \
    XOReq256(Ce, E##me); \
    XOReq256(A##so, Do); \
    ROL64in256_56(Bmu, A##so); \
    E##mi = XOR256(Bmi, ANDnu256(Bmo, Bmu)); \
    XOReq256(Ci, E##mi); \
    E##mo = XOR256(Bmo, ANDnu256(Bmu, Bma)); \
    XOReq256(Co, E##mo); \
    E##mu = XOR256(Bmu, ANDnu256(Bma, Bme)); \
    XOReq256(Cu, E##mu); \
\
    XOReq256(A##bi, Di); \
    ROL64in256(Bsa, A##bi, 62); \
    XOReq256(A##go, Do); \
    ROL64in256(Bse, A##go, 55); \
    XOReq256(A##ku, Du); \
    ROL64in256(Bsi, A##ku, 39); \
    E##sa = XOR256(Bsa, ANDnu256(Bse, Bsi)); \
    XOReq256(Ca, E##sa); \
    XOReq256(A##ma, Da); \
    ROL64in256(Bso, A##ma, 41); \
    E##se = XOR256(Bse, ANDnu256(Bsi, Bso)); \
    XOReq256(Ce, E##se); \
    XOReq256(A##se, De); \
    ROL64in256(Bsu, A##se, 2); \
    E##si = XOR256(Bsi, ANDnu256(Bso, Bsu)); \
    XOReq256(Ci, E##si); \
    E##so = XOR256(Bso, ANDnu256(Bsu, Bsa)); \
    XOReq256(Co, E##so); \
    E##su = XOR256(Bsu, ANDnu256(Bsa, Bse)); \
    XOReq256(Cu, E##su); \
\

#define rounds24 \
    prepareTheta \
    for(i=0; i<24; i+=2) { \
        thetaRhoPiChiIotaPrepareTheta(i  , A, E) \
        thetaRhoPiChiIotaPrepareTheta(i+1, E, A) \
    } \


static ALWAYS_INLINE void
keccakx4_permute (V256 *state)
{
  declareABCDE
  unsigned int i;

  copyFromState(A, state)
  rounds24
  copyToState(state, A)
}


static ALWAYS_INLINE V256
load_lanes_x1 (const byte *const in[4], size_t pos)
{
  return _mm256_set_epi64x (buf_get_le64 (in[3] + pos),
			    buf_get_le64 (in[2] + pos),
			    buf_get_le64 (in[1] + pos),
			    buf_get_le64 (in[0] + pos));
}


static ALWAYS_INLINE void
xor_lanes_x4 (V256 *s, const byte *const in[4], size_t pos)
{
  V256 l0 = _mm256_loadu_si256 ((const void *)(in[0] + pos));
  V256 l1 = _mm256_loadu_si256 ((const void *)(in[1] + pos));
  V256 l2 = _mm256_loadu_si256 ((const void *)(in[2] + pos));
  V256 l3 = _mm256_loadu_si256 ((const void *)(in[3] + pos));
  V256 t0 = _mm256_permute2x128_si256 (l0, l2, 0x20);
  V256 t1 = _mm256_permute2x128_si256 (l1, l3, 0x20);
  V256 t2 = _mm256_permute2x128_si256 (l0, l2, 0x31);
  V256 t3 = _mm256_permute2x128_si256 (l1, l3, 0x31);

  s[0] = XOR256 (s[0], _mm256_unpacklo_epi64 (t0, t1));
  s[1] = XOR256 (s[1], _mm256_unpackhi_epi64 (t0, t1));
  s[2] = XOR256 (s[2], _mm256_unpacklo_epi64 (t2, t3));
  s[3] = XOR256 (s[3], _mm256_unpackhi_epi64 (t2, t3));
}


static ALWAYS_INLINE void
absorb_lanes (V256 *s, const byte *const in[4], size_t pos,
	      unsigned int nlanes)
{
  unsigned int i;

  for (i = 0; i + 4 <= nlanes; i += 4, pos += 32)
    xor_lanes_x4 (&s[i], in, pos);
  for (; i < nlanes; i++, pos += 8)
    s[i] = XOR256 (s[i], load_lanes_x1 (in, pos));
}


static ALWAYS_INLINE u64
load_last_lane (const byte *in, unsigned int len, byte suffix)
{
  u64 v = (u64)suffix << (8 * len);

  while (len--)
    v |= (u64)in[len] << (8 * len);

  return v;
}


static ALWAYS_INLINE void
store_lanes_x1 (byte *const out[4], size_t pos, V256 x)
{
  __m128i lo = _mm256_castsi256_si128 (x);
  __m128i hi = _mm256_extracti128_si256 (x, 1);

  _mm_storel_epi64 ((void *)(out[0] + pos), lo);
  _mm_storel_epi64 ((void *)(out[1] + pos), _mm_unpackhi_epi64 (lo, lo));
  _mm_storel_epi64 ((void *)(out[2] + pos), hi);
  _mm_storel_epi64 ((void *)(out[3] + pos), _mm_unpackhi_epi64 (hi, hi));
}


static ALWAYS_INLINE void
store_lanes_x4 (byte *const out[4], size_t pos, const V256 *s)
{
  V256 t0 = _mm256_unpacklo_epi64 (s[0], s[1]);
  V256 t1 = _mm256_unpackhi_epi64 (s[0], s[1]);
  V256 t2 = _mm256_unpacklo_epi64 (s[2], s[3]);
  V256 t3 = _mm256_unpackhi_epi64 (s[2], s[3]);

  _mm256_storeu_si256 ((void *)(out[0] + pos),
		       _mm256_permute2x128_si256 (t0, t2, 0x20));
  _mm256_storeu_si256 ((void *)(out[1] + pos),
		       _mm256_permute2x128_si256 (t1, t3, 0x20));
  _mm256_storeu_si256 ((void *)(out[2] + pos),
		       _mm256_permute2x128_si256 (t0, t2, 0x31));
  _mm256_storeu_si256 ((void *)(out[3] + pos),
		       _mm256_permute2x128_si256 (t1, t3, 0x31));
}


static ALWAYS_INLINE unsigned int
burn_depth (void)
{
  _mm256_zeroall ();
  return BURN_DEPTH;
}


unsigned int
_gcry_keccakx4_absorb_once_avx2 (KECCAKX4_LANE *state,
				 const byte *const in[4], size_t inlen,
				 unsigned int rate, byte suffix)
{
  V256 *s = (V256 *)state;
  unsigned int nlanes = rate / 8;
  size_t pos = 0;
  unsigned int i;

  while (inlen >= rate)
    {
      absorb_lanes (s, in, pos, nlanes);
      keccakx4_permute (s);
      pos += rate;
      inlen -= rate;
    }

  i = inlen / 8;
  absorb_lanes (s, in, pos, i);
  pos += i * 8;
  inlen -= i * 8;

  s[i] = XOR256 (s[i],
		 _mm256_set_epi64x (load_last_lane (in[3] + pos, inlen, suffix),
				    load_last_lane (in[2] + pos, inlen, suffix),
				    load_last_lane (in[1] + pos, inlen, suffix),
				    load_last_lane (in[0] + pos, inlen, suffix)));
  s[nlanes - 1] = XOR256 (s[nlanes - 1],
			  CONST256_64 (U64_C(0x8000000000000000)));

  return burn_depth ();
}


unsigned int
_gcry_keccakx4_squeezeblocks_avx2 (KECCAKX4_LANE *state,
				   byte *const out[4], size_t nblocks,
				   unsigned int rate)
{
  V256 *s = (V256 *)state;
  unsigned int nlanes = rate / 8;
  size_t pos = 0;
  unsigned int i;

  while (nblocks--)
    {
      keccakx4_permute (s);

      for (i = 0; i + 4 <= nlanes; i += 4, pos += 32)
	store_lanes_x4 (out, pos, &s[i]);
      for (; i < nlanes; i++, pos += 8)
	store_lanes_x1 (out, pos, s[i]);
    }

  return burn_depth ();
}

#endif /* HAVE_COMPATIBLE_CC_X86_AVX2_INTRINSICS && USE_SHA3 &&
	  ENABLE_AVX2_SUPPORT */
#endif /* __x86_64 || __i386 */
