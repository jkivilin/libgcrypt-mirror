/* crc-riscv-zbb-zbc.c - RISC-V Zbb+Zbc accelerated CRC implementation
 * Copyright (C) 2025 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
 * License along with this program; if not, see <https://www.gnu.org/licenses/>.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "g10lib.h"

#include "bufhelp.h"


#if defined (__riscv) && \
    (__riscv_xlen == 64) && \
    defined(HAVE_GCC_INLINE_ASM_RISCV)


#define ALWAYS_INLINE inline __attribute__((always_inline))
#define NO_INLINE __attribute__((noinline))
#define NO_INSTRUMENT_FUNCTION __attribute__((no_instrument_function))

#define ASM_FUNC_ATTR          NO_INSTRUMENT_FUNCTION
#define ASM_FUNC_ATTR_INLINE   ASM_FUNC_ATTR ALWAYS_INLINE
#define ASM_FUNC_ATTR_NOINLINE ASM_FUNC_ATTR NO_INLINE


/* Constants structure for generic reflected/non-reflected CRC32 CLMUL
 * functions. */
struct crc32_consts_s
{
  /* my_p: { floor(x^64 / P(x)), P(x) } */
  u64 my_p[2];
};

/* CLMUL constants for CRC32 and CRC32RFC1510. */
static const struct crc32_consts_s crc32_consts =
{
  { /* my_p[2] = reverse_33bits ( { floor(x^64 / P(x)), P(x) } ) */
    U64_C(0x1f7011641), U64_C(0x1db710641)
  }
};

/* CLMUL constants for CRC24RFC2440 (polynomial multiplied with x⁸). */
static const struct crc32_consts_s crc24rfc2440_consts =
{
  { /* my_p[2] = { floor(x^64 / P(x)), P(x) } */
    U64_C(0x1f845fe24), U64_C(0x1864cfb00)
  }
};


static ASM_FUNC_ATTR_INLINE u64
clmul_low(u64 a, u64 b)
{
  u64 out;
  asm (".option push;\n\t"
       ".option arch, +zbc;\n\t"
       "clmul %0, %1, %2;\n\t"
       ".option pop;\n\t"
       : "=r" (out)
       : "r" (a), "r" (b));
  return out;
}

static ASM_FUNC_ATTR_INLINE u64
clmul_high(u64 a, u64 b)
{
  u64 out;
  asm (".option push;\n\t"
       ".option arch, +zbc;\n\t"
       "clmulh %0, %1, %2;\n\t"
       ".option pop;\n\t"
       : "=r" (out)
       : "r" (a), "r" (b));
  return out;
}

static ASM_FUNC_ATTR_INLINE u64
byteswap_u64(u64 x)
{
  asm (".option push;\n\t"
       ".option arch, +zbb;\n\t"
       "rev8 %0, %1;\n\t"
       ".option pop;\n\t"
       : "=r" (x)
       : "r" (x));
  return x;
}

static ASM_FUNC_ATTR_INLINE u64
and_u64(u64 a, u64 b)
{
  asm ("and %0, %1, %2;\n\t"
       : "=r" (a)
       : "r" (a), "r" (b));
  return a;
}

static ASM_FUNC_ATTR_INLINE u64
byteswap_u32(u64 x)
{
  return byteswap_u64(x) >> 32;
}

static ASM_FUNC_ATTR_INLINE u64
load_aligned_u32(const void *ptr)
{
  u64 out;
  asm ("lw %0, 0(%1)"
       : "=r" (out)
       : "r" (ptr)
       : "memory");
  return out;
}

static ASM_FUNC_ATTR_INLINE u64
load_unaligned_u32(const void *ptr)
{
  if (((uintptr_t)ptr & 3) == 0)
    {
      /* aligned load */
      return load_aligned_u32(ptr);
    }
  else
    {
      /* unaligned load */
      const bufhelp_u32_t *ptr_u32 = ptr;
      return ptr_u32[0].a;
    }
}

static ASM_FUNC_ATTR_INLINE u64
crc32r_reduction_4 (u64 data, u64 crc, const struct crc32_consts_s *consts)
{
  u64 step1, step2;

  step1 = clmul_low(data, consts->my_p[0]);
  step1 = and_u64(step1, 0xFFFFFFFFU);
  step2 = clmul_low(step1, consts->my_p[1]);

  return (step2 >> 32) ^ crc;
}

static ASM_FUNC_ATTR_INLINE void
do_crc32r (u32 *pcrc, const byte *inbuf, size_t inlen,
	   const struct crc32_consts_s *consts)
{
  u64 crc = *pcrc;
  u64 data;

  while (inlen >= 4)
    {
      data = load_unaligned_u32(inbuf);
      data ^= crc;

      inlen -= 4;
      inbuf += 4;

      crc = crc32r_reduction_4(data, 0, consts);
    }

  switch (inlen)
    {
    case 0:
      break;
    case 1:
      data = inbuf[0];
      data ^= crc;
      data <<= 24;
      crc >>= 8;
      crc = crc32r_reduction_4(data, crc, consts);
      break;
    case 2:
      data = (u32)inbuf[0] | ((u32)inbuf[1] << 8);
      data ^= crc;
      data <<= 16;
      crc >>= 16;
      crc = crc32r_reduction_4(data, crc, consts);
      break;
    case 3:
      data = (u32)inbuf[0] | ((u32)inbuf[1] << 8) | ((u32)inbuf[2] << 16);
      data ^= crc;
      data <<= 8;
      crc >>= 24;
      crc = crc32r_reduction_4(data, crc, consts);
      break;
    }

  *pcrc = crc;
}

void ASM_FUNC_ATTR
_gcry_crc32_riscv_zbb_zbc (u32 *pcrc, const byte *inbuf, size_t inlen)
{
  const struct crc32_consts_s *consts = &crc32_consts;

  if (!inlen)
    return;

  do_crc32r (pcrc, inbuf, inlen, consts);
}


static ASM_FUNC_ATTR_INLINE u64
crc32_reduction_4 (u64 data, u64 crc,
                   const struct crc32_consts_s *consts)
{
  u64 step1, step2;

  step1 = clmul_high((u64)data << 32, consts->my_p[0]);
  step2 = clmul_low(step1, consts->my_p[1]);

  return (byteswap_u64(step2) >> 32) ^ crc;
}

static ASM_FUNC_ATTR_INLINE void
do_crc32 (u32 *pcrc, const byte *inbuf, size_t inlen,
          const struct crc32_consts_s *consts)
{
  u64 crc = *pcrc;
  u64 data;

  while (inlen >= 4)
    {
      data = load_unaligned_u32(inbuf);
      data ^= crc;
      data = byteswap_u32(data);

      inlen -= 4;
      inbuf += 4;

      crc = crc32_reduction_4 (data, 0, consts);
    }

  switch (inlen)
    {
    case 0:
      break;
    case 1:
      data = inbuf[0];
      data ^= crc;
      data = data & 0xffU;
      crc = crc >> 8;
      crc = crc32_reduction_4 (data, crc, consts);
      break;
    case 2:
      data = (u32)inbuf[0] | ((u32)inbuf[1] << 8);
      data ^= crc;
      data = byteswap_u32(data << 16);
      crc = crc >> 16;
      crc = crc32_reduction_4 (data, crc, consts);
      break;
    case 3:
      data = (u32)inbuf[0] | ((u32)inbuf[1] << 8) | ((u32)inbuf[2] << 16);
      data ^= crc;
      data = byteswap_u32(data << 8);
      crc = crc >> 24;
      crc = crc32_reduction_4 (data, crc, consts);
      break;
    }

  *pcrc = crc;
}

void ASM_FUNC_ATTR
_gcry_crc24rfc2440_riscv_zbb_zbc (u32 *pcrc, const byte *inbuf, size_t inlen)
{
  const struct crc32_consts_s *consts = &crc24rfc2440_consts;

  if (!inlen)
    return;

  do_crc32 (pcrc, inbuf, inlen, consts);
}

#endif
