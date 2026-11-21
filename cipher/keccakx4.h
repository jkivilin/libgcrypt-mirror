/* keccakx4.h - 4-way parallel Keccak hash functions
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

#ifndef GCRY_KECCAKX4_H
#define GCRY_KECCAKX4_H

#include "types.h"
#include "keccak.h"


/* Helper macro to force alignment to 32 bytes.  */
#ifdef HAVE_GCC_ATTRIBUTE_ALIGNED
# define KECCAKX4_ATTR_ALIGNED_32  __attribute__ ((aligned (32)))
#else
# define KECCAKX4_ATTR_ALIGNED_32
#endif


/* One lane of four interleaved Keccak states. */
typedef struct
{
  u64 data[4];
} KECCAKX4_LANE KECCAKX4_ATTR_ALIGNED_32;

typedef struct
{
  unsigned int (*absorb_once) (KECCAKX4_LANE *state, const byte *const in[4],
			       size_t inlen, unsigned int rate, byte suffix);
  unsigned int (*squeezeblocks) (KECCAKX4_LANE *state, byte *const out[4],
				 size_t nblocks, unsigned int rate);
} keccakx4_ops_t;

struct gcry_md_spec;

typedef struct
{
  union
  {
    struct
    {
      KECCAK_CONTEXT ctx[4];
      const struct gcry_md_spec *spec;
    } x1;
    struct
    {
      KECCAKX4_LANE state[25];
      const keccakx4_ops_t *ops;
      unsigned int suffix;
    } x4;
  } u;
  unsigned int rate;
  unsigned int use_x4:1;
} KECCAKX4_CONTEXT;


/* Usage: init, one absorb_once, any number of squeezeblocks, uninit.
 * Uninit is required as the state may hold secret material. */

void _gcry_shake128x4_init (KECCAKX4_CONTEXT *ctx);

void _gcry_shake256x4_init (KECCAKX4_CONTEXT *ctx);

void _gcry_keccakx4_uninit (KECCAKX4_CONTEXT *ctx);

void _gcry_keccakx4_absorb_once (KECCAKX4_CONTEXT *ctx,
				 const void *in0, const void *in1,
				 const void *in2, const void *in3,
				 size_t inlen);

/* Output buffers must hold NBLOCKS times rate bytes each. */
void _gcry_keccakx4_squeezeblocks (KECCAKX4_CONTEXT *ctx,
				   void *out0, void *out1,
				   void *out2, void *out3,
				   size_t nblocks);

#endif /*GCRY_KECCAKX4_H*/
