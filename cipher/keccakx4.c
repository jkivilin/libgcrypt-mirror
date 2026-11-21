/* keccakx4.c - 4-way parallel Keccak hash functions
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


#include <config.h>
#include <string.h>
#include "g10lib.h"
#include "cipher.h"
#include "keccakx4.h"


/* USE_AVX2 indicates whether to compile with Intel AVX2 code. */
#undef USE_AVX2
#if (defined(__x86_64) || defined(__i386)) && \
    defined(HAVE_COMPATIBLE_CC_X86_AVX2_INTRINSICS) && \
    defined(ENABLE_AVX2_SUPPORT)
# define USE_AVX2 1
#endif

/* USE_AVX512 indicates whether to compile with Intel AVX512 code. */
#undef USE_AVX512
#if defined(__x86_64__) && defined(HAVE_GCC_INLINE_ASM_AVX512) && \
    (defined(HAVE_COMPATIBLE_GCC_AMD64_PLATFORM_AS) || \
     defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS))
# define USE_AVX512 1
#endif


/* x86-64 vector register assembly implementations use SystemV ABI, ABI
 * conversion needed on Win64 through function attribute. */
#undef ASM_FUNC_ABI
#if defined(USE_AVX512) && defined(HAVE_COMPATIBLE_GCC_WIN64_PLATFORM_AS)
# define ASM_FUNC_ABI __attribute__((sysv_abi))
#else
# define ASM_FUNC_ABI
#endif


#ifdef USE_AVX2
unsigned int _gcry_keccakx4_absorb_once_avx2 (KECCAKX4_LANE *state,
					      const byte *const in[4],
					      size_t inlen, unsigned int rate,
					      byte suffix);
unsigned int _gcry_keccakx4_squeezeblocks_avx2 (KECCAKX4_LANE *state,
						byte *const out[4],
						size_t nblocks,
						unsigned int rate);

static const keccakx4_ops_t keccakx4_avx2_ops =
  {
    _gcry_keccakx4_absorb_once_avx2,
    _gcry_keccakx4_squeezeblocks_avx2
  };
#endif /* USE_AVX2 */


#ifdef USE_AVX512
extern ASM_FUNC_ABI unsigned int
_gcry_keccakx4_absorb_once_avx512 (KECCAKX4_LANE *state,
				   const byte *const in[4], u64 inlen,
				   u64 rate, u64 suffix, const u64 *rconst);

extern ASM_FUNC_ABI unsigned int
_gcry_keccakx4_squeeze_blocks_avx512 (KECCAKX4_LANE *state,
				      byte *const out[4], u64 nblocks,
				      u64 rate, const u64 *rconst);

static unsigned int
keccakx4_absorb_once_avx512 (KECCAKX4_LANE *state, const byte *const in[4],
			     size_t inlen, unsigned int rate, byte suffix)
{
  return _gcry_keccakx4_absorb_once_avx512 (state, in, inlen, rate, suffix,
					    _gcry_keccak_round_consts_64bit);
}

static unsigned int
keccakx4_squeezeblocks_avx512 (KECCAKX4_LANE *state, byte *const out[4],
			       size_t nblocks, unsigned int rate)
{
  return _gcry_keccakx4_squeeze_blocks_avx512 (state, out, nblocks, rate,
					       _gcry_keccak_round_consts_64bit);
}

static const keccakx4_ops_t keccakx4_avx512_ops =
  {
    keccakx4_absorb_once_avx512,
    keccakx4_squeezeblocks_avx512
  };
#endif /* USE_AVX512 */


static void
keccakx4_init (KECCAKX4_CONTEXT *ctx, const gcry_md_spec_t *spec)
{
  const keccakx4_ops_t *ops = NULL;
  unsigned int hwf = _gcry_get_hw_features ();
  unsigned int suffix;
  unsigned int outlen;

  (void)hwf;

  suffix = _gcry_keccak_get_algo_params (spec->algo, &ctx->rate, &outlen);

#ifdef USE_AVX512
  if (!ops && (hwf & HWF_INTEL_AVX512))
    ops = &keccakx4_avx512_ops;
#endif
#ifdef USE_AVX2
  if (!ops && (hwf & HWF_INTEL_AVX2))
    ops = &keccakx4_avx2_ops;
#endif

  if (ops)
    {
      ctx->use_x4 = 1;
      ctx->u.x4.ops = ops;
      ctx->u.x4.suffix = suffix;
      memset (ctx->u.x4.state, 0, sizeof (ctx->u.x4.state));
      return;
    }

  ctx->use_x4 = 0;
  ctx->u.x1.spec = spec;
  spec->init (&ctx->u.x1.ctx[0], 0);
  ctx->u.x1.ctx[1] = ctx->u.x1.ctx[0];
  ctx->u.x1.ctx[2] = ctx->u.x1.ctx[0];
  ctx->u.x1.ctx[3] = ctx->u.x1.ctx[0];
}


void
_gcry_shake128x4_init (KECCAKX4_CONTEXT *ctx)
{
  keccakx4_init (ctx, &_gcry_digest_spec_shake128);
}


void
_gcry_shake256x4_init (KECCAKX4_CONTEXT *ctx)
{
  keccakx4_init (ctx, &_gcry_digest_spec_shake256);
}


void
_gcry_keccakx4_uninit (KECCAKX4_CONTEXT *ctx)
{
  wipememory (ctx, sizeof (*ctx));
}


void
_gcry_keccakx4_absorb_once (KECCAKX4_CONTEXT *ctx,
			    const void *in0, const void *in1,
			    const void *in2, const void *in3,
			    size_t inlen)
{
  const byte *in[4];
  unsigned int burn;
  int i;

  in[0] = in0;
  in[1] = in1;
  in[2] = in2;
  in[3] = in3;

  if (ctx->use_x4)
    {
      burn = ctx->u.x4.ops->absorb_once (ctx->u.x4.state, in, inlen,
					 ctx->rate, ctx->u.x4.suffix);
      if (burn)
	_gcry_burn_stack (burn);
      return;
    }

  for (i = 0; i < 4; i++)
    {
      ctx->u.x1.spec->write (&ctx->u.x1.ctx[i], in[i], inlen);
      ctx->u.x1.spec->final (&ctx->u.x1.ctx[i]);
    }
}


void
_gcry_keccakx4_squeezeblocks (KECCAKX4_CONTEXT *ctx,
			      void *out0, void *out1,
			      void *out2, void *out3,
			      size_t nblocks)
{
  byte *out[4];
  unsigned int burn;
  int i;

  out[0] = out0;
  out[1] = out1;
  out[2] = out2;
  out[3] = out3;

  if (ctx->use_x4)
    {
      burn = ctx->u.x4.ops->squeezeblocks (ctx->u.x4.state, out, nblocks,
					   ctx->rate);
      if (burn)
	_gcry_burn_stack (burn);
      return;
    }

  for (i = 0; i < 4; i++)
    ctx->u.x1.spec->extract (&ctx->u.x1.ctx[i], out[i], nblocks * ctx->rate);
}


#define SELFTEST_MAX_RATE (1344 / 8)
#define SELFTEST_MAX_INLEN (2 * SELFTEST_MAX_RATE + 9)
#define SELFTEST_NBLOCKS (1 + 3 + 1)
#define SELFTEST_MAX_OUTLEN (SELFTEST_NBLOCKS * SELFTEST_MAX_RATE)
#define SELFTEST_CANARY_LEN 16
#define SELFTEST_CANARY 0xa5
#define SELFTEST_IN_STRIDE (SELFTEST_MAX_INLEN + 4)
#define SELFTEST_OUT_STRIDE (SELFTEST_MAX_OUTLEN + SELFTEST_CANARY_LEN + 4)
#define SELFTEST_MEMLEN (4 * SELFTEST_IN_STRIDE + 4 * SELFTEST_OUT_STRIDE \
			 + SELFTEST_MAX_OUTLEN)

/* Compare 4-way output against single SHAKE for all input lengths up to
 * two blocks plus a partial lane, with distinct and differently aligned
 * buffers per lane. */
static gpg_err_code_t
selftest_one (const gcry_md_spec_t *spec,
	      void (*init_fn) (KECCAKX4_CONTEXT *ctx), byte *mem)
{
  KECCAKX4_CONTEXT ctx;
  gcry_buffer_t iov;
  byte *in[4];
  byte *out[4];
  byte *ref;
  unsigned int rate, outlen, inlen, maxinlen;
  unsigned int i, j;
  int lane;

  _gcry_keccak_get_algo_params (spec->algo, &rate, &outlen);
  maxinlen = 2 * rate + 9;
  outlen = SELFTEST_NBLOCKS * rate;
  gcry_assert (rate <= SELFTEST_MAX_RATE);

  for (lane = 0; lane < 4; lane++)
    {
      in[lane] = mem + lane * SELFTEST_IN_STRIDE + lane;
      out[lane] = mem + 4 * SELFTEST_IN_STRIDE + lane * SELFTEST_OUT_STRIDE
		  + lane;
    }
  ref = mem + 4 * SELFTEST_IN_STRIDE + 4 * SELFTEST_OUT_STRIDE;

  for (inlen = 0; inlen <= maxinlen; inlen++)
    {
      for (lane = 0; lane < 4; lane++)
	{
	  for (i = 0; i < inlen; i++)
	    in[lane][i] = (byte)(i * 13 + lane * 101 + inlen * 7 + 1);
	  memset (out[lane], SELFTEST_CANARY, outlen + SELFTEST_CANARY_LEN);
	}

      init_fn (&ctx);
      _gcry_keccakx4_absorb_once (&ctx, in[0], in[1], in[2], in[3], inlen);
      _gcry_keccakx4_squeezeblocks (&ctx, out[0], out[1], out[2], out[3], 1);
      _gcry_keccakx4_squeezeblocks (&ctx, out[0] + rate, out[1] + rate,
				    out[2] + rate, out[3] + rate, 3);
      _gcry_keccakx4_squeezeblocks (&ctx, out[0] + 4 * rate,
				    out[1] + 4 * rate, out[2] + 4 * rate,
				    out[3] + 4 * rate, 1);
      _gcry_keccakx4_uninit (&ctx);

      for (lane = 0; lane < 4; lane++)
	{
	  memset (&iov, 0, sizeof (iov));
	  iov.data = in[lane];
	  iov.len = inlen;
	  spec->hash_buffers (ref, outlen, &iov, 1);

	  if (memcmp (out[lane], ref, outlen))
	    {
	      log_error ("keccakx4 selftest: %s output mismatch,"
			 " inlen=%u lane=%d\n", spec->name, inlen, lane);
	      return GPG_ERR_SELFTEST_FAILED;
	    }

	  for (j = 0; j < SELFTEST_CANARY_LEN; j++)
	    if (out[lane][outlen + j] != SELFTEST_CANARY)
	      {
		log_error ("keccakx4 selftest: %s output overrun,"
			   " inlen=%u lane=%d\n", spec->name, inlen, lane);
		return GPG_ERR_SELFTEST_FAILED;
	      }
	}
    }

  return 0;
}


gpg_err_code_t
_gcry_keccakx4_selftest (void)
{
  gpg_err_code_t rc;
  byte *mem;

  mem = xtrymalloc (SELFTEST_MEMLEN);
  if (!mem)
    return gpg_err_code_from_syserror ();

  rc = selftest_one (&_gcry_digest_spec_shake128, _gcry_shake128x4_init, mem);
  if (!rc)
    rc = selftest_one (&_gcry_digest_spec_shake256, _gcry_shake256x4_init,
		       mem);

  xfree (mem);
  return rc;
}
