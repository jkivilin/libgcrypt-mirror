/* sm3.c - SM3 hash function
 * Copyright (C) 2017 Jia Zhang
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


/*  Test vectors:

    "abc"
    SM3: 66c7f0f4 62eeedd9 d1f2d46b dc10e4e2 4167c487 5cf2f7a2 297da02b 8f4ba8e0

    "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"
    SM3: debe9ff9 2275b8a1 38604889 c18e5a4d 6fdb70e5 387e5765 293dcba3 9c0c5732

    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    SM3: 639b6cc5 e64d9e37 a390b192 df4fa1ea 0720ab74 7ff692b9 f38c4e66 ad7b8c05

    "a" one million times
    SM3: c8aaf894 29554029 e231941a 2acc0ad6 1ff2a5ac d8fadd25 847a3a73 2b3b02c3

 */


#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "g10lib.h"
#include "bithelp.h"
#include "bufhelp.h"
#include "cipher.h"
#include "hash-common.h"


typedef struct {
  gcry_md_block_ctx_t bctx;
  u32  h0,h1,h2,h3,h4,h5,h6,h7;
} SM3_CONTEXT;


static unsigned int
transform (void *c, const unsigned char *data, size_t nblks);


static void
sm3_init (void *context, unsigned int flags)
{
  SM3_CONTEXT *hd = context;
  unsigned int features = _gcry_get_hw_features ();

  (void)flags;

  hd->h0 = 0x7380166f;
  hd->h1 = 0x4914b2b9;
  hd->h2 = 0x172442d7;
  hd->h3 = 0xda8a0600;
  hd->h4 = 0xa96f30bc;
  hd->h5 = 0x163138aa;
  hd->h6 = 0xe38dee4d;
  hd->h7 = 0xb0fb0e4e;

  hd->bctx.nblocks = 0;
  hd->bctx.nblocks_high = 0;
  hd->bctx.count = 0;
  hd->bctx.blocksize_shift = _gcry_ctz(64);
  hd->bctx.bwrite = transform;

  (void)features;
}

#if 0

/*
  Transform the message X which consists of 16 32-bit-words. See
  GM/T 004-2012 for details.  */
#define R(i,a,b,c,d,e,f,g,h,t,w1,w2) do                               \
          {                                                           \
            ss1 = rol ((rol ((a), 12) + (e) + (t)), 7);               \
            ss2 = ss1 ^ rol ((a), 12);                                \
            d += FF##i(a,b,c) + ss2 + ((w1) ^ (w2));                  \
            h += GG##i(e,f,g) + ss1 + (w1);                           \
            b = rol ((b), 9);                                         \
            f = rol ((f), 19);                                        \
            h = P0 ((h));                                             \
          } while (0)

#define R1(a,b,c,d,e,f,g,h,t,w1,w2) R(1,a,b,c,d,e,f,g,h,t,w1,w2)
#define R2(a,b,c,d,e,f,g,h,t,w1,w2) R(2,a,b,c,d,e,f,g,h,t,w1,w2)

#define FF1(x, y, z)  (x ^ y ^ z)

#define FF2(x, y, z)  ((x & y) | (x & z) | (y & z))

#define GG1(x, y, z)  (x ^ y ^ z)

#define GG2(x, y, z)  ((x & y) | ( ~x & z))

/* Message expansion */
#define P0(x) ((x) ^ rol ((x), 9) ^ rol ((x), 17))
#define P1(x) ((x) ^ rol ((x), 15) ^ rol ((x), 23))
#define I(i)  ( w[i] = buf_get_be32(data + i * 4) )
#define W1(i) ( w[i&0x0f] )
#define W2(i) ( w[i&0x0f] =   P1(w[i    &0x0f] \
                               ^ w[(i-9)&0x0f] \
                               ^ rol (w[(i-3)&0x0f], 15)) \
                            ^ rol (w[(i-13)&0x0f], 7) \
                            ^ w[(i-6)&0x0f] )

static unsigned int
transform_blk (void *ctx, const unsigned char *data)
{
  SM3_CONTEXT *hd = ctx;
  static const u32 K[64] = {
    0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb,
    0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
    0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce,
    0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
    0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53,
    0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
    0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4,
    0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
  };

  u32 a,b,c,d,e,f,g,h,ss1,ss2;
  u32 w[16];

  a = hd->h0;
  b = hd->h1;
  c = hd->h2;
  d = hd->h3;
  e = hd->h4;
  f = hd->h5;
  g = hd->h6;
  h = hd->h7;

  R1(a, b, c, d, e, f, g, h, K[0], I(0), I(4));
  R1(d, a, b, c, h, e, f, g, K[1], I(1), I(5));
  R1(c, d, a, b, g, h, e, f, K[2], I(2), I(6));
  R1(b, c, d, a, f, g, h, e, K[3], I(3), I(7));
  R1(a, b, c, d, e, f, g, h, K[4], W1(4), I(8));
  R1(d, a, b, c, h, e, f, g, K[5], W1(5), I(9));
  R1(c, d, a, b, g, h, e, f, K[6], W1(6), I(10));
  R1(b, c, d, a, f, g, h, e, K[7], W1(7), I(11));
  R1(a, b, c, d, e, f, g, h, K[8], W1(8), I(12));
  R1(d, a, b, c, h, e, f, g, K[9], W1(9), I(13));
  R1(c, d, a, b, g, h, e, f, K[10], W1(10), I(14));
  R1(b, c, d, a, f, g, h, e, K[11], W1(11), I(15));
  R1(a, b, c, d, e, f, g, h, K[12], W1(12), W2(16));
  R1(d, a, b, c, h, e, f, g, K[13], W1(13), W2(17));
  R1(c, d, a, b, g, h, e, f, K[14], W1(14), W2(18));
  R1(b, c, d, a, f, g, h, e, K[15], W1(15), W2(19));

  R2(a, b, c, d, e, f, g, h, K[16], W1(16), W2(20));
  R2(d, a, b, c, h, e, f, g, K[17], W1(17), W2(21));
  R2(c, d, a, b, g, h, e, f, K[18], W1(18), W2(22));
  R2(b, c, d, a, f, g, h, e, K[19], W1(19), W2(23));
  R2(a, b, c, d, e, f, g, h, K[20], W1(20), W2(24));
  R2(d, a, b, c, h, e, f, g, K[21], W1(21), W2(25));
  R2(c, d, a, b, g, h, e, f, K[22], W1(22), W2(26));
  R2(b, c, d, a, f, g, h, e, K[23], W1(23), W2(27));
  R2(a, b, c, d, e, f, g, h, K[24], W1(24), W2(28));
  R2(d, a, b, c, h, e, f, g, K[25], W1(25), W2(29));
  R2(c, d, a, b, g, h, e, f, K[26], W1(26), W2(30));
  R2(b, c, d, a, f, g, h, e, K[27], W1(27), W2(31));
  R2(a, b, c, d, e, f, g, h, K[28], W1(28), W2(32));
  R2(d, a, b, c, h, e, f, g, K[29], W1(29), W2(33));
  R2(c, d, a, b, g, h, e, f, K[30], W1(30), W2(34));
  R2(b, c, d, a, f, g, h, e, K[31], W1(31), W2(35));

  R2(a, b, c, d, e, f, g, h, K[32], W1(32), W2(36));
  R2(d, a, b, c, h, e, f, g, K[33], W1(33), W2(37));
  R2(c, d, a, b, g, h, e, f, K[34], W1(34), W2(38));
  R2(b, c, d, a, f, g, h, e, K[35], W1(35), W2(39));
  R2(a, b, c, d, e, f, g, h, K[36], W1(36), W2(40));
  R2(d, a, b, c, h, e, f, g, K[37], W1(37), W2(41));
  R2(c, d, a, b, g, h, e, f, K[38], W1(38), W2(42));
  R2(b, c, d, a, f, g, h, e, K[39], W1(39), W2(43));
  R2(a, b, c, d, e, f, g, h, K[40], W1(40), W2(44));
  R2(d, a, b, c, h, e, f, g, K[41], W1(41), W2(45));
  R2(c, d, a, b, g, h, e, f, K[42], W1(42), W2(46));
  R2(b, c, d, a, f, g, h, e, K[43], W1(43), W2(47));
  R2(a, b, c, d, e, f, g, h, K[44], W1(44), W2(48));
  R2(d, a, b, c, h, e, f, g, K[45], W1(45), W2(49));
  R2(c, d, a, b, g, h, e, f, K[46], W1(46), W2(50));
  R2(b, c, d, a, f, g, h, e, K[47], W1(47), W2(51));

  R2(a, b, c, d, e, f, g, h, K[48], W1(48), W2(52));
  R2(d, a, b, c, h, e, f, g, K[49], W1(49), W2(53));
  R2(c, d, a, b, g, h, e, f, K[50], W1(50), W2(54));
  R2(b, c, d, a, f, g, h, e, K[51], W1(51), W2(55));
  R2(a, b, c, d, e, f, g, h, K[52], W1(52), W2(56));
  R2(d, a, b, c, h, e, f, g, K[53], W1(53), W2(57));
  R2(c, d, a, b, g, h, e, f, K[54], W1(54), W2(58));
  R2(b, c, d, a, f, g, h, e, K[55], W1(55), W2(59));
  R2(a, b, c, d, e, f, g, h, K[56], W1(56), W2(60));
  R2(d, a, b, c, h, e, f, g, K[57], W1(57), W2(61));
  R2(c, d, a, b, g, h, e, f, K[58], W1(58), W2(62));
  R2(b, c, d, a, f, g, h, e, K[59], W1(59), W2(63));
  R2(a, b, c, d, e, f, g, h, K[60], W1(60), W2(64));
  R2(d, a, b, c, h, e, f, g, K[61], W1(61), W2(65));
  R2(c, d, a, b, g, h, e, f, K[62], W1(62), W2(66));
  R2(b, c, d, a, f, g, h, e, K[63], W1(63), W2(67));

  hd->h0 ^= a;
  hd->h1 ^= b;
  hd->h2 ^= c;
  hd->h3 ^= d;
  hd->h4 ^= e;
  hd->h5 ^= f;
  hd->h6 ^= g;
  hd->h7 ^= h;

  return /*burn_stack*/ 26*4+32;
}
#undef P0
#undef P1
#undef R
#undef R1
#undef R2

static unsigned int
transform (void *ctx, const unsigned char *data, size_t nblks)
{
  SM3_CONTEXT *hd = ctx;
  unsigned int burn;

  do
    {
      burn = transform_blk (hd, data);
      data += 64;
    }
  while (--nblks);

  return burn;
}

#else

static inline __attribute__((always_inline)) u32
rolx(u32 x, u32 n)
{
#if 1
  asm ("rorxl %2, %1, %0"
       : "=r" (x)
       : "rm0" (x), "Jr" (32 - ((n) & 31))
       : );
  return x;
#else
  return rol(x, n);
#endif
}

static inline __attribute__((always_inline)) u32
andn(u32 x, u32 y)
{
#if 1
  asm ("andnl %2, %1, %0"
       : "=r" (x)
       : "r0" (x), "rm" (y));
  return x;
#else
  return ~x & y;
#endif
}

/*
  Transform the message X which consists of 16 32-bit-words. See
  GM/T 004-2012 for details.  */
#define R(i,a,b,c,d,e,f,g,h,t,w1,w1w2) do                             \
          {                                                           \
            u32 a12 = rolx ((a), 12);                                 \
            ss1 = rol ((a12 + (e) + (t)), 7);                         \
            h += ss1;                                                 \
            h += (w1);                                                \
            h += GG##i(e,f,g);                                        \
            ss2 = ss1 ^ a12;                                          \
            f = rolx ((f), 19);                                       \
            d += (w1w2);                                              \
            d += ss2;                                                 \
            d += FF##i(a,b,c);                                        \
            b = rolx ((b), 9);                                        \
            h = P0 ((h));                                             \
          } while (0)

#define R1(a,b,c,d,e,f,g,h,t,w1,w1w2) R(1,a,b,c,d,e,f,g,h,t,w1,w1w2)
#define R2(a,b,c,d,e,f,g,h,t,w1,w1w2) R(2,a,b,c,d,e,f,g,h,t,w1,w1w2)

#define FF1(x, y, z)  (x ^ y ^ z)

#define FF2(x, y, z)  ((x & y) | (x & z) | (y & z))
//#define FF2(x, y, z)  ((x & y) ^ (x & z) ^ (y & z))
//#define FF2(x, y, z) (((x ^ y) & z) | andn((x ^ y), x))

#define GG1(x, y, z)  (x ^ y ^ z)

#define GG2(x, y, z)  ((x & y) | andn(x, z))

/* Message expansion */
#define P0(x) ((x) ^ rolx ((x), 9) ^ rol ((x), 17))
#define P1(x) ((x) ^ rol ((x), 15) ^ rol ((x), 23))
#define I(i)  ( w[(i)&15] = buf_get_be32(data + (i) * 4) )
#define W1(i) ( w[(i)&15] )
#define W2(i) ( w[(i)&15] =   P1(w[((i)-16)&15] \
                               ^ w[((i)-9)&15] \
                               ^ rol (w[((i)-3)&15], 15)) \
                            ^ rol (w[((i)-13)&15], 7) \
                            ^ w[((i)-6)&15] )
#define tW1(i) ( t[(i)%3] )
#define tW2(i) ( t[(i)%3] =   P1(w[((i)-16)&15] \
                               ^ w[((i)-9)&15] \
                               ^ rol (w[((i)-3)&15], 15)) \
                            ^ rol (w[((i)-13)&15], 7) \
                            ^ w[((i)-6)&15] )
#define sW1(i) ( s[(i)%3] )

void print_xmm(const char *str, void *_asm, void *ccc)
{
  u32 *uccc = ccc;
  u32 *uasm = _asm;

  printf("%s: asm=%08x:%08x:%08x:%08x\n", str, uasm[3], uasm[2], uasm[1], uasm[0]);
  printf("%s: ccc=%08x:%08x:%08x:%08x",   str, uccc[3], uccc[2], uccc[1], uccc[0]);
  printf(" xor %08x:%08x:%08x:%08x\n",
         uasm[3] ^ uccc[3], uasm[2] ^ uccc[2],
         uasm[1] ^ uccc[1], uasm[0] ^ uccc[0]);
}

void print_xmm_x6(void *ccc, void *_asm)
{
  byte *pccc = ccc;
  byte *pasm = _asm;

  print_xmm("W0", pasm + 0 * 32, pccc + 0 * 32);
  print_xmm("W1", pasm + 1 * 32, pccc + 1 * 32);
  print_xmm("W2", pasm + 2 * 32, pccc + 2 * 32);
  print_xmm("W3", pasm + 3 * 32, pccc + 3 * 32);
  print_xmm("W4", pasm + 4 * 32, pccc + 4 * 32);
  print_xmm("W5", pasm + 5 * 32, pccc + 5 * 32);
}

extern unsigned int
_gcry_sm3_transform_amd64_avx2 (void *ctx, const unsigned char *data,
                                size_t nblks, u64 *dbg);

static unsigned int
transform (void *ctx, const unsigned char *data, size_t nblks)
{
  SM3_CONTEXT *hd = ctx;
  SM3_CONTEXT chd = *hd;
  static const u32 K[64] = {
    0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb,
    0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
    0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce,
    0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
    0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53,
    0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
    0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4,
    0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c,
    0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec,
    0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5
  };
  static const u32 be32mask[4] __attribute__((aligned(16))) = {
    0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f
  };
  u64 dbg[1000] = {0};

  register u32 a;
  register u32 b;
  register u32 c;
  register u32 d;
  register u32 e;
  register u32 f;
  register u32 g;
  register u32 h;
  register u32 ss1;
  register u32 ss2;
  u32 iw[3][2][8] __attribute__((aligned(32)));
  u32 xw[18][2][8] __attribute__((aligned(32)));
  unsigned int xwpos;
  u32 vw1[4] __attribute__((aligned(16)));
  u32 vw1w2[4] __attribute__((aligned(16)));

#if 0
  byte inbuf[64];
  for (a = 0; a < 64; a++) inbuf[a] = a;
  data = inbuf;
  nblks = 1;
#endif

  return _gcry_sm3_transform_amd64_avx2(&hd->h0, data, nblks, dbg);
  hd = &chd;

  asm volatile ("vbroadcasti128 %[be32mask], %%ymm15;\n\t"
                :
                : [be32mask] "m" (*be32mask)
                : "memory");

  while (nblks)
    {
      u32 ybuf[6][8];
      int o;

      if (nblks >= 2)
        {
          asm volatile ("vmovdqu 0*16(%[data]), %%ymm10;\n\t"
                        "vmovdqu 2*16(%[data]), %%ymm11;\n\t"
                        "vmovdqu 4*16(%[data]), %%ymm12;\n\t"
                        "vmovdqu 6*16(%[data]), %%ymm13;\n\t"
                        "vpshufb %%ymm15, %%ymm10, %%ymm10;\n\t"
                        "vpshufb %%ymm15, %%ymm11, %%ymm11;\n\t"
                        "vpshufb %%ymm15, %%ymm12, %%ymm12;\n\t"
                        "vpshufb %%ymm15, %%ymm13, %%ymm13;\n\t"
                        "vperm2i128 $0x20, %%ymm12, %%ymm10, %%ymm1;\n\t"
                        "vperm2i128 $0x31, %%ymm12, %%ymm10, %%ymm2;\n\t"
                        "vperm2i128 $0x20, %%ymm13, %%ymm11, %%ymm3;\n\t"
                        "vperm2i128 $0x31, %%ymm13, %%ymm11, %%ymm4;\n\t"
                        :
                        : [data] "r" (data),
                          [be32mask] "m" (*be32mask)
                        : "memory");
          data += 64 * 2;
        }
      else
        {
          asm volatile ("vmovdqu 0*16(%[data]), %%xmm1;\n\t" /* XMM1: w3, w2, w1, w0 */
                        "vmovdqu 1*16(%[data]), %%xmm2;\n\t" /* XMM2: w7, w6, w5, w4 */
                        "vmovdqu 2*16(%[data]), %%xmm3;\n\t" /* XMM3: w11, w10, w9, w8 */
                        "vmovdqu 3*16(%[data]), %%xmm4;\n\t" /* XMM4: w15, w14, w13, w12 */
                        "vpshufb %%xmm15, %%xmm1, %%xmm1;\n\t"
                        "vpshufb %%xmm15, %%xmm2, %%xmm2;\n\t"
                        "vpshufb %%xmm15, %%xmm3, %%xmm3;\n\t"
                        "vpshufb %%xmm15, %%xmm4, %%xmm4;\n\t"
                        :
                        : [data] "r" (data),
                          [be32mask] "m" (*be32mask)
                        : "memory");
          data += 64;
        }

      asm volatile ("vpxor %%ymm1, %%ymm2, %%ymm6;\n\t"
                    "vmovdqa %%ymm1, %[iw1];\n\t"
                    "vmovdqa %%ymm6, %[iw1w2];\n\t"
                    "vpxor %%ymm2, %%ymm3, %%ymm7;\n\t"
                    "vpxor %%ymm3, %%ymm4, %%ymm8;\n\t"
                    : [iw1] "=m" (*iw[0][0]),
                      [iw1w2] "=m" (*iw[0][1])
                    :
                    : "memory");

      a = hd->h0;
      b = hd->h1;
      c = hd->h2;
      d = hd->h3;
      e = hd->h4;
      f = hd->h5;
      g = hd->h6;
      h = hd->h7;

      R1(a, b, c, d, e, f, g, h, K[0], iw[0][0][0], iw[0][1][0]);
      R1(d, a, b, c, h, e, f, g, K[1], iw[0][0][1], iw[0][1][1]);
      R1(c, d, a, b, g, h, e, f, K[2], iw[0][0][2], iw[0][1][2]);
      R1(b, c, d, a, f, g, h, e, K[3], iw[0][0][3], iw[0][1][3]);

      asm volatile ("vmovdqa %%ymm2, %[iw1];\n\t"
                    "vmovdqa %%ymm7, %[iw1w2];\n\t"
                    : [iw1] "=m" (*iw[1][0]),
                      [iw1w2] "=m" (*iw[1][1])
                    :
                    : "memory");

      R1(a, b, c, d, e, f, g, h, K[4], iw[1][0][0], iw[1][1][0]);
      R1(d, a, b, c, h, e, f, g, K[5], iw[1][0][1], iw[1][1][1]);
      R1(c, d, a, b, g, h, e, f, K[6], iw[1][0][2], iw[1][1][2]);
      R1(b, c, d, a, f, g, h, e, K[7], iw[1][0][3], iw[1][1][3]);

      asm volatile ("vmovdqa %%ymm3, %[iw1];\n\t"
                    "vmovdqa %%ymm8, %[iw1w2];\n\t"
                    : [iw1] "=m" (*iw[2][0]),
                      [iw1w2] "=m" (*iw[2][1])
                    :
                    : "memory");

      R1(a, b, c, d, e, f, g, h, K[8], iw[2][0][0], iw[2][1][0]);
      R1(d, a, b, c, h, e, f, g, K[9], iw[2][0][1], iw[2][1][1]);
      R1(c, d, a, b, g, h, e, f, K[10], iw[2][0][2], iw[2][1][2]);
      R1(b, c, d, a, f, g, h, e, K[11], iw[2][0][3], iw[2][1][3]);

      asm volatile ("vpshufd $0b00000000, %%ymm1, %%ymm0;\n\t"   /* XMM0: xx, w0, xx, xx */
                    "vpshufd $0b11111001, %%ymm1, %%ymm1;\n\t"   /* XMM1: xx, w3, w2, w1 */
                    /*"vmovdqa %%ymm2, %%ymm2\n\t"*/             /* XMM2: xx, w6, w5, w4 */
                    "vpshufd $0b11111001, %%ymm4, %%ymm5;\n\t"   /* XMM5: xx, w15, w14, w13 */
                    "vpalignr $8, %%ymm3, %%ymm4, %%ymm4;\n\t"   /* XMM4: xx, w12, w11, w10 */
                    "vpalignr $12, %%ymm2, %%ymm3, %%ymm3;\n\t"  /* XMM3: xx, w9, w8, w7 */
                    :
                    :
                    : "memory");

    #define VEC3_W(X0, X1, X2, X3, X4, X5) ({ \
      asm volatile (/* Load (w[i - 16]) => XMM7 */ \
                    "vpshufd $0xbf, "X0", %%ymm7;\n\t" \
                    "vpalignr $12, %%ymm7, "X1", %%ymm7;\n\t" \
                    /* w[i - 9] == X3 */ \
                    /* XMM3 ^ XMM7 => XMM7 */ \
                    "vpxor "X3", %%ymm7, %%ymm7;\n\t" \
                    /* Load (w[i - 13]) => XMM6 */ \
                    "vpshufd $0xbf, "X1", %%ymm6;\n\t" \
                    "vpalignr $12, %%ymm6, "X2", %%ymm6;\n\t" \
                    /* w[i - 3] == X5 */ \
                    /* rol(XMM5, 15) ^ XMM7 => XMM7 */ \
                    "vpslld $15, "X5", %%ymm10;\n\t" \
                    "vpsrld $(32-15), "X5", %%ymm11;\n\t" \
                    "vpxor %%ymm10, %%ymm11, %%ymm11;\n\t" \
                    "vpxor %%ymm11, %%ymm7, %%ymm7;\n\t" \
                    /* W1 in XMM12 */ \
                    "vpshufd $0xbf, "X4", %%ymm12;\n\t" \
                    "vpalignr $12, %%ymm12, "X5", %%ymm12;\n\t" \
                    "vmovdqa %%ymm12, %[out1];\n\t" \
                    /* rol(XMM6, 7) => XMM6 */ \
                    "vpslld $7, %%ymm6, %%ymm8;\n\t" \
                    "vpsrld $(32-7), %%ymm6, %%ymm6;\n\t" \
                    "vpxor %%ymm8, %%ymm6, %%ymm6;\n\t" \
                    /* w[i - 6] == XMM4 */ \
                    /* XMM4 ^ XMM6 => XMM6 */ \
                    "vpxor "X4", %%ymm6, %%ymm6;\n\t" \
                    /* P1(XMM7) ^ XMM6 => XMM0 */ \
                    "vpslld $15, %%ymm7, %%ymm8;\n\t" \
                    "vpsrld $(32-15), %%ymm7, %%ymm9;\n\t" \
                    "vpslld $23, %%ymm7, %%ymm10;\n\t" \
                    "vpsrld $(32-23), %%ymm7, %%ymm11;\n\t" \
                    "vpxor %%ymm7, %%ymm6, %%ymm6;\n\t" \
                    "vpxor %%ymm9, %%ymm8, %%ymm8;\n\t" \
                    "vpxor %%ymm11, %%ymm10, %%ymm10;\n\t" \
                    "vpxor %%ymm10, %%ymm8, %%ymm8;\n\t" \
                    "vpxor %%ymm8, %%ymm6, "X0";\n\t" \
                    /* W1 ^ W2 => XMM6 */ \
                    "vpxor "X0", %%ymm12, %%ymm6;\n\t" \
                    "vmovdqa %%ymm6, %[out2];\n\t" \
                    : [out2] "=m" (*xw[xwpos][1]), \
                      [out1] "=m" (*xw[xwpos][0]) \
                    : \
                    : "memory"); xwpos++; })

      xwpos = 0;

      // 1
      VEC3_W("%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5");
      R1(a, b, c, d, e, f, g, h, K[12], xw[0][0][0], xw[0][1][0]);
      R1(d, a, b, c, h, e, f, g, K[13], xw[0][0][1], xw[0][1][1]);
      R1(c, d, a, b, g, h, e, f, K[14], xw[0][0][2], xw[0][1][2]);

      // 2
      VEC3_W("%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0");
      R1(b, c, d, a, f, g, h, e, K[15], xw[1][0][0], xw[1][1][0]);
      R2(a, b, c, d, e, f, g, h, K[16], xw[1][0][1], xw[1][1][1]);
      R2(d, a, b, c, h, e, f, g, K[17], xw[1][0][2], xw[1][1][2]);

      // 3
      VEC3_W("%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1");
      R2(c, d, a, b, g, h, e, f, K[18], xw[2][0][0], xw[2][1][0]);
      R2(b, c, d, a, f, g, h, e, K[19], xw[2][0][1], xw[2][1][1]);
      R2(a, b, c, d, e, f, g, h, K[20], xw[2][0][2], xw[2][1][2]);

      // 4
      VEC3_W("%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2");
      R2(d, a, b, c, h, e, f, g, K[21], xw[3][0][0], xw[3][1][0]);
      R2(c, d, a, b, g, h, e, f, K[22], xw[3][0][1], xw[3][1][1]);
      R2(b, c, d, a, f, g, h, e, K[23], xw[3][0][2], xw[3][1][2]);

      // 5
      VEC3_W("%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3");
      R2(a, b, c, d, e, f, g, h, K[24], xw[4][0][0], xw[4][1][0]);
      R2(d, a, b, c, h, e, f, g, K[25], xw[4][0][1], xw[4][1][1]);
      R2(c, d, a, b, g, h, e, f, K[26], xw[4][0][2], xw[4][1][2]);

      // 6
      VEC3_W("%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4");
      R2(b, c, d, a, f, g, h, e, K[27], xw[5][0][0], xw[5][1][0]);
      R2(a, b, c, d, e, f, g, h, K[28], xw[5][0][1], xw[5][1][1]);
      R2(d, a, b, c, h, e, f, g, K[29], xw[5][0][2], xw[5][1][2]);

      // 7
      VEC3_W("%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5");
      R2(c, d, a, b, g, h, e, f, K[30], xw[6][0][0], xw[6][1][0]);
      R2(b, c, d, a, f, g, h, e, K[31], xw[6][0][1], xw[6][1][1]);
      R2(a, b, c, d, e, f, g, h, K[32], xw[6][0][2], xw[6][1][2]);

      // 8
      VEC3_W("%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0");
      R2(d, a, b, c, h, e, f, g, K[33], xw[7][0][0], xw[7][1][0]);
      R2(c, d, a, b, g, h, e, f, K[34], xw[7][0][1], xw[7][1][1]);
      R2(b, c, d, a, f, g, h, e, K[35], xw[7][0][2], xw[7][1][2]);

      // 9
      VEC3_W("%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1");
      R2(a, b, c, d, e, f, g, h, K[36], xw[8][0][0], xw[8][1][0]);
      R2(d, a, b, c, h, e, f, g, K[37], xw[8][0][1], xw[8][1][1]);
      R2(c, d, a, b, g, h, e, f, K[38], xw[8][0][2], xw[8][1][2]);

      // 10
      VEC3_W("%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2");
      R2(b, c, d, a, f, g, h, e, K[39], xw[9][0][0], xw[9][1][0]);
      R2(a, b, c, d, e, f, g, h, K[40], xw[9][0][1], xw[9][1][1]);
      R2(d, a, b, c, h, e, f, g, K[41], xw[9][0][2], xw[9][1][2]);

      // 11
      VEC3_W("%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3");
      R2(c, d, a, b, g, h, e, f, K[42], xw[10][0][0], xw[10][1][0]);
      R2(b, c, d, a, f, g, h, e, K[43], xw[10][0][1], xw[10][1][1]);
      R2(a, b, c, d, e, f, g, h, K[44], xw[10][0][2], xw[10][1][2]);

      // 12
      VEC3_W("%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4");
      R2(d, a, b, c, h, e, f, g, K[45], xw[11][0][0], xw[11][1][0]);
      R2(c, d, a, b, g, h, e, f, K[46], xw[11][0][1], xw[11][1][1]);
      R2(b, c, d, a, f, g, h, e, K[47], xw[11][0][2], xw[11][1][2]);

      // 13
      VEC3_W("%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5");
      R2(a, b, c, d, e, f, g, h, K[48], xw[12][0][0], xw[12][1][0]);
      R2(d, a, b, c, h, e, f, g, K[49], xw[12][0][1], xw[12][1][1]);
      R2(c, d, a, b, g, h, e, f, K[50], xw[12][0][2], xw[12][1][2]);

      // 14
      VEC3_W("%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0");
      R2(b, c, d, a, f, g, h, e, K[51], xw[13][0][0], xw[13][1][0]);
      R2(a, b, c, d, e, f, g, h, K[52], xw[13][0][1], xw[13][1][1]);
      R2(d, a, b, c, h, e, f, g, K[53], xw[13][0][2], xw[13][1][2]);

      // 15
      VEC3_W("%%ymm2", "%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1");
      R2(c, d, a, b, g, h, e, f, K[54], xw[14][0][0], xw[14][1][0]);
      R2(b, c, d, a, f, g, h, e, K[55], xw[14][0][1], xw[14][1][1]);
      R2(a, b, c, d, e, f, g, h, K[56], xw[14][0][2], xw[14][1][2]);

      // 16
      VEC3_W("%%ymm3", "%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2");
      R2(d, a, b, c, h, e, f, g, K[57], xw[15][0][0], xw[15][1][0]);
      R2(c, d, a, b, g, h, e, f, K[58], xw[15][0][1], xw[15][1][1]);
      R2(b, c, d, a, f, g, h, e, K[59], xw[15][0][2], xw[15][1][2]);

      // 17
      VEC3_W("%%ymm4", "%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3");
      R2(a, b, c, d, e, f, g, h, K[60], xw[16][0][0], xw[16][1][0]);
      R2(d, a, b, c, h, e, f, g, K[61], xw[16][0][1], xw[16][1][1]);
      R2(c, d, a, b, g, h, e, f, K[62], xw[16][0][2], xw[16][1][2]);

      // 18
      VEC3_W("%%ymm5", "%%ymm0", "%%ymm1", "%%ymm2", "%%ymm3", "%%ymm4");
      R2(b, c, d, a, f, g, h, e, K[63], xw[17][0][0], xw[17][1][0]);

      hd->h0 ^= a;
      hd->h1 ^= b;
      hd->h2 ^= c;
      hd->h3 ^= d;
      hd->h4 ^= e;
      hd->h5 ^= f;
      hd->h6 ^= g;
      hd->h7 ^= h;

#if 0
      o = 0;
      asm volatile ("vmovdqu %%ymm0, %0;\n\t" : "=m" (*ybuf[0]) :: "memory");
      asm volatile ("vmovdqu %%ymm1, %0;\n\t" : "=m" (*ybuf[1]) :: "memory");
      asm volatile ("vmovdqu %%ymm2, %0;\n\t" : "=m" (*ybuf[2]) :: "memory");
      asm volatile ("vmovdqu %%ymm3, %0;\n\t" : "=m" (*ybuf[3]) :: "memory");
      asm volatile ("vmovdqu %%ymm4, %0;\n\t" : "=m" (*ybuf[4]) :: "memory");
      asm volatile ("vmovdqu %%ymm5, %0;\n\t" : "=m" (*ybuf[5]) :: "memory");
      print_xmm_x6(ybuf, dbg);
      o = 32*6/8;
      printf("asm a=0x%08lx", dbg[o+0]); printf(" ccc a=0x%08x", a); printf(" xor 0x%08lx\n", dbg[o+0] ^ a);
      printf("asm b=0x%08lx", dbg[o+1]); printf(" ccc b=0x%08x", b); printf(" xor 0x%08lx\n", dbg[o+1] ^ b);
      printf("asm c=0x%08lx", dbg[o+2]); printf(" ccc c=0x%08x", c); printf(" xor 0x%08lx\n", dbg[o+2] ^ c);
      printf("asm d=0x%08lx", dbg[o+3]); printf(" ccc d=0x%08x", d); printf(" xor 0x%08lx\n", dbg[o+3] ^ d);
      printf("asm e=0x%08lx", dbg[o+4]); printf(" ccc e=0x%08x", e); printf(" xor 0x%08lx\n", dbg[o+4] ^ e);
      printf("asm f=0x%08lx", dbg[o+5]); printf(" ccc f=0x%08x", f); printf(" xor 0x%08lx\n", dbg[o+5] ^ f);
      printf("asm g=0x%08lx", dbg[o+6]); printf(" ccc g=0x%08x", g); printf(" xor 0x%08lx\n", dbg[o+6] ^ g);
      printf("asm h=0x%08lx", dbg[o+7]); printf(" ccc h=0x%08x", h); printf(" xor 0x%08lx\n", dbg[o+7] ^ h);
      exit(0);
#endif

      if (nblks >= 2)
        {
          nblks -= 2;

          a = hd->h0;
          b = hd->h1;
          c = hd->h2;
          d = hd->h3;
          e = hd->h4;
          f = hd->h5;
          g = hd->h6;
          h = hd->h7;

          R1(a, b, c, d, e, f, g, h, K[0], iw[0][0][0+4], iw[0][1][0+4]);
          R1(d, a, b, c, h, e, f, g, K[1], iw[0][0][1+4], iw[0][1][1+4]);
          R1(c, d, a, b, g, h, e, f, K[2], iw[0][0][2+4], iw[0][1][2+4]);
          R1(b, c, d, a, f, g, h, e, K[3], iw[0][0][3+4], iw[0][1][3+4]);

          R1(a, b, c, d, e, f, g, h, K[4], iw[1][0][0+4], iw[1][1][0+4]);
          R1(d, a, b, c, h, e, f, g, K[5], iw[1][0][1+4], iw[1][1][1+4]);
          R1(c, d, a, b, g, h, e, f, K[6], iw[1][0][2+4], iw[1][1][2+4]);
          R1(b, c, d, a, f, g, h, e, K[7], iw[1][0][3+4], iw[1][1][3+4]);

          R1(a, b, c, d, e, f, g, h, K[8], iw[2][0][0+4], iw[2][1][0+4]);
          R1(d, a, b, c, h, e, f, g, K[9], iw[2][0][1+4], iw[2][1][1+4]);
          R1(c, d, a, b, g, h, e, f, K[10], iw[2][0][2+4], iw[2][1][2+4]);
          R1(b, c, d, a, f, g, h, e, K[11], iw[2][0][3+4], iw[2][1][3+4]);

          R1(a, b, c, d, e, f, g, h, K[12], xw[0][0][0+4], xw[0][1][0+4]);
          R1(d, a, b, c, h, e, f, g, K[13], xw[0][0][1+4], xw[0][1][1+4]);
          R1(c, d, a, b, g, h, e, f, K[14], xw[0][0][2+4], xw[0][1][2+4]);

          R1(b, c, d, a, f, g, h, e, K[15], xw[1][0][0+4], xw[1][1][0+4]);
          R2(a, b, c, d, e, f, g, h, K[16], xw[1][0][1+4], xw[1][1][1+4]);
          R2(d, a, b, c, h, e, f, g, K[17], xw[1][0][2+4], xw[1][1][2+4]);

          R2(c, d, a, b, g, h, e, f, K[18], xw[2][0][0+4], xw[2][1][0+4]);
          R2(b, c, d, a, f, g, h, e, K[19], xw[2][0][1+4], xw[2][1][1+4]);
          R2(a, b, c, d, e, f, g, h, K[20], xw[2][0][2+4], xw[2][1][2+4]);

          R2(d, a, b, c, h, e, f, g, K[21], xw[3][0][0+4], xw[3][1][0+4]);
          R2(c, d, a, b, g, h, e, f, K[22], xw[3][0][1+4], xw[3][1][1+4]);
          R2(b, c, d, a, f, g, h, e, K[23], xw[3][0][2+4], xw[3][1][2+4]);

          R2(a, b, c, d, e, f, g, h, K[24], xw[4][0][0+4], xw[4][1][0+4]);
          R2(d, a, b, c, h, e, f, g, K[25], xw[4][0][1+4], xw[4][1][1+4]);
          R2(c, d, a, b, g, h, e, f, K[26], xw[4][0][2+4], xw[4][1][2+4]);

          R2(b, c, d, a, f, g, h, e, K[27], xw[5][0][0+4], xw[5][1][0+4]);
          R2(a, b, c, d, e, f, g, h, K[28], xw[5][0][1+4], xw[5][1][1+4]);
          R2(d, a, b, c, h, e, f, g, K[29], xw[5][0][2+4], xw[5][1][2+4]);

          R2(c, d, a, b, g, h, e, f, K[30], xw[6][0][0+4], xw[6][1][0+4]);
          R2(b, c, d, a, f, g, h, e, K[31], xw[6][0][1+4], xw[6][1][1+4]);
          R2(a, b, c, d, e, f, g, h, K[32], xw[6][0][2+4], xw[6][1][2+4]);

          R2(d, a, b, c, h, e, f, g, K[33], xw[7][0][0+4], xw[7][1][0+4]);
          R2(c, d, a, b, g, h, e, f, K[34], xw[7][0][1+4], xw[7][1][1+4]);
          R2(b, c, d, a, f, g, h, e, K[35], xw[7][0][2+4], xw[7][1][2+4]);

          R2(a, b, c, d, e, f, g, h, K[36], xw[8][0][0+4], xw[8][1][0+4]);
          R2(d, a, b, c, h, e, f, g, K[37], xw[8][0][1+4], xw[8][1][1+4]);
          R2(c, d, a, b, g, h, e, f, K[38], xw[8][0][2+4], xw[8][1][2+4]);

          R2(b, c, d, a, f, g, h, e, K[39], xw[9][0][0+4], xw[9][1][0+4]);
          R2(a, b, c, d, e, f, g, h, K[40], xw[9][0][1+4], xw[9][1][1+4]);
          R2(d, a, b, c, h, e, f, g, K[41], xw[9][0][2+4], xw[9][1][2+4]);

          R2(c, d, a, b, g, h, e, f, K[42], xw[10][0][0+4], xw[10][1][0+4]);
          R2(b, c, d, a, f, g, h, e, K[43], xw[10][0][1+4], xw[10][1][1+4]);
          R2(a, b, c, d, e, f, g, h, K[44], xw[10][0][2+4], xw[10][1][2+4]);

          R2(d, a, b, c, h, e, f, g, K[45], xw[11][0][0+4], xw[11][1][0+4]);
          R2(c, d, a, b, g, h, e, f, K[46], xw[11][0][1+4], xw[11][1][1+4]);
          R2(b, c, d, a, f, g, h, e, K[47], xw[11][0][2+4], xw[11][1][2+4]);

          R2(a, b, c, d, e, f, g, h, K[48], xw[12][0][0+4], xw[12][1][0+4]);
          R2(d, a, b, c, h, e, f, g, K[49], xw[12][0][1+4], xw[12][1][1+4]);
          R2(c, d, a, b, g, h, e, f, K[50], xw[12][0][2+4], xw[12][1][2+4]);

          R2(b, c, d, a, f, g, h, e, K[51], xw[13][0][0+4], xw[13][1][0+4]);
          R2(a, b, c, d, e, f, g, h, K[52], xw[13][0][1+4], xw[13][1][1+4]);
          R2(d, a, b, c, h, e, f, g, K[53], xw[13][0][2+4], xw[13][1][2+4]);

          R2(c, d, a, b, g, h, e, f, K[54], xw[14][0][0+4], xw[14][1][0+4]);
          R2(b, c, d, a, f, g, h, e, K[55], xw[14][0][1+4], xw[14][1][1+4]);
          R2(a, b, c, d, e, f, g, h, K[56], xw[14][0][2+4], xw[14][1][2+4]);

          R2(d, a, b, c, h, e, f, g, K[57], xw[15][0][0+4], xw[15][1][0+4]);
          R2(c, d, a, b, g, h, e, f, K[58], xw[15][0][1+4], xw[15][1][1+4]);
          R2(b, c, d, a, f, g, h, e, K[59], xw[15][0][2+4], xw[15][1][2+4]);

          R2(a, b, c, d, e, f, g, h, K[60], xw[16][0][0+4], xw[16][1][0+4]);
          R2(d, a, b, c, h, e, f, g, K[61], xw[16][0][1+4], xw[16][1][1+4]);
          R2(c, d, a, b, g, h, e, f, K[62], xw[16][0][2+4], xw[16][1][2+4]);

          R2(b, c, d, a, f, g, h, e, K[63], xw[17][0][0+4], xw[17][1][0+4]);

          hd->h0 ^= a;
          hd->h1 ^= b;
          hd->h2 ^= c;
          hd->h3 ^= d;
          hd->h4 ^= e;
          hd->h5 ^= f;
          hd->h6 ^= g;
          hd->h7 ^= h;
        }
      else
        {
          --nblks;
        }
    }

  asm volatile ("vzeroall;\n\t":::"memory");

  return /*burn_stack*/ 16*4+sizeof(vw1w2)+sizeof(vw1)+32;
}
#undef P0
#undef P1
#undef R
#undef R1
#undef R2

#endif

/*
   The routine finally terminates the computation and returns the
   digest.  The handle is prepared for a new cycle, but adding bytes
   to the handle will the destroy the returned buffer.  Returns: 32
   bytes with the message the digest.  */
static void
sm3_final(void *context)
{
  SM3_CONTEXT *hd = context;
  u32 t, th, msb, lsb;
  byte *p;
  unsigned int burn;

  t = hd->bctx.nblocks;
  if (sizeof t == sizeof hd->bctx.nblocks)
    th = hd->bctx.nblocks_high;
  else
    th = hd->bctx.nblocks >> 32;

  /* multiply by 64 to make a byte count */
  lsb = t << 6;
  msb = (th << 6) | (t >> 26);
  /* add the count */
  t = lsb;
  if ((lsb += hd->bctx.count) < t)
    msb++;
  /* multiply by 8 to make a bit count */
  t = lsb;
  lsb <<= 3;
  msb <<= 3;
  msb |= t >> 29;

  if (hd->bctx.count < 56)  /* enough room */
    {
      hd->bctx.buf[hd->bctx.count++] = 0x80; /* pad */
      if (hd->bctx.count < 56)
	memset (&hd->bctx.buf[hd->bctx.count], 0, 56 - hd->bctx.count);

      /* append the 64 bit count */
      buf_put_be32(hd->bctx.buf + 56, msb);
      buf_put_be32(hd->bctx.buf + 60, lsb);
      burn = (*hd->bctx.bwrite) ( hd, hd->bctx.buf, 1 );
    }
  else  /* need one extra block */
    {
      hd->bctx.buf[hd->bctx.count++] = 0x80; /* pad character */
      /* fill pad and next block with zeroes */
      memset (&hd->bctx.buf[hd->bctx.count], 0, 64 - hd->bctx.count + 56);

      /* append the 64 bit count */
      buf_put_be32(hd->bctx.buf + 64 + 56, msb);
      buf_put_be32(hd->bctx.buf + 64 + 60, lsb);
      burn = (*hd->bctx.bwrite) ( hd, hd->bctx.buf, 2 );
    }

  p = hd->bctx.buf;
#define X(a) do { buf_put_be32(p, hd->h##a); p += 4; } while(0)
  X(0);
  X(1);
  X(2);
  X(3);
  X(4);
  X(5);
  X(6);
  X(7);
#undef X

  hd->bctx.count = 0;

  _gcry_burn_stack (burn);
}

static byte *
sm3_read (void *context)
{
  SM3_CONTEXT *hd = context;

  return hd->bctx.buf;
}


/* Shortcut functions which puts the hash value of the supplied buffer iov
 * into outbuf which must have a size of 32 bytes.  */
static void
_gcry_sm3_hash_buffers (void *outbuf, size_t nbytes,
			const gcry_buffer_t *iov, int iovcnt)
{
  SM3_CONTEXT hd;

  (void)nbytes;

  sm3_init (&hd, 0);
  for (;iovcnt > 0; iov++, iovcnt--)
    _gcry_md_block_write (&hd,
                          (const char*)iov[0].data + iov[0].off, iov[0].len);
  sm3_final (&hd);
  memcpy (outbuf, hd.bctx.buf, 32);
}



/*
     Self-test section.
 */


static gpg_err_code_t
selftests_sm3 (int extended, selftest_report_func_t report)
{
  const char *what;
  const char *errtxt;

  what = "short string (spec example 1)";
  errtxt = _gcry_hash_selftest_check_one
    (GCRY_MD_SM3, 0,
     "abc", 3,
     "\x66\xc7\xf0\xf4\x62\xee\xed\xd9\xd1\xf2\xd4\x6b\xdc\x10\xe4\xe2"
     "\x41\x67\xc4\x87\x5c\xf2\xf7\xa2\x29\x7d\xa0\x2b\x8f\x4b\xa8\xe0", 32);
  if (errtxt)
    goto failed;

  if (extended)
    {
      what = "long string (spec example 2)";
      errtxt = _gcry_hash_selftest_check_one
        (GCRY_MD_SM3, 0,
         "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd", 64,
         "\xde\xbe\x9f\xf9\x22\x75\xb8\xa1\x38\x60\x48\x89\xc1\x8e\x5a\x4d"
         "\x6f\xdb\x70\xe5\x38\x7e\x57\x65\x29\x3d\xcb\xa3\x9c\x0c\x57\x32",
         32);
      if (errtxt)
        goto failed;

      what = "long string";
      errtxt = _gcry_hash_selftest_check_one
        (GCRY_MD_SM3, 0,
         "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
         "\x63\x9b\x6c\xc5\xe6\x4d\x9e\x37\xa3\x90\xb1\x92\xdf\x4f\xa1\xea"
         "\x07\x20\xab\x74\x7f\xf6\x92\xb9\xf3\x8c\x4e\x66\xad\x7b\x8c\x05",
         32);
      if (errtxt)
        goto failed;

      what = "one million \"a\"";
      errtxt = _gcry_hash_selftest_check_one
        (GCRY_MD_SM3, 1,
         NULL, 0,
         "\xc8\xaa\xf8\x94\x29\x55\x40\x29\xe2\x31\x94\x1a\x2a\xcc\x0a\xd6"
         "\x1f\xf2\xa5\xac\xd8\xfa\xdd\x25\x84\x7a\x3a\x73\x2b\x3b\x02\xc3",
         32);
      if (errtxt)
        goto failed;
    }

  return 0; /* Succeeded. */

 failed:
  if (report)
    report ("digest", GCRY_MD_SM3, what, errtxt);
  return GPG_ERR_SELFTEST_FAILED;
}


/* Run a full self-test for ALGO and return 0 on success.  */
static gpg_err_code_t
run_selftests (int algo, int extended, selftest_report_func_t report)
{
  gpg_err_code_t ec;

  switch (algo)
    {
    case GCRY_MD_SM3:
      ec = selftests_sm3 (extended, report);
      break;
    default:
      ec = GPG_ERR_DIGEST_ALGO;
      break;

    }
  return ec;
}

static byte asn_sm3[] = /* Object ID is 1.2.156.10197.401 */
  { 0x30, 0x2F, 0x30, 0x0B, 0x06, 0x07, 0x2A, 0x81,
    0x1C, 0xCF, 0x55, 0x83, 0x11, 0x05, 0x00, 0x04,
    0x20 };

static gcry_md_oid_spec_t oid_spec_sm3[] =
  {
    /* China Electronics Standardization Instutute,
       OID White paper (2015), Table 6 */
    { "1.2.156.10197.401" },
    { NULL },
  };

gcry_md_spec_t _gcry_digest_spec_sm3 =
  {
    GCRY_MD_SM3, {0, 0},
    "SM3", asn_sm3, DIM (asn_sm3), oid_spec_sm3, 32,
    sm3_init, _gcry_md_block_write, sm3_final, sm3_read, NULL,
    _gcry_sm3_hash_buffers,
    sizeof (SM3_CONTEXT),
    run_selftests
  };
