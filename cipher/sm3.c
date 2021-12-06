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
  u32  h0,h1,h2,h3,h4,h5,h6,h7;
  gcry_md_block_ctx_t bctx;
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


static inline __attribute__((always_inline)) u32
rolx(u32 x, u32 n)
{
  asm ("rorxl %2, %1, %0"
       : "=r" (x)
       : "rm0" (x), "Jr" (32 - ((n) & 31))
       : );
  return x;
}

static inline __attribute__((always_inline)) u32
andn(u32 x, u32 y)
{
  asm ("andnl %2, %1, %0"
       : "=r" (x)
       : "r0" (x), "rm" (y));
  return x;
}

/*
  Transform the message X which consists of 16 32-bit-words. See
  GM/T 004-2012 for details.  */
#define R(i,a,b,c,d,e,f,g,h,t,w1,w1w2) do                             \
          {                                                           \
            u32 a12 = rolx ((a), 12);                                 \
            ss1 = rol ((a12 + (e) + (t)), 7);                         \
            h += GG##i(e,f,g) + (w1);                                 \
            h += ss1;                                                 \
            ss2 = ss1 ^ a12;                                          \
            f = rolx ((f), 19);                                       \
            d += FF##i(a,b,c) + ss2 + ((w1w2));                       \
            b = rolx ((b), 9);                                        \
            h = P0 ((h));                                             \
          } while (0)

#define R1(a,b,c,d,e,f,g,h,t,w1,w1w2) R(1,a,b,c,d,e,f,g,h,t,w1,w1w2)
#define R2(a,b,c,d,e,f,g,h,t,w1,w1w2) R(2,a,b,c,d,e,f,g,h,t,w1,w1w2)

#define FF1(x, y, z)  (x ^ y ^ z)

#define FF2(x, y, z)  ((x & y) | (x & z) | (y & z))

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

static unsigned int
transform (void *ctx, const unsigned char *data, size_t nblks)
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
  static const u32 be32mask[4] __attribute__((aligned(16))) = {
    0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f
  };

  u32 a,b,c,d,e,f,g,h,ss1,ss2;
  u32 vw1[4] __attribute__((aligned(16)));
  u32 vw1w2[4] __attribute__((aligned(16)));

  do
    {
      asm volatile ("vmovdqu %[be32mask], %%xmm6;\n\t"
                    "vmovdqu 0*16(%[data]), %%xmm1;\n\t" /* XMM1: w3, w2, w1, w0 */
                    "vmovdqu 1*16(%[data]), %%xmm2;\n\t" /* XMM2: w7, w6, w5, w4 */
                    "vmovdqu 2*16(%[data]), %%xmm3;\n\t" /* XMM3: w11, w10, w9, w8 */
                    "vmovdqu 3*16(%[data]), %%xmm4;\n\t" /* XMM4: w15, w14, w13, w12 */
                    "vpshufb %%xmm6, %%xmm1, %%xmm1;\n\t"
                    "vpshufb %%xmm6, %%xmm2, %%xmm2;\n\t"
                    "vpshufb %%xmm6, %%xmm3, %%xmm3;\n\t"
                    "vpshufb %%xmm6, %%xmm4, %%xmm4;\n\t"
                    :
                    : [data] "r" (data),
                      [be32mask] "m" (*be32mask)
                    : "memory");

      data += 64;

      asm volatile ("vpxor %%xmm1, %%xmm2, %%xmm6;\n\t"
                    "vmovdqa %%xmm1, %[w1];\n\t"
                    "vmovdqa %%xmm6, %[w1w2];\n\t"
                    "vpxor %%xmm2, %%xmm3, %%xmm7;\n\t"
                    "vpxor %%xmm3, %%xmm4, %%xmm8;\n\t"
                    : [w1] "=m" (*vw1),
                      [w1w2] "=m" (*vw1w2)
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

      R1(a, b, c, d, e, f, g, h, K[0], vw1[0], vw1w2[0]);
      R1(d, a, b, c, h, e, f, g, K[1], vw1[1], vw1w2[1]);
      R1(c, d, a, b, g, h, e, f, K[2], vw1[2], vw1w2[2]);
      R1(b, c, d, a, f, g, h, e, K[3], vw1[3], vw1w2[3]);

      asm volatile ("vmovdqa %%xmm2, %[w1];\n\t"
                    "vmovdqa %%xmm7, %[w1w2];\n\t"
                    : [w1] "=m" (*vw1),
                      [w1w2] "=m" (*vw1w2)
                    :
                    : "memory");

      R1(a, b, c, d, e, f, g, h, K[4], vw1[0], vw1w2[0]);
      R1(d, a, b, c, h, e, f, g, K[5], vw1[1], vw1w2[1]);
      R1(c, d, a, b, g, h, e, f, K[6], vw1[2], vw1w2[2]);
      R1(b, c, d, a, f, g, h, e, K[7], vw1[3], vw1w2[3]);

      asm volatile ("vmovdqu %%xmm3, %[w1];\n\t"
                    "vmovdqu %%xmm8, %[w1w2];\n\t"
                    : [w1] "=m" (*vw1),
                      [w1w2] "=m" (*vw1w2)
                    :
                    : "memory");

      asm volatile ("vpshufd $0b00000000, %%xmm1, %%xmm0;\n\t"   /* XMM0: xx, w0, xx, xx */
                    "vpshufd $0b11111001, %%xmm1, %%xmm1;\n\t"   /* XMM1: xx, w3, w2, w1 */
                    /*"vmovdqa %%xmm2, %%xmm2\n\t"*/             /* XMM2: xx, w6, w5, w4 */
                    "vpshufd $0b11111001, %%xmm4, %%xmm5;\n\t"   /* XMM5: xx, w15, w14, w13 */
                    "vpalignr $8, %%xmm3, %%xmm4, %%xmm4;\n\t"   /* XMM4: xx, w12, w11, w10 */
                    "vpalignr $12, %%xmm2, %%xmm3, %%xmm3;\n\t"  /* XMM3: xx, w9, w8, w7 */
                    :
                    :
                    : "memory");

      R1(a, b, c, d, e, f, g, h, K[8], vw1[0], vw1w2[0]);
      R1(d, a, b, c, h, e, f, g, K[9], vw1[1], vw1w2[1]);
      R1(c, d, a, b, g, h, e, f, K[10], vw1[2], vw1w2[2]);
      R1(b, c, d, a, f, g, h, e, K[11], vw1[3], vw1w2[3]);

    #define VEC3_W(X0, X1, X2, X3, X4, X5) \
      asm volatile (/* Load (w[i - 16]) => XMM7 */ \
                    "vpshufd $0xbf, "X0", %%xmm7;\n\t" \
                    "vpalignr $12, %%xmm7, "X1", %%xmm7;\n\t" \
                    /* w[i - 9] == X3 */ \
                    /* XMM3 ^ XMM7 => XMM7 */ \
                    "vpxor "X3", %%xmm7, %%xmm7;\n\t" \
                    /* Load (w[i - 13]) => XMM6 */ \
                    "vpshufd $0xbf, "X1", %%xmm6;\n\t" \
                    "vpalignr $12, %%xmm6, "X2", %%xmm6;\n\t" \
                    /* w[i - 3] == X5 */ \
                    /* rol(XMM5, 15) ^ XMM7 => XMM7 */ \
                    "vpslld $15, "X5", %%xmm10;\n\t" \
                    "vpsrld $(32-15), "X5", %%xmm11;\n\t" \
                    "vpxor %%xmm10, %%xmm11, %%xmm11;\n\t" \
                    "vpxor %%xmm11, %%xmm7, %%xmm7;\n\t" \
                    /* W1 in XMM12 */ \
                    "vpshufd $0xbf, "X4", %%xmm12;\n\t" \
                    "vpalignr $12, %%xmm12, "X5", %%xmm12;\n\t" \
                    "vmovdqa %%xmm12, %[out1];\n\t" \
                    /* rol(XMM6, 7) => XMM6 */ \
                    "vpslld $7, %%xmm6, %%xmm8;\n\t" \
                    "vpsrld $(32-7), %%xmm6, %%xmm6;\n\t" \
                    "vpxor %%xmm8, %%xmm6, %%xmm6;\n\t" \
                    /* w[i - 6] == XMM4 */ \
                    /* XMM4 ^ XMM6 => XMM6 */ \
                    "vpxor "X4", %%xmm6, %%xmm6;\n\t" \
                    /* P1(XMM7) ^ XMM6 => XMM0 */ \
                    "vpslld $15, %%xmm7, %%xmm8;\n\t" \
                    "vpsrld $(32-15), %%xmm7, %%xmm9;\n\t" \
                    "vpslld $23, %%xmm7, %%xmm10;\n\t" \
                    "vpsrld $(32-23), %%xmm7, %%xmm11;\n\t" \
                    "vpxor %%xmm7, %%xmm6, %%xmm6;\n\t" \
                    "vpxor %%xmm9, %%xmm8, %%xmm8;\n\t" \
                    "vpxor %%xmm11, %%xmm10, %%xmm10;\n\t" \
                    "vpxor %%xmm10, %%xmm8, %%xmm8;\n\t" \
                    "vpxor %%xmm8, %%xmm6, "X0";\n\t" \
                    /* W1 ^ W2 => XMM6 */ \
                    "vpxor "X0", %%xmm12, %%xmm6;\n\t" \
                    "vmovdqa %%xmm6, %[out2];\n\t" \
                    : [out2] "=m" (*vw1w2), \
                      [out1] "=m" (*vw1) \
                    : \
                    : "memory")

      VEC3_W("%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5");
      R1(a, b, c, d, e, f, g, h, K[12], vw1[0], vw1w2[0]);
      R1(d, a, b, c, h, e, f, g, K[13], vw1[1], vw1w2[1]);
      R1(c, d, a, b, g, h, e, f, K[14], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0");
      R1(b, c, d, a, f, g, h, e, K[15], vw1[0], vw1w2[0]);
      R2(a, b, c, d, e, f, g, h, K[16], vw1[1], vw1w2[1]);
      R2(d, a, b, c, h, e, f, g, K[17], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1");
      R2(c, d, a, b, g, h, e, f, K[18], vw1[0], vw1w2[0]);
      R2(b, c, d, a, f, g, h, e, K[19], vw1[1], vw1w2[1]);
      R2(a, b, c, d, e, f, g, h, K[20], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2");
      R2(d, a, b, c, h, e, f, g, K[21], vw1[0], vw1w2[0]);
      R2(c, d, a, b, g, h, e, f, K[22], vw1[1], vw1w2[1]);
      R2(b, c, d, a, f, g, h, e, K[23], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3");
      R2(a, b, c, d, e, f, g, h, K[24], vw1[0], vw1w2[0]);
      R2(d, a, b, c, h, e, f, g, K[25], vw1[1], vw1w2[1]);
      R2(c, d, a, b, g, h, e, f, K[26], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4");
      R2(b, c, d, a, f, g, h, e, K[27], vw1[0], vw1w2[0]);
      R2(a, b, c, d, e, f, g, h, K[28], vw1[1], vw1w2[1]);
      R2(d, a, b, c, h, e, f, g, K[29], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5");
      R2(c, d, a, b, g, h, e, f, K[30], vw1[0], vw1w2[0]);
      R2(b, c, d, a, f, g, h, e, K[31], vw1[1], vw1w2[1]);
      R2(a, b, c, d, e, f, g, h, K[32], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0");
      R2(d, a, b, c, h, e, f, g, K[33], vw1[0], vw1w2[0]);
      R2(c, d, a, b, g, h, e, f, K[34], vw1[1], vw1w2[1]);
      R2(b, c, d, a, f, g, h, e, K[35], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1");
      R2(a, b, c, d, e, f, g, h, K[36], vw1[0], vw1w2[0]);
      R2(d, a, b, c, h, e, f, g, K[37], vw1[1], vw1w2[1]);
      R2(c, d, a, b, g, h, e, f, K[38], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2");
      R2(b, c, d, a, f, g, h, e, K[39], vw1[0], vw1w2[0]);
      R2(a, b, c, d, e, f, g, h, K[40], vw1[1], vw1w2[1]);
      R2(d, a, b, c, h, e, f, g, K[41], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3");
      R2(c, d, a, b, g, h, e, f, K[42], vw1[0], vw1w2[0]);
      R2(b, c, d, a, f, g, h, e, K[43], vw1[1], vw1w2[1]);
      R2(a, b, c, d, e, f, g, h, K[44], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4");
      R2(d, a, b, c, h, e, f, g, K[45], vw1[0], vw1w2[0]);
      R2(c, d, a, b, g, h, e, f, K[46], vw1[1], vw1w2[1]);
      R2(b, c, d, a, f, g, h, e, K[47], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5");
      R2(a, b, c, d, e, f, g, h, K[48], vw1[0], vw1w2[0]);
      R2(d, a, b, c, h, e, f, g, K[49], vw1[1], vw1w2[1]);
      R2(c, d, a, b, g, h, e, f, K[50], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0");
      R2(b, c, d, a, f, g, h, e, K[51], vw1[0], vw1w2[0]);
      R2(a, b, c, d, e, f, g, h, K[52], vw1[1], vw1w2[1]);
      R2(d, a, b, c, h, e, f, g, K[53], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm2", "%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1");
      R2(c, d, a, b, g, h, e, f, K[54], vw1[0], vw1w2[0]);
      R2(b, c, d, a, f, g, h, e, K[55], vw1[1], vw1w2[1]);
      R2(a, b, c, d, e, f, g, h, K[56], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm3", "%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2");
      R2(d, a, b, c, h, e, f, g, K[57], vw1[0], vw1w2[0]);
      R2(c, d, a, b, g, h, e, f, K[58], vw1[1], vw1w2[1]);
      R2(b, c, d, a, f, g, h, e, K[59], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm4", "%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3");
      R2(a, b, c, d, e, f, g, h, K[60], vw1[0], vw1w2[0]);
      R2(d, a, b, c, h, e, f, g, K[61], vw1[1], vw1w2[1]);
      R2(c, d, a, b, g, h, e, f, K[62], vw1[2], vw1w2[2]);

      VEC3_W("%%xmm5", "%%xmm0", "%%xmm1", "%%xmm2", "%%xmm3", "%%xmm4");
      R2(b, c, d, a, f, g, h, e, K[63], vw1[0], vw1w2[0]);

      hd->h0 ^= a;
      hd->h1 ^= b;
      hd->h2 ^= c;
      hd->h3 ^= d;
      hd->h4 ^= e;
      hd->h5 ^= f;
      hd->h6 ^= g;
      hd->h7 ^= h;
    }
  while (--nblks);

  asm volatile ("vzeroall;\n\t":::"memory");

  return /*burn_stack*/ 16*4+sizeof(vw1w2)+sizeof(vw1)+32;
}
#undef P0
#undef P1
#undef R
#undef R1
#undef R2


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
