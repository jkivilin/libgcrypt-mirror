/* blake2b-armv8-aarch64-ce.S  -  ARMv8.4/CE(SHA3) accelerated BLAKE2b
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

/* The code is based on public-domain/CC0 BLAKE2 reference implementation
 * by Samual Neves, at https://github.com/BLAKE2/BLAKE2/tree/master/sse
 * Copyright 2012, Samuel Neves <sneves@dei.uc.pt>
 */

#include "asm-common-aarch64.h"

#if defined(__AARCH64EL__) && \
    defined(HAVE_COMPATIBLE_GCC_AARCH64_PLATFORM_AS) && \
    defined(HAVE_GCC_INLINE_ASM_AARCH64_CRYPTO)

.arch armv8.2-a+sha3

.text

/* register macros */
#define RSTATE  x0
#define RINBLKS x1
#define RNBLKS  x2
#define RIV     x3
#define ADDR0   x4
#define ADDR1   x5
#define ADDR2   x6
#define ADDR3   x7
#define ADDR2   x6
#define ADDR3   x7
#define RSTATEH RSTATE
#define RSTATET x8

/* state structure */
#define STATE_H 0
#define STATE_T (STATE_H + 8 * 8)

/* vector registers */
#define ROW1L v0
#define ROW1H v1
#define ROW2L v2
#define ROW2H v3
#define ROW3L v4
#define ROW3H v5
#define ROW4L v6
#define ROW4H v7

#define M_1_0 v12
#define M_3_2 v13
#define M_5_4 v14
#define M_7_6 v15
#define M_9_8 v16
#define M_11_10 v17
#define M_13_12 v18
#define M_15_14 v19

#define MA1L  v20
#define MA1H  v21
#define MA2L  v22
#define MA2H  v23
#define MA3L  v24
#define MA3H  v25
#define MA4L  v26
#define MA4H  v27

#define RTMP0L v28
#define RTMP0H v29
#define RTMP1L v30
#define RTMP1H v31

/**********************************************************************
  blake2b round macros
 **********************************************************************/
#define VEC_MERGE_LO_HI(dst, lo, hi) \
        mov dst.16b, hi.16b; \
        ins dst.d[0], lo.d[0]

#define GATHER_VEC_0_1(m) ext m.16b, M_1_0.16b, M_1_0.16b, #8
#define GATHER_VEC_0_8(m) zip1 m.2d, M_9_8.2d, M_1_0.2d
#define GATHER_VEC_0_11(m) ext m.16b, M_11_10.16b, M_1_0.16b, #8
#define GATHER_VEC_0_12(m) zip1 m.2d, M_13_12.2d, M_1_0.2d

#define GATHER_VEC_1_7(m) zip2 m.2d, M_7_6.2d, M_1_0.2d
#define GATHER_VEC_1_9(m) zip2 m.2d, M_9_8.2d, M_1_0.2d
#define GATHER_VEC_1_12(m) VEC_MERGE_LO_HI(m, M_13_12, M_1_0)
#define GATHER_VEC_1_15(m) zip2 m.2d, M_15_14.2d, M_1_0.2d

#define GATHER_VEC_2_0(m) zip1 m.2d, M_1_0.2d, M_3_2.2d
#define GATHER_VEC_2_8(m) zip1 m.2d, M_9_8.2d, M_3_2.2d
#define GATHER_VEC_2_12(m) zip1 m.2d, M_13_12.2d, M_3_2.2d
#define GATHER_VEC_2_13(m) ext m.16b, M_13_12.16b, M_3_2.16b, #8

#define GATHER_VEC_3_1(m) zip2 m.2d, M_1_0.2d, M_3_2.2d
#define GATHER_VEC_3_6(m) VEC_MERGE_LO_HI(m, M_7_6, M_3_2)
#define GATHER_VEC_3_7(m) zip2 m.2d, M_7_6.2d, M_3_2.2d
#define GATHER_VEC_3_10(m) VEC_MERGE_LO_HI(m, M_11_10, M_3_2)
#define GATHER_VEC_3_11(m) zip2 m.2d, M_11_10.2d, M_3_2.2d
#define GATHER_VEC_3_12(m) VEC_MERGE_LO_HI(m, M_13_12, M_3_2)

#define GATHER_VEC_4_0(m) zip1 m.2d, M_1_0.2d, M_5_4.2d
#define GATHER_VEC_4_1(m) ext m.16b, M_1_0.16b, M_5_4.16b, #8
#define GATHER_VEC_4_2(m) zip1 m.2d, M_3_2.2d, M_5_4.2d
#define GATHER_VEC_4_14(m) zip1 m.2d, M_15_14.2d, M_5_4.2d

#define GATHER_VEC_5_2(m) VEC_MERGE_LO_HI(m, M_3_2, M_5_4)
#define GATHER_VEC_5_4(m) mov m.16b, M_5_4.16b
#define GATHER_VEC_5_6(m) VEC_MERGE_LO_HI(m, M_7_6, M_5_4)
#define GATHER_VEC_5_9(m) zip2 m.2d, M_9_8.2d, M_5_4.2d
#define GATHER_VEC_5_11(m) zip2 m.2d, M_11_10.2d, M_5_4.2d
#define GATHER_VEC_5_13(m) zip2 m.2d, M_13_12.2d, M_5_4.2d

#define GATHER_VEC_6_0(m) zip1 m.2d, M_1_0.2d, M_7_6.2d
#define GATHER_VEC_6_2(m) zip1 m.2d, M_3_2.2d, M_7_6.2d
#define GATHER_VEC_6_4(m) zip1 m.2d, M_5_4.2d, M_7_6.2d
#define GATHER_VEC_6_14(m) zip1 m.2d, M_15_14.2d, M_7_6.2d
#define GATHER_VEC_6_15(m) ext m.16b, M_15_14.16b, M_7_6.16b, #8

#define GATHER_VEC_7_0(m) VEC_MERGE_LO_HI(m, M_1_0, M_7_6)
#define GATHER_VEC_7_2(m) VEC_MERGE_LO_HI(m, M_3_2, M_7_6)
#define GATHER_VEC_7_4(m) VEC_MERGE_LO_HI(m, M_5_4, M_7_6)
#define GATHER_VEC_7_5(m) zip2 m.2d, M_5_4.2d, M_7_6.2d
#define GATHER_VEC_7_13(m) zip2 m.2d, M_13_12.2d, M_7_6.2d

#define GATHER_VEC_8_0(m) zip1 m.2d, M_1_0.2d, M_9_8.2d
#define GATHER_VEC_8_3(m) ext m.16b, M_3_2.16b, M_9_8.16b, #8
#define GATHER_VEC_8_9(m) ext m.16b, M_9_8.16b, M_9_8.16b, #8
#define GATHER_VEC_8_10(m) zip1 m.2d, M_11_10.2d, M_9_8.2d

#define GATHER_VEC_9_1(m) zip2 m.2d, M_1_0.2d, M_9_8.2d
#define GATHER_VEC_9_7(m) zip2 m.2d, M_7_6.2d, M_9_8.2d
#define GATHER_VEC_9_14(m) VEC_MERGE_LO_HI(m, M_15_14, M_9_8)
#define GATHER_VEC_9_15(m) zip2 m.2d, M_15_14.2d, M_9_8.2d

#define GATHER_VEC_10_1(m) ext m.16b, M_1_0.16b, M_11_10.16b, #8
#define GATHER_VEC_10_2(m) zip1 m.2d, M_3_2.2d, M_11_10.2d
#define GATHER_VEC_10_6(m) zip1 m.2d, M_7_6.2d, M_11_10.2d
#define GATHER_VEC_10_8(m) zip1 m.2d, M_9_8.2d, M_11_10.2d
#define GATHER_VEC_10_12(m) zip1 m.2d, M_13_12.2d, M_11_10.2d
#define GATHER_VEC_10_13(m) ext m.16b, M_13_12.16b, M_11_10.16b, #8

#define GATHER_VEC_11_2(m) VEC_MERGE_LO_HI(m, M_3_2, M_11_10)
#define GATHER_VEC_11_9(m) zip2 m.2d, M_9_8.2d, M_11_10.2d
#define GATHER_VEC_11_13(m) zip2 m.2d, M_13_12.2d, M_11_10.2d
#define GATHER_VEC_11_14(m) VEC_MERGE_LO_HI(m, M_15_14, M_11_10)

#define GATHER_VEC_12_1(m) ext m.16b, M_1_0.16b, M_13_12.16b, #8
#define GATHER_VEC_12_11(m) ext m.16b, M_11_10.16b, M_13_12.16b, #8

#define GATHER_VEC_13_2(m) VEC_MERGE_LO_HI(m, M_3_2, M_13_12)
#define GATHER_VEC_13_3(m) zip2 m.2d, M_3_2.2d, M_13_12.2d
#define GATHER_VEC_13_8(m) VEC_MERGE_LO_HI(m, M_9_8, M_13_12)
#define GATHER_VEC_13_9(m) zip2 m.2d, M_9_8.2d, M_13_12.2d
#define GATHER_VEC_13_12(m) mov m.16b, M_13_12.16b

#define GATHER_VEC_14_6(m) zip1 m.2d, M_7_6.2d, M_15_14.2d
#define GATHER_VEC_14_11(m) ext m.16b, M_11_10.16b, M_15_14.16b, #8
#define GATHER_VEC_14_12(m) zip1 m.2d, M_13_12.2d, M_15_14.2d

#define GATHER_VEC_15_4(m) VEC_MERGE_LO_HI(m, M_5_4, M_15_14)
#define GATHER_VEC_15_5(m) zip2 m.2d, M_5_4.2d, M_15_14.2d
#define GATHER_VEC_15_13(m) zip2 m.2d, M_13_12.2d, M_15_14.2d

#define GATHER_VEC(m, slo, shi) \
        GATHER_VEC_##shi##_##slo(m)

#define GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   s0, s1, s2, s3, s4, s5, s6, s7, s8, \
                   s9, s10, s11, s12, s13, s14, s15) \
        GATHER_VEC(m1l, s0, s2); \
        GATHER_VEC(m1h, s4, s6); \
        GATHER_VEC(m2l, s1, s3); \
        GATHER_VEC(m2h, s5, s7); \
        GATHER_VEC(m3l, s8, s10); \
        GATHER_VEC(m3h, s12, s14); \
        GATHER_VEC(m4l, s9, s11); \
        GATHER_VEC(m4h, s13, s15);

#define LOAD_MSG_0(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                    0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15)
#define LOAD_MSG_1(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3)
#define LOAD_MSG_2(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4)
#define LOAD_MSG_3(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                    7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8)
#define LOAD_MSG_4(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                    9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13)
#define LOAD_MSG_5(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                    2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9)
#define LOAD_MSG_6(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11)
#define LOAD_MSG_7(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10)
#define LOAD_MSG_8(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                    6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5)
#define LOAD_MSG_9(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        GATHER_MSG(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h, \
                   10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13 , 0)
#define LOAD_MSG_10(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        LOAD_MSG_0(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h)
#define LOAD_MSG_11(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h) \
        LOAD_MSG_1(m1l, m1h, m2l, m2h, m3l, m3h, m4l, m4h)

#define LOAD_MSG(r, m1, m2, m3, m4) \
        LOAD_MSG_##r(m1 ## L, m1 ## H, m2 ## L, m2 ## H, m3 ## L, m3 ## H, m4 ## L, m4 ## H)

#if 1
/* SHA3/CE accelerated: aws graviton3: 6.05 c/B */
#define xar_(d,s1,s2,r) xar d.2d,s1.2d,s2.2d,#(r)
#else
/* Regular AvdSIMD: aws graviton3: 6.06 c/B */
#define xar_(d,s1,s2,r) \
        eor RTMP0L.16b, s1.16b, s2.16b; \
        shl d.2d, RTMP0L.2d, #(64-r); \
        sri d.2d, RTMP0L.2d, #(r);
#endif

#define G(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, ml, mh, ROR_A, ROR_B) \
        add r1l.2d, r1l.2d, ml.2d; \
          add r1h.2d, r1h.2d, mh.2d; \
        add r1l.2d, r1l.2d, r2l.2d; \
          add r1h.2d, r1h.2d, r2h.2d; \
        xar_(r4l, r4l, r1l, (ROR_A)); \
          xar_(r4h, r4h, r1h, (ROR_A)); \
        add r3l.2d, r3l.2d, r4l.2d; \
          add r3h.2d, r3h.2d, r4h.2d; \
        xar_(r2l, r2l, r3l, (ROR_B)); \
          xar_(r2h, r2h, r3h, (ROR_B))

#define G1(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, ml, mh) \
        G(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, ml, mh, 32, 24)

#define G2(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, ml, mh) \
        G(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, ml, mh, 16, 63)

#define DIAGONALIZE(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, new_r2l, new_r4l) \
        ext new_r2l.16b, r2l.16b, r2h.16b, #8; \
        ext r2h.16b, r2h.16b, r2l.16b, #8; \
        /* r3l <-> r3h */ \
        ext new_r4l.16b, r4h.16b, r4l.16b, #8; \
        ext r4h.16b, r4l.16b, r4h.16b, #8;

#define UNDIAGONALIZE(r1l, r1h, r2l, r2h, r3l, r3h, r4l, r4h, new_r2l, new_r4l) \
        ext new_r2l.16b, r2h.16b, r2l.16b, #8; \
        ext r2h.16b, r2l.16b, r2h.16b, #8; \
        /* r3l <-> r3h */ \
        ext new_r4l.16b, r4l.16b, r4h.16b, #8; \
        ext r4h.16b, r4h.16b, r4l.16b, #8;

#define ROUND(r, m1, m2, m3, m4) \
        G1(ROW1L, ROW1H, ROW2L, ROW2H, ROW3L, ROW3H, ROW4L, ROW4H, m1 ## L, m1 ## H); \
        G2(ROW1L, ROW1H, ROW2L, ROW2H, ROW3L, ROW3H, ROW4L, ROW4H, m2 ## L, m2 ## H); \
        DIAGONALIZE(ROW1L, ROW1H, ROW2L, ROW2H, ROW3L, ROW3H, ROW4L, ROW4H, m1 ## L, m1 ## H); \
        G1(ROW1L, ROW1H, m1 ## L, ROW2H, ROW3H, ROW3L, m1 ## H, ROW4H, m3 ## L, m3 ## H); \
        G2(ROW1L, ROW1H, m1 ## L, ROW2H, ROW3H, ROW3L, m1 ## H, ROW4H, m4 ## L, m4 ## H); \
        UNDIAGONALIZE(ROW1L, ROW1H, m1 ## L, ROW2H, ROW3H, ROW3L, m1 ## H, ROW4H, ROW2L, ROW4L);

ELF(.type blake2b_data,@object;)
blake2b_data:
.align 4
.Liv:
        .quad 0x6a09e667f3bcc908, 0xbb67ae8584caa73b
        .quad 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1
        .quad 0x510e527fade682d1, 0x9b05688c2b3e6c1f
        .quad 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179

.align 4
.globl _gcry_blake2b_transform_armv8_ce
ELF(.type _gcry_blake2b_transform_armv8_ce,@function;)
_gcry_blake2b_transform_armv8_ce:
        /* input:
        *	x0: state
        *	x1: blks
        *	x2: num_blks
        */
        CFI_STARTPROC();
        add RSTATET, RSTATE, STATE_T;
        VPUSH_ABI;

        ldp ADDR0, ADDR1, [RSTATET];
        GET_LOCAL_POINTER(RIV, .Liv);
        adds ADDR0, ADDR0, #128;
        adc ADDR1, ADDR1, xzr;
        stp ADDR0, ADDR1, [RSTATET];

        ld1 { ROW3L.16b-ROW4H.16b }, [RIV];
        ld1 { RTMP0L.16b-RTMP0H.16b }, [RSTATET];
        ld1 { ROW1L.16b-ROW2H.16b }, [RSTATEH];

        eor ROW4L.16b, ROW4L.16b, RTMP0L.16b;
        eor ROW4H.16b, ROW4H.16b, RTMP0H.16b;

.Loop:
        ld1 { M_1_0.16b-M_7_6.16b }, [RINBLKS], #64;
        ld1 { M_9_8.16b-M_15_14.16b }, [RINBLKS];
        sub RINBLKS, RINBLKS, #64;
        sub RNBLKS, RNBLKS, #1;

        LOAD_MSG(0, MA1, MA2, MA3, MA4);
        ROUND(0, MA1, MA2, MA3, MA4);
        LOAD_MSG(1, MA1, MA2, MA3, MA4);
        ROUND(1, MA1, MA2, MA3, MA4);
        LOAD_MSG(2, MA1, MA2, MA3, MA4);
        ROUND(2, MA1, MA2, MA3, MA4);
        LOAD_MSG(3, MA1, MA2, MA3, MA4);
        ROUND(3, MA1, MA2, MA3, MA4);
        LOAD_MSG(4, MA1, MA2, MA3, MA4);
        ROUND(4, MA1, MA2, MA3, MA4);
        LOAD_MSG(5, MA1, MA2, MA3, MA4);
        ROUND(5, MA1, MA2, MA3, MA4);
        LOAD_MSG(6, MA1, MA2, MA3, MA4);
        ROUND(6, MA1, MA2, MA3, MA4);
        LOAD_MSG(7, MA1, MA2, MA3, MA4);
        ROUND(7, MA1, MA2, MA3, MA4);
        LOAD_MSG(8, MA1, MA2, MA3, MA4);
        ROUND(8, MA1, MA2, MA3, MA4);
        LOAD_MSG(9, MA1, MA2, MA3, MA4);
        ROUND(9, MA1, MA2, MA3, MA4);
        LOAD_MSG(10, MA1, MA2, MA3, MA4);
        ROUND(10, MA1, MA2, MA3, MA4);
        LOAD_MSG(11, MA1, MA2, MA3, MA4);
        ROUND(11, MA1, MA2, MA3, MA4);
        cbz RNBLKS, .Loop_end;

        LOAD_MSG(1, MA1, MA2, MA3, MA4);

        ldp ADDR0, ADDR1, [RSTATET];
        add RINBLKS, RINBLKS, #128;
        adds ADDR0, ADDR0, #128;
        adc ADDR1, ADDR1, xzr;
        stp ADDR0, ADDR1, [RSTATET];

        ld1 { RTMP0L.16b-RTMP1H.16b }, [RSTATEH];

        eor ROW1L.16b, ROW1L.16b, ROW3L.16b;
        eor ROW1H.16b, ROW1H.16b, ROW3H.16b;
        eor ROW2L.16b, ROW2L.16b, ROW4L.16b;
        eor ROW2H.16b, ROW2H.16b, ROW4H.16b;

        ld1 { ROW3L.16b-ROW4H.16b }, [RIV];

        eor ROW1L.16b, ROW1L.16b, RTMP0L.16b;
        eor ROW1H.16b, ROW1H.16b, RTMP0H.16b;
        ld1 { RTMP0L.16b-RTMP0H.16b }, [RSTATET];
        eor ROW2L.16b, ROW2L.16b, RTMP1L.16b;
        eor ROW2H.16b, ROW2H.16b, RTMP1H.16b;

        eor ROW4L.16b, ROW4L.16b, RTMP0L.16b;
        eor ROW4H.16b, ROW4H.16b, RTMP0H.16b;

        st1 { ROW1L.16b-ROW2H.16b }, [RSTATEH];

        b .Loop;

.Loop_end:
        ld1 { RTMP0L.16b-RTMP1H.16b }, [RSTATEH];

        eor ROW1L.16b, ROW1L.16b, ROW3L.16b;
                CLEAR_REG(ROW3L);
        eor ROW1H.16b, ROW1H.16b, ROW3H.16b;
                CLEAR_REG(ROW3H);
        eor ROW2L.16b, ROW2L.16b, ROW4L.16b;
                CLEAR_REG(ROW4L);
        eor ROW2H.16b, ROW2H.16b, ROW4H.16b;
                CLEAR_REG(ROW4H);

        eor ROW1L.16b, ROW1L.16b, RTMP0L.16b;
                CLEAR_REG(RTMP0L);
        eor ROW1H.16b, ROW1H.16b, RTMP0H.16b;
                CLEAR_REG(RTMP0H);
        eor ROW2L.16b, ROW2L.16b, RTMP1L.16b;
                CLEAR_REG(RTMP1L);
        eor ROW2H.16b, ROW2H.16b, RTMP1H.16b;
                CLEAR_REG(RTMP1H);
        st1 { ROW1L.16b-ROW2H.16b }, [RSTATEH];
                CLEAR_REG(ROW1L);
                CLEAR_REG(ROW1H);
                CLEAR_REG(ROW2L);
                CLEAR_REG(ROW2H);

        VPOP_ABI;
        mov x0, #0;
        ret_spec_stop;
        CFI_ENDPROC();
#if 0
        addq $128, (STATE_T + 0)(RSTATE);
        adcq $0, (STATE_T + 8)(RSTATE);

        vbroadcasti128 .Lshuf_ror16 rRIP, R16;
        vbroadcasti128 .Lshuf_ror24 rRIP, R24;

        vmovdqa .Liv+(0 * 8) rRIP, ROW3;
        vmovdqa .Liv+(4 * 8) rRIP, ROW4;

        vmovdqu (STATE_H + 0 * 8)(RSTATE), ROW1;
        vmovdqu (STATE_H + 4 * 8)(RSTATE), ROW2;

        vpxor (STATE_T)(RSTATE), ROW4, ROW4;

        LOAD_MSG(0, MA1, MA2, MA3, MA4);
        LOAD_MSG(1, MA1, MA2, MA3, MA4);

.Loop:
        ROUND(0, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(2, MA1, MA2, MA3, MA4);
        ROUND(1, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(3, MA1, MA2, MA3, MA4);
        ROUND(2, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(4, MA1, MA2, MA3, MA4);
        ROUND(3, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(5, MA1, MA2, MA3, MA4);
        ROUND(4, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(6, MA1, MA2, MA3, MA4);
        ROUND(5, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(7, MA1, MA2, MA3, MA4);
        ROUND(6, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(8, MA1, MA2, MA3, MA4);
        ROUND(7, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(9, MA1, MA2, MA3, MA4);
        ROUND(8, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(10, MA1, MA2, MA3, MA4);
        ROUND(9, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(11, MA1, MA2, MA3, MA4);
        sub $1, RNBLKS;
        jz .Loop_end;

        lea 128(RINBLKS), RINBLKS;
        addq $128, (STATE_T + 0)(RSTATE);
        adcq $0, (STATE_T + 8)(RSTATE);

        ROUND(10, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(0, MA1, MA2, MA3, MA4);
        ROUND(11, MA1, MA2, MA3, MA4);
                                      LOAD_MSG(1, MA1, MA2, MA3, MA4);

        vpxor ROW3, ROW1, ROW1;
        vpxor ROW4, ROW2, ROW2;

        vmovdqa .Liv+(0 * 8) rRIP, ROW3;
        vmovdqa .Liv+(4 * 8) rRIP, ROW4;

        vpxor (STATE_H + 0 * 8)(RSTATE), ROW1, ROW1;
        vpxor (STATE_H + 4 * 8)(RSTATE), ROW2, ROW2;

        vmovdqu ROW1, (STATE_H + 0 * 8)(RSTATE);
        vmovdqu ROW2, (STATE_H + 4 * 8)(RSTATE);

        vpxor (STATE_T)(RSTATE), ROW4, ROW4;

        jmp .Loop;

.Loop_end:
        ROUND(10, MA1, MA2, MA3, MA4);
        ROUND(11, MA1, MA2, MA3, MA4);

        vpxor ROW3, ROW1, ROW1;
        vpxor ROW4, ROW2, ROW2;
        vpxor (STATE_H + 0 * 8)(RSTATE), ROW1, ROW1;
        vpxor (STATE_H + 4 * 8)(RSTATE), ROW2, ROW2;

        vmovdqu ROW1, (STATE_H + 0 * 8)(RSTATE);
        vmovdqu ROW2, (STATE_H + 4 * 8)(RSTATE);

        xor %eax, %eax;
        vzeroall;
#endif
ELF(.size _gcry_blake2b_transform_armv8_ce,
    .-_gcry_blake2b_transform_armv8_ce;)

#endif /*__AARCH64EL__*/
