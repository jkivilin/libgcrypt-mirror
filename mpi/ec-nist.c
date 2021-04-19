/* ec-nist.c -  NIST optimized elliptic curve functions
 * Copyright (C) 2021 Jussi Kivilinna <jussi.kivilinna@iki.fi>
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
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#include "mpi-internal.h"
#include "longlong.h"
#include "g10lib.h"
#include "context.h"
#include "ec-context.h"


#if BYTES_PER_MPI_LIMB == 8

/* 64-bit limb definitions for 64-bit architectures.  */

#define LIMBS_PER_LIMB64 1
#define LOAD64(x, pos) ((x)[pos])
#define STORE64(x, pos, v) ((x)[pos] = (mpi_limb_t)(v))
#define LIMB_TO64(v) ((mpi_limb_t)(v))
#define LIMB_FROM64(v) ((mpi_limb_t)(v))
#define LIMB_FILL64(v) ((mpi_limb_t)(v))
#define HIBIT_LIMB64(v) ((mpi_limb_t)(v) >> (63))
#define HI32_LIMB64(v) ((mpi_limb_t)(v) >> 32)
#define LO32_LIMB64(v) ((u32)(v))

typedef mpi_limb_t mpi_limb64_t;

static inline u32
LOAD32(mpi_ptr_t x, unsigned int pos)
{
  unsigned int shr = (pos % 2) * 32;
  return (x[pos / 2] >> shr) & 0xffffffff;
}

static inline mpi_limb64_t
LIMB64_FROM2x32(u32 hi, u32 lo)
{
  mpi_limb64_t v = hi;
  return (v << 32) | lo;
}


/* x86-64 addition/subtraction helpers.  */
#if defined (__x86_64__) && defined(HAVE_CPU_ARCH_X86) && __GNUC__ >= 4

#define ADD3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("addq %8, %2\n" \
	   "adcq %7, %1\n" \
	   "adcq %6, %0\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B2)), \
	     "1" ((mpi_limb_t)(B1)), \
	     "2" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB3_LIMB64(A3, A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("subq %8, %2\n" \
	   "sbbq %7, %1\n" \
	   "sbbq %6, %0\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B2)), \
	     "1" ((mpi_limb_t)(B1)), \
	     "2" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("addq %11, %3\n" \
	   "adcq %10, %2\n" \
	   "adcq %9, %1\n" \
	   "adcq %8, %0\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B3)), \
	     "1" ((mpi_limb_t)(B2)), \
	     "2" ((mpi_limb_t)(B1)), \
	     "3" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("subq %11, %3\n" \
	   "sbbq %10, %2\n" \
	   "sbbq %9, %1\n" \
	   "sbbq %8, %0\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B3)), \
	     "1" ((mpi_limb_t)(B2)), \
	     "2" ((mpi_limb_t)(B1)), \
	     "3" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("addq %14, %4\n" \
	   "adcq %13, %3\n" \
	   "adcq %12, %2\n" \
	   "adcq %11, %1\n" \
	   "adcq %10, %0\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B4)), \
	     "1" ((mpi_limb_t)(B3)), \
	     "2" ((mpi_limb_t)(B2)), \
	     "3" ((mpi_limb_t)(B1)), \
	     "4" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C4)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("subq %14, %4\n" \
	   "sbbq %13, %3\n" \
	   "sbbq %12, %2\n" \
	   "sbbq %11, %1\n" \
	   "sbbq %10, %0\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B4)), \
	     "1" ((mpi_limb_t)(B3)), \
	     "2" ((mpi_limb_t)(B2)), \
	     "3" ((mpi_limb_t)(B1)), \
	     "4" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C4)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("addq %20, %6\n" \
	   "adcq %19, %5\n" \
	   "adcq %18, %4\n" \
	   "adcq %17, %3\n" \
	   "adcq %16, %2\n" \
	   "adcq %15, %1\n" \
	   "adcq %14, %0\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B6)), \
	     "1" ((mpi_limb_t)(B5)), \
	     "2" ((mpi_limb_t)(B4)), \
	     "3" ((mpi_limb_t)(B3)), \
	     "4" ((mpi_limb_t)(B2)), \
	     "5" ((mpi_limb_t)(B1)), \
	     "6" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C6)), \
	     "g" ((mpi_limb_t)(C5)), \
	     "g" ((mpi_limb_t)(C4)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("subq %20, %6\n" \
	   "sbbq %19, %5\n" \
	   "sbbq %18, %4\n" \
	   "sbbq %17, %3\n" \
	   "sbbq %16, %2\n" \
	   "sbbq %15, %1\n" \
	   "sbbq %14, %0\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B6)), \
	     "1" ((mpi_limb_t)(B5)), \
	     "2" ((mpi_limb_t)(B4)), \
	     "3" ((mpi_limb_t)(B3)), \
	     "4" ((mpi_limb_t)(B2)), \
	     "5" ((mpi_limb_t)(B1)), \
	     "6" ((mpi_limb_t)(B0)), \
	     "g" ((mpi_limb_t)(C6)), \
	     "g" ((mpi_limb_t)(C5)), \
	     "g" ((mpi_limb_t)(C4)), \
	     "g" ((mpi_limb_t)(C3)), \
	     "g" ((mpi_limb_t)(C2)), \
	     "g" ((mpi_limb_t)(C1)), \
	     "g" ((mpi_limb_t)(C0)) \
	   : "cc")

#endif /* __x86_64__ */


/* ARM AArch64 addition/subtraction helpers.  */
#if defined (__aarch64__) && defined(HAVE_CPU_ARCH_ARM) && __GNUC__ >= 4

#define ADD3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("adds %2, %5, %8\n" \
	   "adcs %1, %4, %7\n" \
	   "adc  %0, %3, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("subs %2, %5, %8\n" \
	   "sbcs %1, %4, %7\n" \
	   "sbc  %0, %3, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("adds %3, %7, %11\n" \
	   "adcs %2, %6, %10\n" \
	   "adcs %1, %5, %9\n" \
	   "adc  %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("subs %3, %7, %11\n" \
	   "sbcs %2, %6, %10\n" \
	   "sbcs %1, %5, %9\n" \
	   "sbc  %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("adds %4, %9, %14\n" \
	   "adcs %3, %8, %13\n" \
	   "adcs %2, %7, %12\n" \
	   "adcs %1, %6, %11\n" \
	   "adc  %0, %5, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("subs %4, %9, %14\n" \
	   "sbcs %3, %8, %13\n" \
	   "sbcs %2, %7, %12\n" \
	   "sbcs %1, %6, %11\n" \
	   "sbc  %0, %5, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("adds %6, %13, %20\n" \
	   "adcs %5, %12, %19\n" \
	   "adcs %4, %11, %18\n" \
	   "adcs %3, %10, %17\n" \
	   "adcs %2, %9, %16\n" \
	   "adcs %1, %8, %15\n" \
	   "adc  %0, %7, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B6)), \
	     "r" ((mpi_limb_t)(B5)), \
	     "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("subs %6, %13, %20\n" \
	   "sbcs %5, %12, %19\n" \
	   "sbcs %4, %11, %18\n" \
	   "sbcs %3, %10, %17\n" \
	   "sbcs %2, %9, %16\n" \
	   "sbcs %1, %8, %15\n" \
	   "sbc  %0, %7, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B6)), \
	     "r" ((mpi_limb_t)(B5)), \
	     "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#endif /* __aarch64__ */


/* PowerPC64 addition/subtraction helpers.  */
#if defined (__powerpc__) && defined(HAVE_CPU_ARCH_PPC) && __GNUC__ >= 4

#define ADD3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("addc %2, %5, %8\n" \
	   "adde %1, %4, %7\n" \
	   "adde %0, %3, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("subfc %2, %5, %8\n" \
	   "subfe %1, %4, %7\n" \
	   "subfe  %0, %3, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("addc %3, %7, %11\n" \
	   "adde %2, %6, %10\n" \
	   "adde %1, %5, %9\n" \
	   "adde %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("subfc %3, %7, %11\n" \
	   "subfe %2, %6, %10\n" \
	   "subfe %1, %5, %9\n" \
	   "subfe  %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("addc %4, %9, %14\n" \
	   "adde %3, %8, %13\n" \
	   "adde %2, %7, %12\n" \
	   "adde %1, %6, %11\n" \
	   "adde %0, %5, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("subfc %4, %9, %14\n" \
	   "subfe %3, %8, %13\n" \
	   "subfe %2, %7, %12\n" \
	   "subfe %1, %6, %11\n" \
	   "subfe  %0, %5, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("addc %6, %13, %20\n" \
	   "adde %5, %12, %19\n" \
	   "adde %4, %11, %18\n" \
	   "adde %3, %10, %17\n" \
	   "adde %2, %9, %16\n" \
	   "adde %1, %8, %15\n" \
	   "adde %0, %7, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B6)), \
	     "r" ((mpi_limb_t)(B5)), \
	     "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("subfc %6, %13, %20\n" \
	   "subfe %5, %12, %19\n" \
	   "subfe %4, %11, %18\n" \
	   "subfe %3, %10, %17\n" \
	   "subfe %2, %9, %16\n" \
	   "subfe %1, %8, %15\n" \
	   "subfe %0, %7, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B6)), \
	     "r" ((mpi_limb_t)(B5)), \
	     "r" ((mpi_limb_t)(B4)), \
	     "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#endif /* __powerpc__ */


/* s390x/zSeries addition/subtraction helpers.  */
#if defined (__s390x__) && defined(HAVE_CPU_ARCH_S390X) && __GNUC__ >= 4

#define ADD3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("algr %2, %8\n" \
	   "alcgr %1, %7\n" \
	   "alcgr %0, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B2)), \
	     "1" ((mpi_limb_t)(B1)), \
	     "2" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB3_LIMB64(A3, A2, A1, A0, B2, B1, B0, C2, C1, C0) \
  __asm__ ("slgr %2, %8\n" \
	   "slbgr %1, %7\n" \
	   "slbgr %0, %6\n" \
	   : "=r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B2)), \
	     "1" ((mpi_limb_t)(B1)), \
	     "2" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("algr %3, %11\n" \
	   "alcgr %2, %10\n" \
	   "alcgr %1, %9\n" \
	   "alcgr %0, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B3)), \
	     "1" ((mpi_limb_t)(B2)), \
	     "2" ((mpi_limb_t)(B1)), \
	     "3" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("slgr %3, %11\n" \
	   "slbgr %2, %10\n" \
	   "slbgr %1, %9\n" \
	   "slbgr %0, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B3)), \
	     "1" ((mpi_limb_t)(B2)), \
	     "2" ((mpi_limb_t)(B1)), \
	     "3" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("algr %4, %14\n" \
	   "alcgr %3, %13\n" \
	   "alcgr %2, %12\n" \
	   "alcgr %1, %11\n" \
	   "alcgr %0, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B4)), \
	     "1" ((mpi_limb_t)(B3)), \
	     "2" ((mpi_limb_t)(B2)), \
	     "3" ((mpi_limb_t)(B1)), \
	     "4" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) \
  __asm__ ("slgr %4, %14\n" \
	   "slbgr %3, %13\n" \
	   "slbgr %2, %12\n" \
	   "slbgr %1, %11\n" \
	   "slbgr %0, %10\n" \
	   : "=r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B4)), \
	     "1" ((mpi_limb_t)(B3)), \
	     "2" ((mpi_limb_t)(B2)), \
	     "3" ((mpi_limb_t)(B1)), \
	     "4" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define ADD7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("algr %6, %20\n" \
	   "alcgr %5, %19\n" \
	   "alcgr %4, %18\n" \
	   "alcgr %3, %17\n" \
	   "alcgr %2, %16\n" \
	   "alcgr %1, %15\n" \
	   "alcgr %0, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B6)), \
	     "1" ((mpi_limb_t)(B5)), \
	     "2" ((mpi_limb_t)(B4)), \
	     "3" ((mpi_limb_t)(B3)), \
	     "4" ((mpi_limb_t)(B2)), \
	     "5" ((mpi_limb_t)(B1)), \
	     "6" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) \
  __asm__ ("slgr %6, %20\n" \
	   "slbgr %5, %19\n" \
	   "slbgr %4, %18\n" \
	   "slbgr %3, %17\n" \
	   "slbgr %2, %16\n" \
	   "slbgr %1, %15\n" \
	   "slbgr %0, %14\n" \
	   : "=r" (A6), \
	     "=&r" (A5), \
	     "=&r" (A4), \
	     "=&r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "0" ((mpi_limb_t)(B6)), \
	     "1" ((mpi_limb_t)(B5)), \
	     "2" ((mpi_limb_t)(B4)), \
	     "3" ((mpi_limb_t)(B3)), \
	     "4" ((mpi_limb_t)(B2)), \
	     "5" ((mpi_limb_t)(B1)), \
	     "6" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C6)), \
	     "r" ((mpi_limb_t)(C5)), \
	     "r" ((mpi_limb_t)(C4)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#endif /* __x86_64__ */


/* Common 64-bit arch addition/subtraction macros.  */

#define ADD2_LIMB64(A1, A0, B1, B0, C1, C0) \
  add_ssaaaa(A1, A0, B1, B0, C1, C0)

#define SUB2_LIMB64(A1, A0, B1, B0, C1, C0) \
  sub_ddmmss(A1, A0, B1, B0, C1, C0)

#endif /* BYTES_PER_MPI_LIMB == 8 */


#if BYTES_PER_MPI_LIMB == 4

/* 64-bit limb definitions for 32-bit architectures.  */

#define LIMBS_PER_LIMB64 2
#define LIMB_FROM64(v) ((v).lo)
#define HIBIT_LIMB64(v) ((v).hi >> (BITS_PER_MPI_LIMB - 1))
#define HI32_LIMB64(v) ((v).hi)
#define LO32_LIMB64(v) ((v).lo)
#define LOAD32(x, pos) ((x)[pos])

typedef struct
{
  mpi_limb_t lo;
  mpi_limb_t hi;
} mpi_limb64_t;

static inline mpi_limb64_t
LOAD64(const mpi_ptr_t x, unsigned int pos)
{
  mpi_limb64_t v;
  v.lo = x[pos * 2 + 0];
  v.hi = x[pos * 2 + 1];
  return v;
}

static inline void
STORE64(mpi_ptr_t x, unsigned int pos, mpi_limb64_t v)
{
  x[pos * 2 + 0] = v.lo;
  x[pos * 2 + 1] = v.hi;
}

static inline mpi_limb64_t
LIMB_TO64(mpi_limb_t x)
{
  mpi_limb64_t v;
  v.lo = x;
  v.hi = 0;
  return v;
}

static inline mpi_limb64_t
LIMB_FILL64(mpi_limb_t x)
{
  mpi_limb64_t v;
  v.lo = x;
  v.hi = x;
  return v;
}

static inline mpi_limb64_t
LIMB64_FROM2x32(mpi_limb_t hi, mpi_limb_t lo)
{
  mpi_limb64_t v;
  v.lo = lo;
  v.hi = hi;
  return v;
}


/* i386 addition/subtraction helpers.  */
#if defined (__i386__) && defined(HAVE_CPU_ARCH_X86) && __GNUC__ >= 4

#define ADD4_LIMB32(a3, a2, a1, a0, b3, b2, b1, b0, c3, c2, c1, c0) \
  __asm__ ("addl %11, %3\n" \
	   "adcl %10, %2\n" \
	   "adcl %9, %1\n" \
	   "adcl %8, %0\n" \
	   : "=r" (a3), \
	     "=&r" (a2), \
	     "=&r" (a1), \
	     "=&r" (a0) \
	   : "0" ((mpi_limb_t)(b3)), \
	     "1" ((mpi_limb_t)(b2)), \
	     "2" ((mpi_limb_t)(b1)), \
	     "3" ((mpi_limb_t)(b0)), \
	     "g" ((mpi_limb_t)(c3)), \
	     "g" ((mpi_limb_t)(c2)), \
	     "g" ((mpi_limb_t)(c1)), \
	     "g" ((mpi_limb_t)(c0)) \
	   : "cc")

#define SUB4_LIMB32(a3, a2, a1, a0, b3, b2, b1, b0, c3, c2, c1, c0) \
  __asm__ ("subl %11, %3\n" \
	   "sbbl %10, %2\n" \
	   "sbbl %9, %1\n" \
	   "sbbl %8, %0\n" \
	   : "=r" (a3), \
	     "=&r" (a2), \
	     "=&r" (a1), \
	     "=&r" (a0) \
	   : "0" ((mpi_limb_t)(b3)), \
	     "1" ((mpi_limb_t)(b2)), \
	     "2" ((mpi_limb_t)(b1)), \
	     "3" ((mpi_limb_t)(b0)), \
	     "g" ((mpi_limb_t)(c3)), \
	     "g" ((mpi_limb_t)(c2)), \
	     "g" ((mpi_limb_t)(c1)), \
	     "g" ((mpi_limb_t)(c0)) \
	   : "cc")

#endif /* __i386__ */


/* ARM addition/subtraction helpers.  */
#ifdef HAVE_COMPATIBLE_GCC_ARM_PLATFORM_AS

#define ADD4_LIMB32(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("adds %3, %7, %11\n" \
	   "adcs %2, %6, %10\n" \
	   "adcs %1, %5, %9\n" \
	   "adc  %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#define SUB4_LIMB32(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) \
  __asm__ ("subs %3, %7, %11\n" \
	   "sbcs %2, %6, %10\n" \
	   "sbcs %1, %5, %9\n" \
	   "sbc  %0, %4, %8\n" \
	   : "=r" (A3), \
	     "=&r" (A2), \
	     "=&r" (A1), \
	     "=&r" (A0) \
	   : "r" ((mpi_limb_t)(B3)), \
	     "r" ((mpi_limb_t)(B2)), \
	     "r" ((mpi_limb_t)(B1)), \
	     "r" ((mpi_limb_t)(B0)), \
	     "r" ((mpi_limb_t)(C3)), \
	     "r" ((mpi_limb_t)(C2)), \
	     "r" ((mpi_limb_t)(C1)), \
	     "r" ((mpi_limb_t)(C0)) \
	   : "cc")

#endif /* HAVE_COMPATIBLE_GCC_ARM_PLATFORM_AS */

/* Common 32-bit arch addition/subtraction macros.  */

#if defined(ADD4_LIMB32)
/* A[0..1] = B[0..1] + C[0..1] */
#define ADD2_LIMB64(A1, A0, B1, B0, C1, C0) \
	ADD4_LIMB32(A1.hi, A1.lo, A0.hi, A0.lo, \
		    B1.hi, B1.lo, B0.hi, B0.lo, \
		    C1.hi, C1.lo, C0.hi, C0.lo)
#endif

#if defined(SUB4_LIMB32)
/* A[0..1] = B[0..1] - C[0..1] */
#define SUB2_LIMB64(A1, A0, B1, B0, C1, C0) \
	SUB4_LIMB32(A1.hi, A1.lo, A0.hi, A0.lo, \
		    B1.hi, B1.lo, B0.hi, B0.lo, \
		    C1.hi, C1.lo, C0.hi, C0.lo)
#endif

#ifndef ADD2_LIMB64
/* A[0..1] = B[0..1] + C[0..1] */
#define ADD2_LIMB64(A1, A0, B1, B0, C1, C0) do { \
    mpi_limb_t __carry2_0, __carry2_1; \
    add_ssaaaa(__carry2_0, A0.lo, 0, B0.lo, 0, C0.lo); \
    add_ssaaaa(__carry2_1, A0.hi, 0, B0.hi, 0, C0.hi); \
    add_ssaaaa(__carry2_1, A0.hi, __carry2_1, A0.hi, 0, __carry2_0); \
    add_ssaaaa(A1.hi, A1.lo, B1.hi, B1.lo, C1.hi, C1.lo); \
    add_ssaaaa(A1.hi, A1.lo, A1.hi, A1.lo, 0, __carry2_1); \
  } while (0)
#endif

#ifndef SUB2_LIMB64
/* A[0..1] = B[0..1] - C[0..1] */
#define SUB2_LIMB64(A1, A0, B1, B0, C1, C0) do { \
    mpi_limb_t __borrow2_0, __borrow2_1; \
    sub_ddmmss(__borrow2_0, A0.lo, 0, B0.lo, 0, C0.lo); \
    sub_ddmmss(__borrow2_1, A0.hi, 0, B0.hi, 0, C0.hi); \
    sub_ddmmss(__borrow2_1, A0.hi, __borrow2_1, A0.hi, 0, -__borrow2_0); \
    sub_ddmmss(A1.hi, A1.lo, B1.hi, B1.lo, C1.hi, C1.lo); \
    sub_ddmmss(A1.hi, A1.lo, A1.hi, A1.lo, 0, -__borrow2_1); \
  } while (0)
#endif

#endif /* BYTES_PER_MPI_LIMB == 4 */


/* Common definitions.  */
#define BITS_PER_MPI_LIMB64 (BITS_PER_MPI_LIMB * LIMBS_PER_LIMB64)
#define BYTES_PER_MPI_LIMB64 (BYTES_PER_MPI_LIMB * LIMBS_PER_LIMB64)


/* Common addition/subtraction macros.  */

#ifndef ADD3_LIMB64
/* A[0..2] = B[0..2] + C[0..2] */
#define ADD3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) do { \
    mpi_limb64_t __carry3; \
    ADD2_LIMB64(__carry3, A0, zero, B0, zero, C0); \
    ADD2_LIMB64(A2, A1, B2, B1, C2, C1); \
    ADD2_LIMB64(A2, A1, A2, A1, zero, __carry3); \
  } while (0)
#endif

#ifndef ADD4_LIMB64
/* A[0..3] = B[0..3] + C[0..3] */
#define ADD4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) do { \
    mpi_limb64_t __carry4; \
    ADD3_LIMB64(__carry4, A1, A0, zero, B1, B0, zero, C1, C0); \
    ADD2_LIMB64(A3, A2, B3, B2, C3, C2); \
    ADD2_LIMB64(A3, A2, A3, A2, zero, __carry4); \
  } while (0)
#endif

#ifndef ADD5_LIMB64
/* A[0..4] = B[0..4] + C[0..4] */
#define ADD5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __carry5; \
    ADD4_LIMB64(__carry5, A2, A1, A0, zero, B2, B1, B0, zero, C2, C1, C0); \
    ADD2_LIMB64(A4, A3, B4, B3, C4, C3); \
    ADD2_LIMB64(A4, A3, A4, A3, zero, __carry5); \
  } while (0)
#endif

#ifndef ADD6_LIMB64
/* A[0..5] = B[0..5] + C[0..5] */
#define ADD6_LIMB64(A5, A4, A3, A2, A1, A0, B5, B4, B3, B2, B1, B0, \
                    C5, C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __carry6; \
    ADD5_LIMB64(__carry6, A3, A2, A1, A0, zero, B3, B2, B1, B0, \
		zero, C3, C2, C1, C0); \
    ADD2_LIMB64(A5, A4, B5, B4, C5, C4); \
    ADD2_LIMB64(A5, A4, A5, A4, zero, __carry6); \
  } while (0)
#endif

#ifndef ADD7_LIMB64
/* A[0..6] = B[0..6] + C[0..6] */
#define ADD7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __carry7; \
    ADD6_LIMB64(__carry7, A4, A3, A2, A1, A0, zero, B4, B3, B2, B1, B0, \
		zero, C4, C3, C2, C1, C0); \
    ADD2_LIMB64(A6, A5, B6, B5, C6, C5); \
    ADD2_LIMB64(A6, A5, A6, A5, zero, __carry7); \
  } while (0)
#endif

#ifndef SUB3_LIMB64
/* A[0..2] = B[0..2] - C[0..2] */
#define SUB3_LIMB64(A2, A1, A0, B2, B1, B0, C2, C1, C0) do { \
    mpi_limb64_t __borrow3; \
    SUB2_LIMB64(__borrow3, A0, zero, B0, zero, C0); \
    SUB2_LIMB64(A2, A1, B2, B1, C2, C1); \
    SUB2_LIMB64(A2, A1, A2, A1, zero, LIMB_TO64(-LIMB_FROM64(__borrow3))); \
  } while (0)
#endif

#ifndef SUB4_LIMB64
/* A[0..3] = B[0..3] - C[0..3] */
#define SUB4_LIMB64(A3, A2, A1, A0, B3, B2, B1, B0, C3, C2, C1, C0) do { \
    mpi_limb64_t __borrow4; \
    SUB3_LIMB64(__borrow4, A1, A0, zero, B1, B0, zero, C1, C0); \
    SUB2_LIMB64(A3, A2, B3, B2, C3, C2); \
    SUB2_LIMB64(A3, A2, A3, A2, zero, LIMB_TO64(-LIMB_FROM64(__borrow4))); \
  } while (0)
#endif

#ifndef SUB5_LIMB64
/* A[0..4] = B[0..4] - C[0..4] */
#define SUB5_LIMB64(A4, A3, A2, A1, A0, B4, B3, B2, B1, B0, \
                    C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __borrow5; \
    SUB4_LIMB64(__borrow5, A2, A1, A0, zero, B2, B1, B0, zero, C2, C1, C0); \
    SUB2_LIMB64(A4, A3, B4, B3, C4, C3); \
    SUB2_LIMB64(A4, A3, A4, A3, zero, LIMB_TO64(-LIMB_FROM64(__borrow5))); \
  } while (0)
#endif

#ifndef SUB6_LIMB64
/* A[0..5] = B[0..5] - C[0..5] */
#define SUB6_LIMB64(A5, A4, A3, A2, A1, A0, B5, B4, B3, B2, B1, B0, \
                    C5, C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __borrow6; \
    SUB5_LIMB64(__borrow6, A3, A2, A1, A0, zero, B3, B2, B1, B0, \
		zero, C3, C2, C1, C0); \
    SUB2_LIMB64(A5, A4, B5, B4, C5, C4); \
    SUB2_LIMB64(A5, A4, A5, A4, zero, LIMB_TO64(-LIMB_FROM64(__borrow6))); \
  } while (0)
#endif

#ifndef SUB7_LIMB64
/* A[0..6] = B[0..6] - C[0..6] */
#define SUB7_LIMB64(A6, A5, A4, A3, A2, A1, A0, B6, B5, B4, B3, B2, B1, B0, \
                    C6, C5, C4, C3, C2, C1, C0) do { \
    mpi_limb64_t __borrow7; \
    SUB6_LIMB64(__borrow7, A4, A3, A2, A1, A0, zero, B4, B3, B2, B1, B0, \
		zero, C4, C3, C2, C1, C0); \
    SUB2_LIMB64(A6, A5, B6, B5, C6, C5); \
    SUB2_LIMB64(A6, A5, A6, A5, zero, LIMB_TO64(-LIMB_FROM64(__borrow7))); \
  } while (0)
#endif


/* Helper functions.  */

static inline int
mpi_nbits_more_than (gcry_mpi_t w, unsigned int nbits)
{
  unsigned int nbits_nlimbs;
  mpi_limb_t wlimb;
  unsigned int n;

  nbits_nlimbs = (nbits + BITS_PER_MPI_LIMB - 1) / BITS_PER_MPI_LIMB;

  /* Note: Assumes that 'w' is normalized. */

  if (w->nlimbs > nbits_nlimbs)
    return 1;
  if (w->nlimbs < nbits_nlimbs)
    return 0;
  if ((nbits % BITS_PER_MPI_LIMB) == 0)
    return 0;

  wlimb = w->d[nbits_nlimbs - 1];
  if (wlimb == 0)
    log_bug ("mpi_nbits_more_than: input mpi not normalized\n");

  count_leading_zeros (n, wlimb);

  return (BITS_PER_MPI_LIMB - n) > (nbits % BITS_PER_MPI_LIMB);
}


/* Fast reduction routines for NIST curves.  */

void
_gcry_mpi_ec_nist192_mod (gcry_mpi_t w, mpi_ec_t ctx)
{
  const mpi_limb64_t zero = LIMB_TO64(0);
  mpi_ptr_t wp;
  mpi_ptr_t pp;
  mpi_size_t wsize = 192 / BITS_PER_MPI_LIMB64;
  mpi_limb64_t s[wsize + 1];
  mpi_limb64_t o[wsize + 1];

  MPN_NORMALIZE (w->d, w->nlimbs);
  if (mpi_nbits_more_than (w, 2 * 192))
    log_bug ("W must be less than m^2\n");

  RESIZE_AND_CLEAR_IF_NEEDED (w, wsize * 2 * LIMBS_PER_LIMB64);

  pp = ctx->p->d;
  wp = w->d;

  /* See "FIPS 186-4, D.2.1 Curve P-192". */

  s[0] = LOAD64(wp, 3);
  ADD3_LIMB64 (s[3],  s[2],          s[1],
	       zero,  zero,          LOAD64(wp, 3),
	       zero,  LOAD64(wp, 4), LOAD64(wp, 4));

  ADD4_LIMB64 (s[3],  s[2],          s[1],          s[0],
	       s[3],  s[2],          s[1],          s[0],
	       zero,  LOAD64(wp, 5), LOAD64(wp, 5), LOAD64(wp, 5));

  ADD4_LIMB64 (s[3],  s[2],          s[1],          s[0],
	       s[3],  s[2],          s[1],          s[0],
	       zero,  LOAD64(wp, 2), LOAD64(wp, 1), LOAD64(wp, 0));

  /* "mod p" */
  while (1)
    {
      SUB4_LIMB64 (o[3],  o[2],          o[1],          o[0],
		   s[3],  s[2],          s[1],          s[0],
		   zero,  LOAD64(pp, 2), LOAD64(pp, 1), LOAD64(pp, 0));

      if (LO32_LIMB64(o[3]) == 0)
	{
	  STORE64(wp, 0, o[0]);
	  STORE64(wp, 1, o[1]);
	  STORE64(wp, 2, o[2]);
	  break;
	}
      else if (LO32_LIMB64(o[3]) >> 31)
	{
	  STORE64(wp, 0, s[0]);
	  STORE64(wp, 1, s[1]);
	  STORE64(wp, 2, s[2]);
	  break;
	}
      else
	{
	  s[0] = o[0];
	  s[1] = o[1];
	  s[2] = o[2];
	  s[3] = o[3];
	}
    }

  w->nlimbs = 192 / BITS_PER_MPI_LIMB;
  MPN_NORMALIZE (wp, w->nlimbs);
}

void
_gcry_mpi_ec_nist224_mod (gcry_mpi_t w, mpi_ec_t ctx)
{
  const mpi_limb64_t zero = LIMB_TO64(0);
  mpi_ptr_t wp;
  mpi_ptr_t pp;
  mpi_size_t wsize = (224 + BITS_PER_MPI_LIMB64 - 1) / BITS_PER_MPI_LIMB64;
  mpi_limb64_t s[wsize];
  mpi_limb64_t d[wsize];
  int was_negative;

  MPN_NORMALIZE (w->d, w->nlimbs);
  if (mpi_nbits_more_than (w, 2 * 224))
    log_bug ("W must be less than m^2\n");

  RESIZE_AND_CLEAR_IF_NEEDED (w, wsize * 2 * LIMBS_PER_LIMB64);
  RESIZE_AND_CLEAR_IF_NEEDED (ctx->p, wsize * LIMBS_PER_LIMB64);

  pp = ctx->p->d;
  wp = w->d;

  /* See "FIPS 186-4, D.2.2 Curve P-224". */

  /* "S1 + S2" with 64-bit limbs:
   *     [0:A10]:[ A9: A8]:[ A7:0]:[0:0]
   *  +    [0:0]:[A13:A12]:[A11:0]:[0:0]
   *  => s[3]:s[2]:s[1]:s[0]
   */
  s[0] = zero;
  ADD3_LIMB64 (s[3], s[2], s[1],
	       LIMB64_FROM2x32(0, LOAD32(wp, 10)),
	       LOAD64(wp, 8 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 7), 0),
	       zero,
	       LOAD64(wp, 12 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 11), 0));

  /* "T + S1 + S2" */
  ADD4_LIMB64 (s[3], s[2], s[1], s[0],
	       s[3], s[2], s[1], s[0],
	       LIMB64_FROM2x32(0, LOAD32(wp, 6)),
	       LOAD64(wp, 4 / 2),
	       LOAD64(wp, 2 / 2),
	       LOAD64(wp, 0 / 2));

  /* "D1 + D2" with 64-bit limbs:
   *     [0:A13]:[A12:A11]:[A10: A9]:[ A8: A7]
   *  +    [0:0]:[  0:  0]:[  0:A13]:[A12:A11]
   *  => d[3]:d[2]:d[1]:d[0]
   */
  ADD4_LIMB64 (d[3], d[2], d[1], d[0],
	       LIMB64_FROM2x32(0, LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), LOAD32(wp, 11)),
	       LIMB64_FROM2x32(LOAD32(wp, 10), LOAD32(wp, 9)),
	       LIMB64_FROM2x32(LOAD32(wp, 8), LOAD32(wp, 7)),
	       zero,
	       zero,
	       LIMB64_FROM2x32(0, LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), LOAD32(wp, 11)));

  /* "T + S1 + S2 - D1 - D2" */
  SUB4_LIMB64 (s[3], s[2], s[1], s[0],
	       s[3], s[2], s[1], s[0],
	       d[3], d[2], d[1], d[0]);

  /* "mod p" */
  was_negative = 0;
  while (HIBIT_LIMB64 (s[3]) != 0)
    {
      /* s is negative. */
      ADD4_LIMB64 (s[3], s[2], s[1], s[0],
		   s[3], s[2], s[1], s[0],
		   LOAD64(pp, 3), LOAD64(pp, 2), LOAD64(pp, 1), LOAD64(pp, 0));
      was_negative = 1;
    }
  if (was_negative)
    {
      STORE64(wp, 0, s[0]);
      STORE64(wp, 1, s[1]);
      STORE64(wp, 2, s[2]);
      STORE64(wp, 3, s[3]);
    }
  else while (1)
    {
      SUB4_LIMB64 (d[3], d[2], d[1], d[0],
		   s[3], s[2], s[1], s[0],
		   LOAD64(pp, 3), LOAD64(pp, 2), LOAD64(pp, 1), LOAD64(pp, 0));

      if (HI32_LIMB64(d[3]) == 0)
	{
	  STORE64(wp, 0, d[0]);
	  STORE64(wp, 1, d[1]);
	  STORE64(wp, 2, d[2]);
	  STORE64(wp, 3, d[3]);
	  break;
	}
      else if (HIBIT_LIMB64(d[3]))
	{
	  STORE64(wp, 0, s[0]);
	  STORE64(wp, 1, s[1]);
	  STORE64(wp, 2, s[2]);
	  STORE64(wp, 3, s[3]);
	  break;
	}
      else
	{
	  s[0] = d[0];
	  s[1] = d[1];
	  s[2] = d[2];
	  s[3] = d[3];
	}
    }

  w->nlimbs = wsize * LIMBS_PER_LIMB64;
  MPN_NORMALIZE (wp, w->nlimbs);
}

void
_gcry_mpi_ec_nist256_mod (gcry_mpi_t w, mpi_ec_t ctx)
{
  const mpi_limb64_t zero = LIMB_TO64(0);
  mpi_ptr_t wp;
  mpi_ptr_t pp;
  mpi_size_t wsize = (256 + BITS_PER_MPI_LIMB64 - 1) / BITS_PER_MPI_LIMB64;
  mpi_limb64_t s[wsize + 1];
  mpi_limb64_t t[wsize + 1];
  mpi_limb64_t d[wsize + 1];
  int was_negative;

  MPN_NORMALIZE (w->d, w->nlimbs);
  if (mpi_nbits_more_than (w, 2 * 256))
    log_bug ("W must be less than m^2\n");

  RESIZE_AND_CLEAR_IF_NEEDED (w, wsize * 2 * LIMBS_PER_LIMB64);
  RESIZE_AND_CLEAR_IF_NEEDED (ctx->p, wsize * LIMBS_PER_LIMB64);

  pp = ctx->p->d;
  wp = w->d;

  /* See "FIPS 186-4, D.2.3 Curve P-256". */

  /* "S1 + S2" with 64-bit limbs:
   *     [A15:A14]:[A13:A12]:[A11:0]:[0:0]
   *  +    [0:A15]:[A14:A13]:[A12:0]:[0:0]
   *  => s[4]:s[3]:s[2]:s[1]:s[0]
   */
  s[0] = zero;
  ADD4_LIMB64 (s[4], s[3], s[2], s[1],
	       zero,
	       LOAD64(wp, 14 / 2),
	       LOAD64(wp, 12 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 11), 0),
	       zero,
	       LIMB64_FROM2x32(0, LOAD32(wp, 15)),
	       LIMB64_FROM2x32(LOAD32(wp, 14), LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), 0));

  /* "S3 + S4" with 64-bit limbs:
   *     [A15:A14]:[  0:  0]:[  0:A10]:[ A9:A8]
   *  +   [A8:A13]:[A15:A14]:[A13:A11]:[A10:A9]
   *  => t[4]:t[3]:t[2]:t[1]:t[0]
   */
  ADD5_LIMB64 (t[4], t[3], t[2], t[1], t[0],
	       zero,
	       LOAD64(wp, 14 / 2),
	       zero,
	       LIMB64_FROM2x32(0, LOAD32(wp, 10)),
	       LOAD64(wp, 8 / 2),
	       zero,
	       LIMB64_FROM2x32(LOAD32(wp, 8), LOAD32(wp, 13)),
	       LOAD64(wp, 14 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 13), LOAD32(wp, 11)),
	       LIMB64_FROM2x32(LOAD32(wp, 10), LOAD32(wp, 9)));

  /* "2*S1 + 2*S2" */
  ADD5_LIMB64 (s[4], s[3], s[2], s[1], s[0],
               s[4], s[3], s[2], s[1], s[0],
               s[4], s[3], s[2], s[1], s[0]);

  /* "D1 + D2" with 64-bit limbs:
   *     [0:A13]:[A12:A11] + [A15:A14]:[A13:A12] => d[2]:d[1]:d[0]
   *     [A10:A8] + [A11:A9] => d[4]:d[3]
   */
  ADD3_LIMB64 (d[2], d[1], d[0],
	       zero,
	       LIMB64_FROM2x32(0, LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), LOAD32(wp, 11)),
	       zero,
	       LOAD64(wp, 14 / 2),
	       LOAD64(wp, 12 / 2));
  ADD2_LIMB64 (d[4], d[3],
	       zero, LIMB64_FROM2x32(LOAD32(wp, 10), LOAD32(wp, 8)),
	       zero, LIMB64_FROM2x32(LOAD32(wp, 11), LOAD32(wp, 9)));

  /* "T + S3 + S4" */
  ADD5_LIMB64 (t[4], t[3], t[2], t[1], t[0],
	       t[4], t[3], t[2], t[1], t[0],
	       zero,
	       LOAD64(wp, 6 / 2),
	       LOAD64(wp, 4 / 2),
	       LOAD64(wp, 2 / 2),
	       LOAD64(wp, 0 / 2));

  /* "2*S1 + 2*S2 - D3" with 64-bit limbs:
   *    s[4]:    s[3]:    s[2]:    s[1]:     s[0]
   *  -       [A12:0]:[A10:A9]:[A8:A15]:[A14:A13]
   *  => s[4]:s[3]:s[2]:s[1]:s[0]
   */
  SUB5_LIMB64 (s[4], s[3], s[2], s[1], s[0],
               s[4], s[3], s[2], s[1], s[0],
	       zero,
	       LIMB64_FROM2x32(LOAD32(wp, 12), 0),
	       LIMB64_FROM2x32(LOAD32(wp, 10), LOAD32(wp, 9)),
	       LIMB64_FROM2x32(LOAD32(wp, 8), LOAD32(wp, 15)),
	       LIMB64_FROM2x32(LOAD32(wp, 14), LOAD32(wp, 13)));

  /* "D1 + D2 + D4" with 64-bit limbs:
   *    d[4]:    d[3]:     d[2]:  d[1]:     d[0]
   *  -       [A13:0]:[A11:A10]:[A9:0]:[A15:A14]
   *  => d[4]:d[3]:d[2]:d[1]:d[0]
   */
  ADD5_LIMB64 (d[4], d[3], d[2], d[1], d[0],
               d[4], d[3], d[2], d[1], d[0],
	       zero,
	       LIMB64_FROM2x32(LOAD32(wp, 13), 0),
	       LOAD64(wp, 10 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 9), 0),
	       LOAD64(wp, 14 / 2));

  /* "T + 2*S1 + 2*S2 + S3 + S4 - D3" */
  ADD5_LIMB64 (s[4], s[3], s[2], s[1], s[0],
               s[4], s[3], s[2], s[1], s[0],
               t[4], t[3], t[2], t[1], t[0]);

  /* "T + 2*S1 + 2*S2 + S3 + S4 - D1 - D2 - D3 - D4" */
  SUB5_LIMB64 (s[4], s[3], s[2], s[1], s[0],
               s[4], s[3], s[2], s[1], s[0],
               d[4], d[3], d[2], d[1], d[0]);

  /* "mod p" */
  was_negative = 0;
  while (LO32_LIMB64(s[4]) >> 31)
    {
      /* s is negative. */
      ADD5_LIMB64 (s[4], s[3], s[2], s[1], s[0],
		   s[4], s[3], s[2], s[1], s[0],
		   zero,
		   LOAD64(pp, 3), LOAD64(pp, 2), LOAD64(pp, 1), LOAD64(pp, 0));
      was_negative = 1;
    }
  if (was_negative)
    {
      STORE64(wp, 0, s[0]);
      STORE64(wp, 1, s[1]);
      STORE64(wp, 2, s[2]);
      STORE64(wp, 3, s[3]);
    }
  else while (1)
    {
      SUB5_LIMB64 (d[4], d[3], d[2], d[1], d[0],
		   s[4], s[3], s[2], s[1], s[0],
		   zero,
		   LOAD64(pp, 3), LOAD64(pp, 2), LOAD64(pp, 1), LOAD64(pp, 0));

      if (LO32_LIMB64(d[4]) == 0)
	{
	  STORE64(wp, 0, d[0]);
	  STORE64(wp, 1, d[1]);
	  STORE64(wp, 2, d[2]);
	  STORE64(wp, 3, d[3]);
	  break;
	}
      else if (LO32_LIMB64(d[4]) >> 31)
	{
	  STORE64(wp, 0, s[0]);
	  STORE64(wp, 1, s[1]);
	  STORE64(wp, 2, s[2]);
	  STORE64(wp, 3, s[3]);
	  break;
	}
      else
	{
	  s[0] = d[0];
	  s[1] = d[1];
	  s[2] = d[2];
	  s[3] = d[3];
	  s[4] = d[4];
	}
    }

  w->nlimbs = wsize * LIMBS_PER_LIMB64;
  MPN_NORMALIZE (wp, w->nlimbs);
}

void
_gcry_mpi_ec_nist384_mod (gcry_mpi_t w, mpi_ec_t ctx)
{
  const mpi_limb64_t zero = LIMB_TO64(0);
  mpi_ptr_t wp;
  mpi_ptr_t pp;
  mpi_size_t wsize = (384 + BITS_PER_MPI_LIMB64 - 1) / BITS_PER_MPI_LIMB64;
  mpi_limb64_t s[wsize + 1];
  mpi_limb64_t ns[wsize + 1];
  mpi_limb64_t t[wsize + 1];
  mpi_limb64_t d[wsize + 1];
  mpi_limb64_t x[wsize + 1];
  int was_negative;
    int i;

  MPN_NORMALIZE (w->d, w->nlimbs);
  if (mpi_nbits_more_than (w, 2 * 384))
    log_bug ("W must be less than m^2\n");

  RESIZE_AND_CLEAR_IF_NEEDED (w, wsize * 2 * LIMBS_PER_LIMB64);
  RESIZE_AND_CLEAR_IF_NEEDED (ctx->p, wsize * LIMBS_PER_LIMB64);

  pp = ctx->p->d;
  wp = w->d;

  /* See "FIPS 186-4, D.2.4 Curve P-384". */

#if 1
  {
    mpi_limb64_t cy[wsize];
    int carry;

    memset (cy, 0, sizeof(cy));

    /* T */
    s[5] = LOAD64(wp, 5);
    s[4] = LOAD64(wp, 4);
    s[3] = LOAD64(wp, 3);
    s[2] = LOAD64(wp, 2);
    s[1] = LOAD64(wp, 1);
    s[0] = LOAD64(wp, 0);

#define Z -1
#define ADD_PAIR32(carry, acc, src, hi_offs, lo_offs) do { \
    if ((hi_offs) != Z || (lo_offs) != Z) \
      { \
	mpi_limb64_t __w; \
	if ((lo_offs) + 1 == (hi_offs) && (lo_offs) % 2 == 0)  \
	  __w = LOAD64(src, (lo_offs) / 2); \
	else \
	  __w = LIMB64_FROM2x32((hi_offs) == Z ? 0 : LOAD32(src, hi_offs), \
				(lo_offs) == Z ? 0 : LOAD32(src, lo_offs)); \
	ADD2_LIMB64(carry, acc, carry, acc, 0, __w); \
      } \
  } while (0)

#define SUB_PAIR32(carry, acc, src, hi_offs, lo_offs) do { \
    if ((hi_offs) != Z || (lo_offs) != Z) \
      { \
	mpi_limb64_t __w; \
	if ((lo_offs) + 1 == (hi_offs) && (lo_offs) % 2 == 0) \
	  __w = LOAD64(src, (lo_offs) / 2); \
	else \
	  __w = LIMB64_FROM2x32((hi_offs) == Z ? 0 : LOAD32(src, hi_offs), \
				(lo_offs) == Z ? 0 : LOAD32(src, lo_offs)); \
	SUB2_LIMB64(carry, acc, carry, acc, 0, __w); \
      } \
  } while (0)

    /* T + S1 */
    ADD_PAIR32(cy[5], s[5], wp, Z, Z);
	  ADD_PAIR32(cy[4], s[4], wp, Z, Z);
	        ADD_PAIR32(cy[3], s[3], wp, Z, 23);
	              ADD_PAIR32(cy[2], s[2], wp, 22, 21);
			    ADD_PAIR32(cy[1], s[1], wp, Z, Z);
				  ADD_PAIR32(cy[0], s[0], wp, Z, Z);

    /* T + 2*S1 */
    ADD_PAIR32(cy[5], s[5], wp, Z, Z);
	  ADD_PAIR32(cy[4], s[4], wp, Z, Z);
	        ADD_PAIR32(cy[3], s[3], wp, Z, 23);
	              ADD_PAIR32(cy[2], s[2], wp, 22, 21);
			    ADD_PAIR32(cy[1], s[1], wp, Z, Z);
				  ADD_PAIR32(cy[0], s[0], wp, Z, Z);

    /* T + S1 + S2 */
    ADD_PAIR32(cy[5], s[5], wp, 23, 22);
	  ADD_PAIR32(cy[4], s[4], wp, 21, 20);
	        ADD_PAIR32(cy[3], s[3], wp, 19, 18);
	              ADD_PAIR32(cy[2], s[2], wp, 17, 16);
			    ADD_PAIR32(cy[1], s[1], wp, 15, 14);
				  ADD_PAIR32(cy[0], s[0], wp, 13, 12);

    /* T + S1 + S2 + S3 */
    ADD_PAIR32(cy[5], s[5], wp, 20, 19);
	  ADD_PAIR32(cy[4], s[4], wp, 18, 17);
	        ADD_PAIR32(cy[3], s[3], wp, 16, 15);
	              ADD_PAIR32(cy[2], s[2], wp, 14, 13);
			    ADD_PAIR32(cy[1], s[1], wp, 12, 23);
				  ADD_PAIR32(cy[0], s[0], wp, 22, 21);

    /* T + S1 + S2 + S3 + S4 */
    ADD_PAIR32(cy[5], s[5], wp, 19, 18);
	  ADD_PAIR32(cy[4], s[4], wp, 17, 16);
	        ADD_PAIR32(cy[3], s[3], wp, 15, 14);
	              ADD_PAIR32(cy[2], s[2], wp, 13, 12);
			    ADD_PAIR32(cy[1], s[1], wp, 20, Z);
				  ADD_PAIR32(cy[0], s[0], wp, 23, Z);

    /* T + S1 + S2 + S3 + S4 + S5 */
    ADD_PAIR32(cy[5], s[5], wp, Z, Z);
	  ADD_PAIR32(cy[4], s[4], wp, Z, Z);
	        ADD_PAIR32(cy[3], s[3], wp, 23, 22);
	              ADD_PAIR32(cy[2], s[2], wp, 21, 20);
			    ADD_PAIR32(cy[1], s[1], wp, Z, Z);
				  ADD_PAIR32(cy[0], s[0], wp, Z, Z);

    /* T + S1 + S2 + S3 + S4 + S5 + S6 */
    ADD_PAIR32(cy[5], s[5], wp, Z, Z);
	  ADD_PAIR32(cy[4], s[4], wp, Z, Z);
	        ADD_PAIR32(cy[3], s[3], wp, Z, Z);
	              ADD_PAIR32(cy[2], s[2], wp, 23, 22);
			    ADD_PAIR32(cy[1], s[1], wp, 21, Z);
				  ADD_PAIR32(cy[0], s[0], wp, Z, 20);

    /* T + S1 + S2 + S3 + S4 + S5 + S6 - D1 */
    SUB_PAIR32(cy[5], s[5], wp, 22, 21);
	  SUB_PAIR32(cy[4], s[4], wp, 20, 19);
	        SUB_PAIR32(cy[3], s[3], wp, 18, 17);
	              SUB_PAIR32(cy[2], s[2], wp, 16, 15);
			    SUB_PAIR32(cy[1], s[1], wp, 14, 13);
				  SUB_PAIR32(cy[0], s[0], wp, 12, 23);

    /* T + S1 + S2 + S3 + S4 + S5 + S6 - D1 - D2 */
    SUB_PAIR32(cy[5], s[5], wp, Z, Z);
	  SUB_PAIR32(cy[4], s[4], wp, Z, Z);
	        SUB_PAIR32(cy[3], s[3], wp, Z, Z);
	              SUB_PAIR32(cy[2], s[2], wp, Z, 23);
			    SUB_PAIR32(cy[1], s[1], wp, 22, 21);
				  SUB_PAIR32(cy[0], s[0], wp, 20, Z);

    /* T + S1 + S2 + S3 + S4 + S5 + S6 - D1 - D2 - D3 */
    SUB_PAIR32(cy[5], s[5], wp, Z, Z);
	  SUB_PAIR32(cy[4], s[4], wp, Z, Z);
	        SUB_PAIR32(cy[3], s[3], wp, Z, Z);
	              SUB_PAIR32(cy[2], s[2], wp, Z, 23);
			    SUB_PAIR32(cy[1], s[1], wp, 23, Z);
				  SUB_PAIR32(cy[0], s[0], wp, Z, Z);

    ADD2_LIMB64(cy[1], s[1], cy[1], s[1], -HIBIT_LIMB64(cy[0]), cy[0]);
    ADD2_LIMB64(cy[2], s[2], cy[2], s[2], -HIBIT_LIMB64(cy[1]), cy[1]);
    ADD2_LIMB64(cy[3], s[3], cy[3], s[3], -HIBIT_LIMB64(cy[2]), cy[2]);
    ADD2_LIMB64(cy[4], s[4], cy[4], s[4], -HIBIT_LIMB64(cy[3]), cy[3]);
    ADD2_LIMB64(cy[5], s[5], cy[5], s[5], -HIBIT_LIMB64(cy[4]), cy[4]);

    STORE64(wp, 0, s[0]);
    STORE64(wp, 1, s[1]);
    STORE64(wp, 2, s[2]);
    STORE64(wp, 3, s[3]);
    STORE64(wp, 4, s[4]);
    STORE64(wp, 5, s[5]);

    was_negative = 0;
    carry = LO32_LIMB64(cy[5]);
    while (carry < 0)
      {
	carry += _gcry_mpih_add_n (wp, wp, pp, 384 / BITS_PER_MPI_LIMB);
	was_negative = 1;
      }
    while (!was_negative)
      {
	mpi_limb_t y[384 / BITS_PER_MPI_LIMB];
	carry -= _gcry_mpih_sub_n (y, wp, pp, 384 / BITS_PER_MPI_LIMB);
	if (carry < 0)
	  break;
	memcpy (wp, y, 384 / BYTES_PER_MPI_LIMB);
	if (carry == 0)
	  break;
      }

    w->nlimbs = 384 / BITS_PER_MPI_LIMB;
    MPN_NORMALIZE (wp, w->nlimbs);
    return;
  }
#endif

#if 0
  /* "S1 + S1" with 64-bit limbs:
   *     [0:A23]:[A22:A21]
   *  +  [0:A23]:[A22:A21]
   *  => s[3]:s[2]
   */
  ADD2_LIMB64 (s[3], s[2],
	       LIMB64_FROM2x32(0, LOAD32(wp, 23)),
	       LIMB64_FROM2x32(LOAD32(wp, 22), LOAD32(wp, 21)),
	       LIMB64_FROM2x32(0, LOAD32(wp, 23)),
	       LIMB64_FROM2x32(LOAD32(wp, 22), LOAD32(wp, 21)));

  /* "S5 + S6" with 64-bit limbs:
   *     [A23:A22]:[A21:A20]:[  0:0]:[0:  0]
   *  +  [  0:  0]:[A23:A22]:[A21:0]:[0:A20]
   *  => x[4]:x[3]:x[2]:x[1]:x[0]
   */
  x[0] = LIMB64_FROM2x32(0, LOAD32(wp, 20));
  x[1] = LIMB64_FROM2x32(LOAD32(wp, 21), 0);
  ADD3_LIMB64 (x[4], x[3], x[2],
	       zero, LOAD64(wp, 22 / 2), LOAD64(wp, 20 / 2),
	       zero, zero, LOAD64(wp, 22 / 2));

  /* "D2 + D3" with 64-bit limbs:
   *     [0:A23]:[A22:A21]:[A20:0]
   *  +  [0:A23]:[A23:0]:[0:0]
   *  => d[2]:d[1]:d[0]
   */
  d[0] = LIMB64_FROM2x32(LOAD32(wp, 20), 0);
  ADD2_LIMB64 (d[2], d[1],
	       LIMB64_FROM2x32(0, LOAD32(wp, 23)),
	       LIMB64_FROM2x32(LOAD32(wp, 22), LOAD32(wp, 21)),
	       LIMB64_FROM2x32(0, LOAD32(wp, 23)),
	       LIMB64_FROM2x32(LOAD32(wp, 23), 0));

  /* "2*S1 + S5 + S6" with 64-bit limbs:
   *     s[4]:s[3]:s[2]:s[1]:s[0]
   *  +  x[4]:x[3]:x[2]:x[1]:x[0]
   *  => s[4]:s[3]:s[2]:s[1]:s[0]
   */
  s[0] = x[0];
  s[1] = x[1];
  ADD3_LIMB64(s[4], s[3], s[2],
	      zero, s[3], s[2],
	      x[4], x[3], x[2]);

  /* "T + S2" with 64-bit limbs:
   *     [A11:A10]:[ A9: A8]:[ A7: A6]:[ A5: A4]:[ A3: A2]:[ A1: A0]
   *  +  [A23:A22]:[A21:A20]:[A19:A18]:[A17:A16]:[A15:A14]:[A13:A12]
   *  => t[6]:t[5]:t[4]:t[3]:t[2]:t[1]:t[0]
   */
  ADD7_LIMB64 (t[6], t[5], t[4], t[3], t[2], t[1], t[0],
	       zero,
	       LOAD64(wp, 10 / 2), LOAD64(wp, 8 / 2), LOAD64(wp, 6 / 2),
	       LOAD64(wp, 4 / 2), LOAD64(wp, 2 / 2), LOAD64(wp, 0 / 2),
	       zero,
	       LOAD64(wp, 22 / 2), LOAD64(wp, 20 / 2), LOAD64(wp, 18 / 2),
	       LOAD64(wp, 16 / 2), LOAD64(wp, 14 / 2), LOAD64(wp, 12 / 2));

  /* "2*S1 + S4 + S5 + S6" with 64-bit limbs:
   *     s[6]:     s[5]:     s[4]:     s[3]:     s[2]:   s[1]:   s[0]
   *  +       [A19:A18]:[A17:A16]:[A15:A14]:[A13:A12]:[A20:0]:[A23:0]
   *  => s[6]:s[5]:s[4]:s[3]:s[2]:s[1]:s[0]
   */
  ADD7_LIMB64 (s[6], s[5], s[4], s[3], s[2], s[1], s[0],
	       zero, zero, s[4], s[3], s[2], s[1], s[0],
	       zero,
	       LOAD64(wp, 18 / 2), LOAD64(wp, 16 / 2),
	       LOAD64(wp, 14 / 2), LOAD64(wp, 12 / 2),
	       LIMB64_FROM2x32(LOAD32(wp, 20), 0),
	       LIMB64_FROM2x32(LOAD32(wp, 23), 0));

  /* "D1 + D2 + D3" with 64-bit limbs:
   *     d[6]:     d[5]:     d[4]:     d[3]:     d[2]:     d[1]:     d[0]
   *  +       [A22:A21]:[A20:A19]:[A18:A17]:[A16:A15]:[A14:A13]:[A12:A23]
   *  => d[6]:d[5]:d[4]:d[3]:d[2]:d[1]:d[0]
   */
  ADD7_LIMB64 (d[6], d[5], d[4], d[3], d[2], d[1], d[0],
	       zero, zero, zero, zero, d[2], d[1], d[0],
	       zero,
	       LIMB64_FROM2x32(LOAD32(wp, 22), LOAD32(wp, 21)),
	       LIMB64_FROM2x32(LOAD32(wp, 20), LOAD32(wp, 19)),
	       LIMB64_FROM2x32(LOAD32(wp, 18), LOAD32(wp, 17)),
	       LIMB64_FROM2x32(LOAD32(wp, 16), LOAD32(wp, 15)),
	       LIMB64_FROM2x32(LOAD32(wp, 14), LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), LOAD32(wp, 23)));

  /* "2*S1 + S3 + S4 + S5 + S6" with 64-bit limbs:
   *     s[6]:     s[5]:     s[4]:     s[3]:     s[2]:     s[1]:     s[0]
   *  +       [A20:A19]:[A18:A17]:[A16:A15]:[A14:A13]:[A12:A23]:[A22:A21]
   *  => s[6]:s[5]:s[4]:s[3]:s[2]:s[1]:s[0]
   */
  ADD7_LIMB64 (s[6], s[5], s[4], s[3], s[2], s[1], s[0],
	       s[6], s[5], s[4], s[3], s[2], s[1], s[0],
	       zero,
	       LIMB64_FROM2x32(LOAD32(wp, 20), LOAD32(wp, 19)),
	       LIMB64_FROM2x32(LOAD32(wp, 18), LOAD32(wp, 17)),
	       LIMB64_FROM2x32(LOAD32(wp, 16), LOAD32(wp, 15)),
	       LIMB64_FROM2x32(LOAD32(wp, 14), LOAD32(wp, 13)),
	       LIMB64_FROM2x32(LOAD32(wp, 12), LOAD32(wp, 23)),
	       LIMB64_FROM2x32(LOAD32(wp, 22), LOAD32(wp, 21)));

  /* "T + 2*S1 + S2 + S3 + S4 + S5 + S6" */
  ADD7_LIMB64 (s[6], s[5], s[4], s[3], s[2], s[1], s[0],
               s[6], s[5], s[4], s[3], s[2], s[1], s[0],
               t[6], t[5], t[4], t[3], t[2], t[1], t[0]);

  /* "T + 2*S1 + S2 + S3 + S4 + S5 + S6 - D1 - D2 - D3" */
  SUB7_LIMB64 (s[6], s[5], s[4], s[3], s[2], s[1], s[0],
               s[6], s[5], s[4], s[3], s[2], s[1], s[0],
               d[6], d[5], d[4], d[3], d[2], d[1], d[0]);

#endif

  /* "mod p" */
  was_negative = 0;
  while (LO32_LIMB64(s[6]) >> 31)
    {
      /* s is negative. */
      ADD7_LIMB64 (s[6], s[5], s[4], s[3], s[2], s[1], s[0],
		   s[6], s[5], s[4], s[3], s[2], s[1], s[0],
		   zero,
		   LOAD64(pp, 5), LOAD64(pp, 4),
		   LOAD64(pp, 3), LOAD64(pp, 2),
		   LOAD64(pp, 1), LOAD64(pp, 0));
      was_negative = 1;
    }
  if (was_negative)
    {
      STORE64(wp, 0, s[0]);
      STORE64(wp, 1, s[1]);
      STORE64(wp, 2, s[2]);
      STORE64(wp, 3, s[3]);
      STORE64(wp, 4, s[4]);
      STORE64(wp, 5, s[5]);
    }
  else while (1)
    {
      SUB7_LIMB64 (d[6], d[5], d[4], d[3], d[2], d[1], d[0],
		   s[6], s[5], s[4], s[3], s[2], s[1], s[0],
		   zero,
		   LOAD64(pp, 5), LOAD64(pp, 4),
		   LOAD64(pp, 3), LOAD64(pp, 2),
		   LOAD64(pp, 1), LOAD64(pp, 0));

      if (LO32_LIMB64(d[6]) == 0)
	{
	  STORE64(wp, 0, d[0]);
	  STORE64(wp, 1, d[1]);
	  STORE64(wp, 2, d[2]);
	  STORE64(wp, 3, d[3]);
	  STORE64(wp, 4, d[4]);
	  STORE64(wp, 5, d[5]);
	  break;
	}
      else if (LO32_LIMB64(d[6]) >> 31)
	{
	  STORE64(wp, 0, s[0]);
	  STORE64(wp, 1, s[1]);
	  STORE64(wp, 2, s[2]);
	  STORE64(wp, 3, s[3]);
	  STORE64(wp, 4, s[4]);
	  STORE64(wp, 5, s[5]);
	  break;
	}
      else
	{
	  s[0] = d[0];
	  s[1] = d[1];
	  s[2] = d[2];
	  s[3] = d[3];
	  s[4] = d[4];
	  s[5] = d[5];
	  s[6] = d[6];
	}
    }

  w->nlimbs = wsize * LIMBS_PER_LIMB64;
  MPN_NORMALIZE (wp, w->nlimbs);
}

void
_gcry_mpi_ec_nist521_mod (gcry_mpi_t w, mpi_ec_t ctx)
{
  mpi_size_t wsize = (521 + BITS_PER_MPI_LIMB - 1) / BITS_PER_MPI_LIMB;
  mpi_limb_t s[wsize];
  mpi_limb_t cy;
  mpi_ptr_t wp;

  MPN_NORMALIZE (w->d, w->nlimbs);
  if (mpi_nbits_more_than (w, 2 * 521))
    log_bug ("W must be less than m^2\n");

  RESIZE_AND_CLEAR_IF_NEEDED (w, wsize * 2);

  wp = w->d;

  /* See "FIPS 186-4, D.2.5 Curve P-521". */

  _gcry_mpih_rshift (s, wp + wsize - 1, wsize, 521 % BITS_PER_MPI_LIMB);
  s[wsize - 1] &= (1 << (521 % BITS_PER_MPI_LIMB)) - 1;
  wp[wsize - 1] &= (1 << (521 % BITS_PER_MPI_LIMB)) - 1;
  _gcry_mpih_add_n (wp, wp, s, wsize);

  /* "mod p" */
  cy = _gcry_mpih_sub_n (wp, wp, ctx->p->d, wsize);
  _gcry_mpih_add_n (s, wp, ctx->p->d, wsize);
  mpih_set_cond (wp, s, wsize, (cy != 0UL));

  w->nlimbs = wsize;
  MPN_NORMALIZE (wp, w->nlimbs);
}
