/* keccak_permute_64.h - Keccak permute function (simple 64bit)
 * Copyright (C) 2015 Jussi Kivilinna <jussi.kivilinna@iki.fi>
 *
 * This file is part of Libgcrypt.
 *
 * Libgcrypt is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser general Public License as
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

/* The code is based on public-domain/CC0 "keccakc1024/simple/Keccak-simple.c"
 * implementation by Ronny Van Keer from SUPERCOP toolkit package.
 */

#define Aba "xmm0"
#define Abe "xmm1"
#define Abi "xmm2"
#define Abo "xmm3"
#define Abu "xmm4"
#define Aga "xmm5"
#define Age "xmm6"
#define Agi "xmm7"
#define Ago "xmm8"
#define Agu "xmm9"
#define Aka "xmm10"
#define Ake "xmm11"
#define Aki "xmm12"
#define Ako "xmm13"
#define Aku "xmm14"
#define Ama "xmm15"
#define Ame "xmm16"
#define Ami "xmm17"
#define Amo "xmm18"
#define Amu "xmm19"
#define Asa "xmm20"
#define Ase "xmm21"
#define Asi "xmm22"
#define Aso "xmm23"
#define Asu "xmm24"
#define BCa "xmm25"
#define BCe "xmm26"
#define BCi "xmm27"
#define BCo "xmm28"
#define BCu "xmm29"
#define Tp0 "xmm30"
#define Tp1 "xmm31"

#define Eba Aba
#define Ebe Age
#define Ebi Aki
#define Ebo Amo
#define Ebu Asu
#define Ega Abo
#define Ege Agu
#define Egi Aka
#define Ego Ame
#define Egu Asi
#define Eka Abe
#define Eke Agi
#define Eki Ako
#define Eko Amu
#define Eku Asa
#define Ema Abu
#define Eme Aga
#define Emi Ake
#define Emo Ami
#define Emu Aso
#define Esa Abi
#define Ese Ago
#define Esi Aku
#define Eso Ama
#define Esu Ase

/* Function that computes the Keccak-f[1600] permutation on the given state. */
static unsigned int
KECCAK_F1600_PERMUTE_FUNC_NAME(KECCAK_STATE *hd)
{
  const u64 *round_consts = _gcry_keccak_round_consts_64bit;
  const u64 *round_consts_end = _gcry_keccak_round_consts_64bit + 24;
  u64 *state = hd->u.state64;

#define LOAD_VMOVQ(reg, mem64) asm volatile("vmovq %0, %%"reg::"m"(mem64):"memory")
  LOAD_VMOVQ(Aba, state[0]);
  LOAD_VMOVQ(Abe, state[1]);
  LOAD_VMOVQ(Abi, state[2]);
  LOAD_VMOVQ(Abo, state[3]);
  LOAD_VMOVQ(Abu, state[4]);
  LOAD_VMOVQ(Aga, state[5]);
  LOAD_VMOVQ(Age, state[6]);
  LOAD_VMOVQ(Agi, state[7]);
  LOAD_VMOVQ(Ago, state[8]);
  LOAD_VMOVQ(Agu, state[9]);
  LOAD_VMOVQ(Aka, state[10]);
  LOAD_VMOVQ(Ake, state[11]);
  LOAD_VMOVQ(Aki, state[12]);
  LOAD_VMOVQ(Ako, state[13]);
  LOAD_VMOVQ(Aku, state[14]);
  LOAD_VMOVQ(Ama, state[15]);
  LOAD_VMOVQ(Ame, state[16]);
  LOAD_VMOVQ(Ami, state[17]);
  LOAD_VMOVQ(Amo, state[18]);
  LOAD_VMOVQ(Amu, state[19]);
  LOAD_VMOVQ(Asa, state[20]);
  LOAD_VMOVQ(Ase, state[21]);
  LOAD_VMOVQ(Asi, state[22]);
  LOAD_VMOVQ(Aso, state[23]);
  LOAD_VMOVQ(Asu, state[24]);

  do
    {
#define round(Aba, Abe, Abi, Abo, Abu, \
	      Aga, Age, Agi, Ago, Agu, \
	      Aka, Ake, Aki, Ako, Aku, \
	      Ama, Ame, Ami, Amo, Amu, \
	      Asa, Ase, Asi, Aso, Asu, \
	      Eba, Ebe, Ebi, Ebo, Ebu, \
	      Ega, Ege, Egi, Ego, Egu, \
	      Eka, Eke, Eki, Eko, Eku, \
	      Ema, Eme, Emi, Emo, Emu, \
	      Esa, Ese, Esi, Eso, Esu) \
      /* prepareTheta */ \
      asm volatile ( \
	"vmovdqa64 %%"Aba", %%"BCa"  ;\n\t" \
	"vmovdqa64 %%"Abe", %%"BCe"  ;\n\t" \
	"vmovdqa64 %%"Abi", %%"BCi"  ;\n\t" \
	"vmovdqa64 %%"Abo", %%"BCo"  ;\n\t" \
	"vmovdqa64 %%"Abu", %%"BCu"  ;\n\t" \
	"vpternlogq $0x96, %%"Aga", %%"Aka", %%"BCa"  ;\n\t" \
	"vpternlogq $0x96, %%"Age", %%"Ake", %%"BCe"  ;\n\t" \
	"vpternlogq $0x96, %%"Agi", %%"Aki", %%"BCi"  ;\n\t" \
	"vpternlogq $0x96, %%"Ago", %%"Ako", %%"BCo"  ;\n\t" \
	"vpternlogq $0x96, %%"Agu", %%"Aku", %%"BCu"  ;\n\t" \
	"vpternlogq $0x96, %%"Ama", %%"Asa", %%"BCa"  ;\n\t" \
	"vpternlogq $0x96, %%"Ame", %%"Ase", %%"BCe"  ;\n\t" \
	"vpternlogq $0x96, %%"Ami", %%"Asi", %%"BCi"  ;\n\t" \
	"vpternlogq $0x96, %%"Amo", %%"Aso", %%"BCo"  ;\n\t" \
	"vpternlogq $0x96, %%"Amu", %%"Asu", %%"BCu"  ;\n\t" \
	:::"memory" \
      ); \
      /* thetaRhoPiChiIotaPrepareTheta(round  , A, E) */ \
      asm volatile ( \
	"vprorq $1, %%"BCe", %%"Tp0"  ;\n\t" \
	"vprorq $1, %%"BCi", %%"Tp1"  ;\n\t" \
	"vpxorq %%"BCu", %%"Tp0", %%"Tp0"  ;\n\t" \
	"vpxorq %%"BCa", %%"Tp1", %%"Tp1"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Aba", %%"Aba"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Aka", %%"Aka"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Asa", %%"Asa"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Aga", %%"Aga"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Ama", %%"Ama"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Abe", %%"Abe"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Ake", %%"Ake"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Ase", %%"Ase"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Age", %%"Age"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Ame", %%"Ame"  ;\n\t" \
	"vprorq $1, %%"BCo", %%"Tp0"  ;\n\t" \
	"vprorq $1, %%"BCu", %%"Tp1"  ;\n\t" \
	"vpxorq %%"BCe", %%"Tp0", %%"Tp0"  ;\n\t" \
	"vpxorq %%"BCi", %%"Tp1", %%"Tp1"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Abi", %%"Abi"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Aki", %%"Aki"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Asi", %%"Asi"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Agi", %%"Agi"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Ami", %%"Ami"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Abo", %%"Abo"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Ako", %%"Ako"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Aso", %%"Aso"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Ago", %%"Ago"  ;\n\t" \
	"vpxorq %%"Tp1", %%"Amo", %%"Amo"  ;\n\t" \
	"vprorq $1, %%"BCa", %%"Tp0"  ;\n\t" \
	"vpxorq %%"BCo", %%"Tp0", %%"Tp0"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Abu", %%"Abu"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Aku", %%"Aku"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Asu", %%"Asu"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Agu", %%"Agu"  ;\n\t" \
	"vpxorq %%"Tp0", %%"Amu", %%"Amu"  ;\n\t" \
	:::"memory" \
      ); \
      LOAD_VMOVQ(Tp0, *(round_consts++)); \
      asm volatile ( \
	"vmovdqa64 %%"Aba", %%"BCa"  ;\n\t" \
	"vprorq $44, %%"Age", %%"BCe"  ;\n\t" \
	"vprorq $43, %%"Aki", %%"BCi"  ;\n\t" \
	"vprorq $21, %%"Amo", %%"BCo"  ;\n\t" \
	"vprorq $14, %%"Asu", %%"BCu"  ;\n\t" \
	"vpxorq %%"Tp0", %%"BCa", %%"Eba"  ;\n\t" \
	"vmovdqa64 %%"BCe", %%"Ebe"  ;\n\t" \
	"vmovdqa64 %%"BCi", %%"Ebi"  ;\n\t" \
	"vmovdqa64 %%"BCo", %%"Ebo"  ;\n\t" \
	"vmovdqa64 %%"BCu", %%"Ebu"  ;\n\t" \
	"vpternlogq $0x9, %%"BCi", %%"BCe", %%"Eba"  ;\n\t" \
	"vpternlogq $0x9, %%"BCo", %%"BCi", %%"Ebe"  ;\n\t" \
	"vpternlogq $0x9, %%"BCu", %%"BCo", %%"Ebi"  ;\n\t" \
	"vpternlogq $0x9, %%"BCa", %%"BCu", %%"Ebo"  ;\n\t" \
	"vpternlogq $0x9, %%"BCe", %%"BCa", %%"Ebu"  ;\n\t" \
	:::"memory" \
      ); \
      asm volatile ( \
	"vprorq $28, %%"Abo", %%"BCa"  ;\n\t" \
	"vprorq $20, %%"Agu", %%"BCe"  ;\n\t" \
	"vprorq $3, %%"Aka", %%"BCi"  ;\n\t" \
	"vprorq $45, %%"Ame", %%"BCo"  ;\n\t" \
	"vprorq $61, %%"Asi", %%"BCu"  ;\n\t" \
	"vmovdqa64 %%"BCa", %%"Ega"  ;\n\t" \
	"vmovdqa64 %%"BCe", %%"Ege"  ;\n\t" \
	"vmovdqa64 %%"BCi", %%"Egi"  ;\n\t" \
	"vmovdqa64 %%"BCo", %%"Ego"  ;\n\t" \
	"vmovdqa64 %%"BCu", %%"Egu"  ;\n\t" \
	"vpternlogq $0x9, %%"BCi", %%"BCe", %%"Ega"  ;\n\t" \
	"vpternlogq $0x9, %%"BCo", %%"BCi", %%"Ege"  ;\n\t" \
	"vpternlogq $0x9, %%"BCu", %%"BCo", %%"Egi"  ;\n\t" \
	"vpternlogq $0x9, %%"BCa", %%"BCu", %%"Ego"  ;\n\t" \
	"vpternlogq $0x9, %%"BCe", %%"BCa", %%"Egu"  ;\n\t" \
	:::"memory" \
      ); \
      asm volatile ( \
	"vprorq $1, %%"Abe", %%"BCa"  ;\n\t" \
	"vprorq $6, %%"Agi", %%"BCe"  ;\n\t" \
	"vprorq $25, %%"Ako", %%"BCi"  ;\n\t" \
	"vprorq $8, %%"Amu", %%"BCo"  ;\n\t" \
	"vprorq $18, %%"Asa", %%"BCu"  ;\n\t" \
	"vmovdqa64 %%"BCa", %%"Eka"  ;\n\t" \
	"vmovdqa64 %%"BCe", %%"Eke"  ;\n\t" \
	"vmovdqa64 %%"BCi", %%"Eki"  ;\n\t" \
	"vmovdqa64 %%"BCo", %%"Eko"  ;\n\t" \
	"vmovdqa64 %%"BCu", %%"Eku"  ;\n\t" \
	"vpternlogq $0x9, %%"BCi", %%"BCe", %%"Eka"  ;\n\t" \
	"vpternlogq $0x9, %%"BCo", %%"BCi", %%"Eke"  ;\n\t" \
	"vpternlogq $0x9, %%"BCu", %%"BCo", %%"Eki"  ;\n\t" \
	"vpternlogq $0x9, %%"BCa", %%"BCu", %%"Eko"  ;\n\t" \
	"vpternlogq $0x9, %%"BCe", %%"BCa", %%"Eku"  ;\n\t" \
	:::"memory" \
      ); \
      asm volatile ( \
	"vprorq $27, %%"Abu", %%"BCa"  ;\n\t" \
	"vprorq $36, %%"Aga", %%"BCe"  ;\n\t" \
	"vprorq $10, %%"Ake", %%"BCi"  ;\n\t" \
	"vprorq $15, %%"Ami", %%"BCo"  ;\n\t" \
	"vprorq $56, %%"Aso", %%"BCu"  ;\n\t" \
	"vmovdqa64 %%"BCa", %%"Ema"  ;\n\t" \
	"vmovdqa64 %%"BCe", %%"Eme"  ;\n\t" \
	"vmovdqa64 %%"BCi", %%"Emi"  ;\n\t" \
	"vmovdqa64 %%"BCo", %%"Emo"  ;\n\t" \
	"vmovdqa64 %%"BCu", %%"Emu"  ;\n\t" \
	"vpternlogq $0x9, %%"BCi", %%"BCe", %%"Ema"  ;\n\t" \
	"vpternlogq $0x9, %%"BCo", %%"BCi", %%"Eme"  ;\n\t" \
	"vpternlogq $0x9, %%"BCu", %%"BCo", %%"Emi"  ;\n\t" \
	"vpternlogq $0x9, %%"BCa", %%"BCu", %%"Emo"  ;\n\t" \
	"vpternlogq $0x9, %%"BCe", %%"BCa", %%"Emu"  ;\n\t" \
	:::"memory" \
      ); \
      asm volatile ( \
	"vprorq $62, %%"Abi", %%"BCa"  ;\n\t" \
	"vprorq $55, %%"Ago", %%"BCe"  ;\n\t" \
	"vprorq $39, %%"Aku", %%"BCi"  ;\n\t" \
	"vprorq $41, %%"Ama", %%"BCo"  ;\n\t" \
	"vprorq $2, %%"Ase", %%"BCu"  ;\n\t" \
	"vmovdqa64 %%"BCa", %%"Esa"  ;\n\t" \
	"vmovdqa64 %%"BCe", %%"Ese"  ;\n\t" \
	"vmovdqa64 %%"BCi", %%"Esi"  ;\n\t" \
	"vmovdqa64 %%"BCo", %%"Eso"  ;\n\t" \
	"vmovdqa64 %%"BCu", %%"Esu"  ;\n\t" \
	"vpternlogq $0x9, %%"BCi", %%"BCe", %%"Esa"  ;\n\t" \
	"vpternlogq $0x9, %%"BCo", %%"BCi", %%"Ese"  ;\n\t" \
	"vpternlogq $0x9, %%"BCu", %%"BCo", %%"Esi"  ;\n\t" \
	"vpternlogq $0x9, %%"BCa", %%"BCu", %%"Eso"  ;\n\t" \
	"vpternlogq $0x9, %%"BCe", %%"BCa", %%"Esu"  ;\n\t" \
	:::"memory" \
      );
      round(Aba, Abe, Abi, Abo, Abu,
	    Aga, Age, Agi, Ago, Agu,
	    Aka, Ake, Aki, Ako, Aku,
	    Ama, Ame, Ami, Amo, Amu,
	    Asa, Ase, Asi, Aso, Asu,
	    Eba, Ebe, Ebi, Ebo, Ebu,
	    Ega, Ege, Egi, Ego, Egu,
	    Eka, Eke, Eki, Eko, Eku,
	    Ema, Eme, Emi, Emo, Emu,
	    Esa, Ese, Esi, Eso, Esu);
      round(Eba, Ebe, Ebi, Ebo, Ebu,
	    Ega, Ege, Egi, Ego, Egu,
	    Eka, Eke, Eki, Eko, Eku,
	    Ema, Eme, Emi, Emo, Emu,
	    Esa, Ese, Esi, Eso, Esu,
	    Aba, Abe, Abi, Abo, Abu,
	    Aga, Age, Agi, Ago, Agu,
	    Aka, Ake, Aki, Ako, Aku,
	    Ama, Ame, Ami, Amo, Amu,
	    Asa, Ase, Asi, Aso, Asu);
#undef round
    }
  while (round_consts < round_consts_end);

#define STORE_VMOVQ(mem64, reg) asm volatile("vmovq %%"reg", %0":"=m"(mem64)::"memory")
  STORE_VMOVQ(state[0], Aba);
  STORE_VMOVQ(state[1], Abe);
  STORE_VMOVQ(state[2], Abi);
  STORE_VMOVQ(state[3], Abo);
  STORE_VMOVQ(state[4], Abu);
  STORE_VMOVQ(state[5], Aga);
  STORE_VMOVQ(state[6], Age);
  STORE_VMOVQ(state[7], Agi);
  STORE_VMOVQ(state[8], Ago);
  STORE_VMOVQ(state[9], Agu);
  STORE_VMOVQ(state[10], Aka);
  STORE_VMOVQ(state[11], Ake);
  STORE_VMOVQ(state[12], Aki);
  STORE_VMOVQ(state[13], Ako);
  STORE_VMOVQ(state[14], Aku);
  STORE_VMOVQ(state[15], Ama);
  STORE_VMOVQ(state[16], Ame);
  STORE_VMOVQ(state[17], Ami);
  STORE_VMOVQ(state[18], Amo);
  STORE_VMOVQ(state[19], Amu);
  STORE_VMOVQ(state[20], Asa);
  STORE_VMOVQ(state[21], Ase);
  STORE_VMOVQ(state[22], Asi);
  STORE_VMOVQ(state[23], Aso);
  STORE_VMOVQ(state[24], Asu);
#undef LOAD_VMOVQ
#undef STORE_VMOVQ

  return sizeof(void *) * 4 + sizeof(u64) * 12 * 5;
}

static unsigned int
KECCAK_F1600_ABSORB_FUNC_NAME(KECCAK_STATE *hd, int pos, const byte *lanes,
			      unsigned int nlanes, int blocklanes)
{
  unsigned int burn = 0;

  while (nlanes)
    {
      switch (blocklanes)
	{
	case 21:
	  /* SHAKE128 */
	  while (pos == 0 && nlanes >= 21)
	    {
	      nlanes -= 21;
	      absorb_lanes64_8(&hd->u.state64[0], lanes); lanes += 8 * 8;
	      absorb_lanes64_8(&hd->u.state64[8], lanes); lanes += 8 * 8;
	      absorb_lanes64_4(&hd->u.state64[16], lanes); lanes += 8 * 4;
	      absorb_lanes64_1(&hd->u.state64[20], lanes); lanes += 8 * 1;

	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	    }
	  break;

	case 18:
	  /* SHA3-224 */
	  while (pos == 0 && nlanes >= 18)
	    {
	      nlanes -= 18;
	      absorb_lanes64_8(&hd->u.state64[0], lanes); lanes += 8 * 8;
	      absorb_lanes64_8(&hd->u.state64[8], lanes); lanes += 8 * 8;
	      absorb_lanes64_2(&hd->u.state64[16], lanes); lanes += 8 * 2;

	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	    }
	  break;

	case 17:
	  /* SHA3-256 & SHAKE256 */
	  while (pos == 0 && nlanes >= 17)
	    {
	      nlanes -= 17;
	      absorb_lanes64_8(&hd->u.state64[0], lanes); lanes += 8 * 8;
	      absorb_lanes64_8(&hd->u.state64[8], lanes); lanes += 8 * 8;
	      absorb_lanes64_1(&hd->u.state64[16], lanes); lanes += 8 * 1;

	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	    }
	  break;

	case 13:
	  /* SHA3-384 */
	  while (pos == 0 && nlanes >= 13)
	    {
	      nlanes -= 13;
	      absorb_lanes64_8(&hd->u.state64[0], lanes); lanes += 8 * 8;
	      absorb_lanes64_4(&hd->u.state64[8], lanes); lanes += 8 * 4;
	      absorb_lanes64_1(&hd->u.state64[12], lanes); lanes += 8 * 1;

	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	    }
	  break;

	case 9:
	  /* SHA3-512 */
	  while (pos == 0 && nlanes >= 9)
	    {
	      nlanes -= 9;
	      absorb_lanes64_8(&hd->u.state64[0], lanes); lanes += 8 * 8;
	      absorb_lanes64_1(&hd->u.state64[8], lanes); lanes += 8 * 1;

	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	    }
	  break;
	}

      while (nlanes)
	{
	  hd->u.state64[pos] ^= buf_get_le64(lanes);
	  lanes += 8;
	  nlanes--;

	  if (++pos == blocklanes)
	    {
	      burn = KECCAK_F1600_PERMUTE_FUNC_NAME(hd);
	      pos = 0;
	      break;
	    }
	}
    }

  return burn;
}
