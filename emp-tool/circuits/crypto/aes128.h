#ifndef EMP_CIRCUIT_CRYPTO_AES128_H__
#define EMP_CIRCUIT_CRYPTO_AES128_H__

#include "emp-tool/ir/context/concept.h"
#include "emp-tool/circuits/bitvec.h"
#include "emp-tool/circuits/unsigned_int.h"   // for the CTR counter increment
#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace emp {
namespace circuit {
namespace crypto {

// AES-128 over the BooleanContext value layer. The public API is BitVec_T-first:
// blocks, keys, IVs, and byte values are typed bit-vectors. Implementation helpers
// operate on bare Ctx::Wire arrays so the bulk circuit state does not become
// Bit_T-per-bit storage. Round constants fold in with NOT gates, so no public
// constants are needed. `aes128_encrypt` is the block primitive; `aes128_ctr`
// provides CTR mode (NIST SP 800-38A) on top of it. Other modes (CBC, ...) are
// caller-composed from the block primitive. Bit convention: LSB at index 0 within
// each byte; bytes natural order; state column-major 4x4.

namespace detail {

// AES S-box: 28 ANDs at AND-depth 4, 103 XORs, 22 NOTs (153 gates total).
// Straight-line program aes-sbox-a28-ad4-g131-gd31-xx103-43 of the NIST
// Circuit Complexity repository (usnistgov/Circuits; contributed by Milad Nasr,
// 2026), as composed in verifyhash/aes-full-boolean-circuits
// (doi:10.5281/zenodo.25099403): Boyar-Peralta tower field with 9 level-one
// products, a 6-AND GF(2^4) inversion at AND-depth 2, and 13 output products.
// Its XNORs are lowered to XORs with complement polarity carried along and a
// NOT emitted only where a complemented wire meets an AND or an output.
// Bit convention: U[0]=LSB, U[7]=MSB; S[0]=LSB, S[7]=MSB.
template <BooleanContext Ctx>
inline void aes_sbox(Ctx& ctx, const typename Ctx::Wire U[8], typename Ctx::Wire S[8]) {
	using W = typename Ctx::Wire;
	// Local shorthands for BooleanContext gate emitters (28 AND, 103 XOR, 22 NOT).
	auto X  = [&](W a, W b) { return ctx.xor_gate(a, b); };
	auto An = [&](W a, W b) { return ctx.and_gate(a, b); };
	auto Nt = [&](W a)      { return ctx.not_gate(a); };

	// Top linear layer and first non-linear terms (AND-depth 1).
	const W t1 = X(U[0], U[5]);
	const W t2 = X(U[4], U[7]);
	const W t3 = X(U[2], U[4]);
	const W t4 = X(U[1], U[7]);
	const W t5 = X(U[2], U[7]);
	const W t6 = X(U[6], t1);
	const W t7 = X(U[3], t1);
	const W t8 = X(t3, t4);
	const W t9 = X(U[1], t6);
	const W t10 = X(U[7], t6);
	const W a1 = An(t4, t6);
	const W t11 = X(t7, t9);
	const W t12 = X(t2, t11);
	const W t13 = X(t8, t11);
	const W t14 = X(U[2], t11);
	const W t15 = X(U[5], t12);
	const W t16 = X(U[0], t14);
	const W t17 = X(U[6], t14);
	const W a2 = An(U[3], t12);
	const W n_t1 = Nt(t1);
	const W n_t13 = Nt(t13);
	const W a3 = An(n_t1, n_t13);
	const W n_t2 = Nt(t2);
	const W n_t14 = Nt(t14);
	const W a4 = An(n_t2, n_t14);
	const W t18 = X(a3, a4);
	const W t19 = X(a1, a3);
	const W t20 = X(U[5], t17);
	const W t21 = X(t14, t15);
	const W a5 = An(t9, t16);
	const W n_t5 = Nt(t5);
	const W n_t15 = Nt(t15);
	const W a6 = An(n_t5, n_t15);
	const W n_t7 = Nt(t7);
	const W n_t17 = Nt(t17);
	const W a7 = An(n_t7, n_t17);
	const W t22 = X(a1, a5);
	const W t23 = X(a2, a6);
	const W t24 = X(t17, t18);
	const W t25 = X(t13, a7);
	const W t26 = X(t6, t21);
	const W a8 = An(t10, t20);
	const W n_t3 = Nt(t3);
	const W n_t21 = Nt(t21);
	const W a9 = An(n_t3, n_t21);
	const W t27 = X(a3, t22);
	const W t28 = X(t23, t24);
	const W t29 = X(t22, a8);
	const W t30 = X(a7, a9);
	const W t31 = X(a2, t27);
	const W t32 = X(t25, t29);
	const W t33 = X(t24, t30);
	const W t34 = X(t23, t30);
	const W t35 = X(a9, t28);
	const W t36 = X(t19, t32);
	const W t37 = X(t31, t36);
	const W a10 = An(t33, t36);
	const W t38 = X(t37, a10);
	const W n_t37 = Nt(t37);
	// Intermediate tower-field inversion products (AND-depth 2).
	const W a11 = An(t28, n_t37);
	const W t39 = X(t38, a11);
	const W t40 = X(t36, a11);
	const W a12 = An(t34, t38);
	const W t41 = X(t17, a12);
	const W n_t31 = Nt(t31);
	const W n_t39 = Nt(t39);
	const W a13 = An(n_t31, n_t39);
	const W a14 = An(n_t37, n_t39);
	const W n_t40 = Nt(t40);
	const W a15 = An(t34, n_t40);
	const W t42 = X(t36, a13);
	const W t43 = X(t1, a14);
	const W t44 = X(a11, a15);
	const W t45 = X(t39, t41);
	const W t46 = X(t32, a14);
	const W t47 = X(t15, t42);
	const W t48 = X(t12, t43);
	const W t49 = X(U[4], t44);
	const W t50 = X(U[1], t45);
	const W t51 = X(t1, t44);
	const W t52 = X(t13, t44);
	const W t53 = X(t35, t46);
	const W t54 = X(U[3], t42);
	const W t55 = X(t49, t50);
	const W t56 = X(t26, t47);
	const W t57 = X(t5, t51);
	const W n_t45 = Nt(t45);
	const W a16 = An(n_t45, t52);
	const W n_t54 = Nt(t54);
	const W a17 = An(t43, n_t54);
	const W t58 = X(t26, t55);
	const W t59 = X(t51, t56);
	const W t60 = X(a12, a16);
	const W t61 = X(U[3], a17);
	const W n_t48 = Nt(t48);
	const W n_t56 = Nt(t56);
	const W a18 = An(n_t48, n_t56);
	const W a19 = An(t55, t57);
	const W t62 = X(t2, t58);
	const W t63 = X(t8, t59);
	const W t64 = X(t42, a18);
	const W t65 = X(t53, a18);
	const W a20 = An(t49, t58);
	const W t66 = X(t48, t62);
	// Upper non-linear combination stage (AND-depth 3-4).
	const W t67 = X(t47, t63);
	const W t68 = X(U[6], t62);
	const W t69 = X(U[0], t63);
	const W t70 = X(t65, a20);
	const W t71 = X(t5, t66);
	const W t72 = X(t60, t70);
	const W a21 = An(t67, t68);
	const W t73 = X(t47, t71);
	const W t74 = X(t60, a21);
	const W t75 = X(t14, t71);
	const W t76 = X(U[4], t73);
	const W t77 = X(t50, t73);
	const W t78 = X(t51, t75);
	const W t79 = X(U[0], t73);
	const W a22 = An(t59, t73);
	const W t80 = X(t6, t76);
	const W t81 = X(t2, t77);
	const W t82 = X(t15, t76);
	const W t83 = X(t64, a22);
	const W a23 = An(t66, t77);
	const W n_t78 = Nt(t78);
	const W a24 = An(n_t78, t79);
	const W t84 = X(t21, t81);
	const W t85 = X(t72, a23);
	const W t86 = X(t72, a24);
	const W a25 = An(t63, t80);
	const W a26 = An(t71, t81);
	const W a27 = An(t69, t82);
	const W t87 = X(t64, a26);
	const W t88 = X(t74, a25);
	const W t89 = X(t83, a27);
	const W a28 = An(t75, t84);
	const W t90 = X(a25, t87);
	const W t91 = X(t65, t88);
	const W t92 = X(t61, t89);
	const W t93 = X(a24, t89);
	const W t94 = X(t70, t87);
	const W t95 = X(t91, t92);
	const W t96 = X(t29, t93);
	const W t97 = X(t86, t90);
	const W t98 = X(t93, t94);
	const W t99 = X(t90, t95);
	const W t100 = X(a28, t95);
	const W t101 = X(a19, t98);
	const W t102 = X(a27, t100);
	const W t103 = X(t96, t100);
	// Bottom affine output layer (LSB-first: S[0] = bit 0, S[7] = bit 7).
	// Constant XOR mask 0x63 is folded into the NOT gates on S[0], S[2], S[5].
	const W n_t101 = Nt(t101);
	S[0] = n_t101;
	S[1] = t92;
	const W n_t97 = Nt(t97);
	S[2] = n_t97;
	S[3] = t88;
	S[4] = t103;
	const W n_t85 = Nt(t85);
	S[5] = n_t85;
	S[6] = t102;
	S[7] = t99;
}

// MixColumns on one 32-bit AES state column: 88 XORs at XOR-depth 5, 0 ANDs.
// Straight-line program aes-mixcols-xor88-depth5 (Xiang et al., CRYPTO 2020;
// NIST Circuit Complexity repository, as composed in
// verifyhash/aes-full-boolean-circuits, doi:10.5281/zenodo.25099403).
// Bit convention: LSB-first within each byte, 4 consecutive bytes per column.
template <BooleanContext Ctx>
inline void aes_mix_column(Ctx& ctx, const typename Ctx::Wire in[32], typename Ctx::Wire out[32]) {
	using W = typename Ctx::Wire;
	// 88-XOR straight-line MixColumns schedule at XOR-depth 5.
	auto X = [&](W a, W b) { return ctx.xor_gate(a, b); };

	// Depth-1 pairwise input XORs across the 4 column bytes.
	const W m1 = X(in[23], in[31]);
	const W m2 = X(in[7], in[15]);
	const W m3 = X(in[15], in[31]);
	const W m4 = X(in[0], in[8]);
	const W m5 = X(in[1], in[17]);
	const W m6 = X(in[17], in[25]);
	const W m7 = X(in[1], in[9]);
	const W m8 = X(in[3], in[11]);
	const W m9 = X(in[11], in[27]);
	const W m10 = X(in[10], in[26]);
	const W m11 = X(in[18], in[26]);
	const W m12 = X(in[4], in[20]);
	const W m13 = X(in[20], in[28]);
	const W m14 = X(in[4], in[12]);
	const W m15 = X(in[5], in[29]);
	const W m16 = X(in[13], in[21]);
	const W m17 = X(in[5], in[21]);
	const W m18 = X(in[6], in[30]);
	const W m19 = X(in[14], in[22]);
	const W m20 = X(in[14], in[30]);
	// Depth-2 and depth-3 shared diffusion sub-expressions.
	const W m21 = X(in[24], m1);
	const W m22 = X(m2, m4);
	const W m23 = X(in[0], m3);
	const W m24 = X(m3, m9);
	const W m25 = X(in[27], m1);
	const W m26 = X(m2, m9);
	const W m27 = X(m2, m8);
	const W m28 = X(in[19], m11);
	const W m29 = X(m5, m11);
	const W m30 = X(in[2], m7);
	const W m31 = X(in[2], m10);
	const W m32 = X(in[29], m14);
	const W m33 = X(in[13], m13);
	const W m34 = X(m12, m17);
	const W m35 = X(in[22], m16);
	const W m36 = X(in[6], m15);
	const W m37 = X(m17, m20);
	const W m38 = X(in[7], m19);
	const W m39 = X(m3, m20);
	const W m40 = X(in[23], m18);
	const W m41 = X(m4, m5);
	const W m42 = X(in[16], m21);
	const W m43 = X(in[16], m22);
	const W m44 = X(m4, m21);
	const W m45 = X(in[24], m23);
	const W m46 = X(in[9], m22);
	const W m47 = X(in[19], m25);
	const W m48 = X(m10, m24);
	const W m49 = X(m6, m31);
	const W m50 = X(in[18], m31);
	const W m51 = X(m29, m30);
	const W m52 = X(m8, m28);
	const W m53 = X(m12, m24);
	const W m54 = X(in[12], m27);
	const W m55 = X(m16, m32);
	const W m56 = X(m15, m33);
	const W m57 = X(m32, m34);
	const W m58 = X(m33, m34);
	const W m59 = X(m18, m35);
	const W m60 = X(m19, m36);
	const W m61 = X(m36, m37);
	const W m62 = X(m35, m37);
	const W m63 = X(m1, m38);
	const W m64 = X(m38, m39);
	const W m65 = X(m2, m40);
	const W m66 = X(m39, m40);
	const W m67 = X(m3, m43);
	const W m68 = X(m23, m42);
	const W m69 = X(in[25], m42);
	const W m70 = X(m6, m46);
	const W m71 = X(m26, m50);
	const W m72 = X(m29, m49);
	const W m73 = X(m30, m50);
	const W m74 = X(m47, m52);
	const W m75 = X(m48, m52);
	const W m76 = X(in[28], m47);
	const W m77 = X(m53, m54);
	const W m78 = X(m13, m54);
	const W m79 = X(m41, m45);
	const W m80 = X(m45, m67);
	const W m81 = X(m7, m69);
	const W m82 = X(m28, m71);
	const W m83 = X(m1, m75);
	const W m84 = X(m71, m75);
	const W m85 = X(m53, m76);
	const W m86 = X(m14, m76);
	const W m87 = X(m69, m79);
	const W m88 = X(m46, m79);
	// Map final 32 XOR outputs to column wires (4 consecutive LSB-first bytes).
	out[0] = m80;
	out[1] = m70;
	out[2] = m73;
	out[3] = m82;
	out[4] = m78;
	out[5] = m55;
	out[6] = m62;
	out[7] = m66;
	out[8] = m68;
	out[9] = m87;
	out[10] = m51;
	out[11] = m83;
	out[12] = m85;
	out[13] = m57;
	out[14] = m59;
	out[15] = m63;
	out[16] = m44;
	out[17] = m81;
	out[18] = m49;
	out[19] = m74;
	out[20] = m86;
	out[21] = m56;
	out[22] = m61;
	out[23] = m64;
	out[24] = m67;
	out[25] = m88;
	out[26] = m72;
	out[27] = m84;
	out[28] = m77;
	out[29] = m58;
	out[30] = m60;
	out[31] = m65;
}

// xtime: multiply by x in GF(2^8) with poly x^8+x^4+x^3+x+1.
// LSB-first: in[0]=bit 0, in[7]=bit 7. Pure XOR, no ANDs.
template <BooleanContext Ctx>
inline void aes_xtime(Ctx& ctx, const typename Ctx::Wire in[8], typename Ctx::Wire out[8]) {
	const typename Ctx::Wire m = in[7];
	out[0] = m;
	out[1] = ctx.xor_gate(in[0], m);
	out[2] = in[1];
	out[3] = ctx.xor_gate(in[2], m);
	out[4] = ctx.xor_gate(in[3], m);
	out[5] = in[4];
	out[6] = in[5];
	out[7] = in[6];
}

// AES-128 key expansion: 128-bit key -> 11 round keys (1408 bits total).
// expanded[r*128 .. (r+1)*128) holds round key r. 40 SBox calls.
template <BooleanContext Ctx>
inline void aes128_key_schedule(Ctx& ctx, const typename Ctx::Wire key[128],
                                typename Ctx::Wire expanded[1408]) {
	using W = typename Ctx::Wire;

	for (int i = 0; i < 128; ++i) expanded[i] = key[i];

	static const unsigned char Rcon[11] = {
		0x00, 0x01, 0x02, 0x04, 0x08, 0x10,
		0x20, 0x40, 0x80, 0x1b, 0x36
	};

	for (int r = 1; r <= 10; ++r) {
		W *prev = expanded + (r - 1) * 128;
		W *cur  = expanded + r * 128;

		W tmp[32];
		// RotWord on bytes 12..15 of prev: [b12,b13,b14,b15] -> [b13,b14,b15,b12]
		for (int b = 0; b < 4; ++b) {
			int src_byte = 12 + ((b + 1) & 3);
			for (int k = 0; k < 8; ++k)
				tmp[b * 8 + k] = prev[src_byte * 8 + k];
		}
		// SubWord: SBox each of the 4 bytes.
		for (int b = 0; b < 4; ++b) {
			W in[8], out[8];
			for (int k = 0; k < 8; ++k) in[k] = tmp[b * 8 + k];
			aes_sbox<Ctx>(ctx, in, out);
			for (int k = 0; k < 8; ++k) tmp[b * 8 + k] = out[k];
		}
		// XOR Rcon[r] into byte 0 of tmp (LSB-first bit indexing).
		for (int k = 0; k < 8; ++k)
			if ((Rcon[r] >> k) & 1) tmp[k] = ctx.not_gate(tmp[k]);

		// Word 0 of cur = word 0 of prev XOR tmp
		for (int k = 0; k < 32; ++k) cur[k] = ctx.xor_gate(prev[k], tmp[k]);
		// Words 1..3 of cur = word w-1 of cur XOR word w of prev
		for (int w = 1; w < 4; ++w)
			for (int k = 0; k < 32; ++k)
				cur[w * 32 + k] = ctx.xor_gate(cur[(w - 1) * 32 + k], prev[w * 32 + k]);
	}
}

// AES-128 encrypt with an already-expanded key. 160 SBox calls.
template <BooleanContext Ctx>
inline void aes128_encrypt_block(Ctx& ctx, const typename Ctx::Wire plaintext[128],
                                 const typename Ctx::Wire expanded_key[1408],
                                 typename Ctx::Wire ciphertext[128]) {
	using W = typename Ctx::Wire;
	W state[128];
	for (int i = 0; i < 128; ++i) state[i] = ctx.xor_gate(plaintext[i], expanded_key[i]);

	for (int r = 1; r <= 10; ++r) {
		// SubBytes: 16 SBoxes
		for (int b = 0; b < 16; ++b) {
			W in[8], out[8];
			for (int k = 0; k < 8; ++k) in[k] = state[b * 8 + k];
			aes_sbox<Ctx>(ctx, in, out);
			for (int k = 0; k < 8; ++k) state[b * 8 + k] = out[k];
		}

		// ShiftRows: new state[c, row] = old state[(c+row) mod 4, row]
		W shifted[128];
		for (int c = 0; c < 4; ++c)
			for (int row = 0; row < 4; ++row) {
				int src_byte = 4 * ((c + row) & 3) + row;
				int dst_byte = 4 * c + row;
				for (int k = 0; k < 8; ++k)
					shifted[dst_byte * 8 + k] = state[src_byte * 8 + k];
			}
		for (int i = 0; i < 128; ++i) state[i] = shifted[i];

		// MixColumns (skip on final round): 88 XORs per column.
		if (r != 10) {
			W mixed[128];
			for (int c = 0; c < 4; ++c)
				aes_mix_column<Ctx>(ctx, state + c * 32, mixed + c * 32);
			for (int i = 0; i < 128; ++i) state[i] = mixed[i];
		}

		// AddRoundKey r
		const W *rk = expanded_key + r * 128;
		for (int i = 0; i < 128; ++i) state[i] = ctx.xor_gate(state[i], rk[i]);
	}

	for (int i = 0; i < 128; ++i) ciphertext[i] = state[i];
}

// Convenience: key schedule + block encrypt in one call.
template <BooleanContext Ctx>
inline void aes128_encrypt(Ctx& ctx, const typename Ctx::Wire plaintext[128],
                           const typename Ctx::Wire key[128], typename Ctx::Wire ciphertext[128]) {
	typename Ctx::Wire expanded[1408];
	aes128_key_schedule<Ctx>(ctx, key, expanded);
	aes128_encrypt_block<Ctx>(ctx, plaintext, expanded, ciphertext);
}

// Add `delta` to the big-endian 64-bit counter in bytes 8..15 of a 128-bit CTR
// block (NIST SP 800-38A: byte 15 is the LSB; carry beyond byte 8 is dropped).
template <BooleanContext Ctx>
inline void ctr_inc_be64(Ctx& ctx, typename Ctx::Wire block[128], uint64_t delta) {
	if (delta == 0) return;
	UInt_T<Ctx, 64> ctr(ctx);
	for (int byte = 0; byte < 8; ++byte) {            // pack bytes 15,14,...,8 LSB-first
		int src = 15 - byte;
		for (int k = 0; k < 8; ++k) ctr.w[byte * 8 + k] = block[src * 8 + k];
	}
	ctr = ctr + UInt_T<Ctx, 64>::constant(ctx, delta);
	for (int byte = 0; byte < 8; ++byte) {
		int dst = 15 - byte;
		for (int k = 0; k < 8; ++k) block[dst * 8 + k] = ctr.w[byte * 8 + k];
	}
}

// AES-128-CTR (NIST SP 800-38A): keystream block i = AES(key, counter_i), out =
// in ^ keystream, for length_bits bits (a partial final block is allowed). The
// 128-bit `iv` is the initial counter block; bytes 8..15 are the big-endian
// counter incremented per block. `start_chunk` offsets the initial counter.
template <BooleanContext Ctx>
inline void aes128_ctr(Ctx& ctx, const typename Ctx::Wire key[128], const typename Ctx::Wire iv[128],
                       const typename Ctx::Wire* in, typename Ctx::Wire* out, std::size_t length_bits,
                       uint64_t start_chunk = 0) {
	using W = typename Ctx::Wire;
	W round_keys[1408];
	aes128_key_schedule<Ctx>(ctx, key, round_keys);
	W counter[128];
	for (int i = 0; i < 128; ++i) counter[i] = iv[i];
	ctr_inc_be64<Ctx>(ctx, counter, start_chunk);
	for (std::size_t done = 0; done < length_bits; ) {
		W ks[128];
		aes128_encrypt_block<Ctx>(ctx, counter, round_keys, ks);
		std::size_t blk = std::min<std::size_t>(128, length_bits - done);
		for (std::size_t i = 0; i < blk; ++i) out[done + i] = ctx.xor_gate(in[done + i], ks[i]);
		done += blk;
		if (done < length_bits) ctr_inc_be64<Ctx>(ctx, counter, 1);   // no increment past the last block
	}
}

}  // namespace detail

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 8> aes_sbox(Ctx& ctx, const BitVec_T<Ctx, 8>& byte) {
	BitVec_T<Ctx, 8> out(ctx);
	detail::aes_sbox<Ctx>(ctx, byte.w.data(), out.w.data());
	return out;
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 8> aes_xtime(Ctx& ctx, const BitVec_T<Ctx, 8>& byte) {
	BitVec_T<Ctx, 8> out(ctx);
	detail::aes_xtime<Ctx>(ctx, byte.w.data(), out.w.data());
	return out;
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 1408> aes128_key_schedule(Ctx& ctx, const BitVec_T<Ctx, 128>& key) {
	BitVec_T<Ctx, 1408> expanded(ctx);
	detail::aes128_key_schedule<Ctx>(ctx, key.w.data(), expanded.w.data());
	return expanded;
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 128> aes128_encrypt_block(Ctx& ctx, const BitVec_T<Ctx, 128>& plaintext,
                                               const BitVec_T<Ctx, 1408>& expanded_key) {
	BitVec_T<Ctx, 128> ciphertext(ctx);
	detail::aes128_encrypt_block<Ctx>(ctx, plaintext.w.data(), expanded_key.w.data(), ciphertext.w.data());
	return ciphertext;
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 128> aes128_encrypt(Ctx& ctx, const BitVec_T<Ctx, 128>& plaintext,
                                         const BitVec_T<Ctx, 128>& key) {
	BitVec_T<Ctx, 128> ciphertext(ctx);
	detail::aes128_encrypt<Ctx>(ctx, plaintext.w.data(), key.w.data(), ciphertext.w.data());
	return ciphertext;
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 128> ctr_inc_be64(Ctx& ctx, const BitVec_T<Ctx, 128>& block, uint64_t delta) {
	BitVec_T<Ctx, 128> out(block);
	detail::ctr_inc_be64<Ctx>(ctx, out.w.data(), delta);
	return out;
}

template <BooleanContext Ctx, int N>
inline BitVec_T<Ctx, N> aes128_ctr(Ctx& ctx, const BitVec_T<Ctx, 128>& key,
                                   const BitVec_T<Ctx, 128>& iv,
                                   const BitVec_T<Ctx, N>& in,
                                   uint64_t start_chunk = 0) {
	static_assert(N >= 0, "aes128_ctr<N>: bit length must be non-negative");
	BitVec_T<Ctx, N> out(ctx);
	detail::aes128_ctr<Ctx>(ctx, key.w.data(), iv.w.data(), in.w.data(), out.w.data(),
	                        static_cast<std::size_t>(N), start_chunk);
	return out;
}

}  // namespace crypto
}  // namespace circuit
}  // namespace emp

#endif  // EMP_CIRCUIT_CRYPTO_AES128_H__
