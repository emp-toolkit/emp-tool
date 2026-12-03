// crypto/mitccrh.h — Multi-Instance Tweakable CCRH (Guo–Katz–Wang–Weng–Yu,
// eprint 2019/1168). A bucketed-key Davies-Meyer AES hash used by half-gates
// garbling. Read example() first; the rest is verification.
//
// What's in mitccrh.h:
//   MITCCRH<ReuseShift, Ahead>               a stream of single-use tweaks; start_point(),
//                                            next_gid()
//   setS(s)                                  install S, restart the gid stream at 0
//   hash<K, H>(blks)                         take the next bit_ceil(K)-aligned run of K
//                                            gids, hash K*H blocks under its bucket key:
//                                              y ^ AES_{S ^ (gid>>RS)}(y), y = c_j(x)
//   hash_cir<K, H>(blks)                     the same function
//   set_delta(delta), delta()                install / read Delta, for hash_pair
//   hash_pair<K>(h0, h1, x)                  x and x ^ Delta under one gid per lane:
//                                              h0[k] = H(x[k]), h1[k] = H(x[k] ^ Delta)
//   MITCCRHBulk<BatchSize, ReuseShift>       the general form: start_point(), next_gid(),
//                                            renew_ks(gid), runs that span buckets
// j = gid mod 2^RS is the gid's slot in its bucket, and c_j multiplies the block
// by one of eight GF(16) elements (c_0 = sigma), so the gids that share one bucket
// key (RS > 0) hash the same block to unrelated values, and so they do the blocks a
// party chooses, as long as those carry the secret offset Delta. Blocks with no
// offset can be made to meet (check_equalized_inputs).

#include "emp-tool/emp-tool.h"

#include <bit>
#include <chrono>
#include <cstdint>
#include <type_traits>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using namespace emp;
using namespace std;

// ---------- example ----------

static void example() {
	cout << "=== example ===\n";

	// (1) setS + hash<K, H>: feed K*H blocks; lane k hashes under the key of
	// bucket gid_k >> ReuseShift, its blocks multiplied by the map of its slot
	// gid_k mod 2^ReuseShift before the cipher and in the Davies-Meyer XOR-back.
	const block S = makeBlock(0xdeadbeefULL, 0xcafebabeULL);
	MITCCRH<> mit;
	mit.setS(S);

	block buf[8] = {
		makeBlock(0, 1), makeBlock(0, 2), makeBlock(0, 3), makeBlock(0, 4),
		makeBlock(0, 5), makeBlock(0, 6), makeBlock(0, 7), makeBlock(0, 8),
	};
	mit.hash<8, 1>(buf);
	cout << "  hash<8,1>(buf)[0]   = " << buf[0] << "\n";
	cout << "  hash<8,1>(buf)[7]   = " << buf[7] << "\n";

	// (2) hash_cir<K, H> is the same function, the name half-gates uses: a
	// garbler hashes both labels of a half under one gid (H = 2), the
	// evaluator the one it holds (H = 1).
	mit.setS(S);  // reset for a fresh transcript
	block buf2[2] = {makeBlock(0, 0xAA), makeBlock(0, 0xBB)};
	mit.hash_cir<2, 1>(buf2);
	cout << "  hash_cir<2,1>[0]    = " << buf2[0] << "\n";

	// (3) A run of K lanes starts at a multiple of bit_ceil(K), so it lies in
	// one bucket: three hash_cir<3, 1> calls take gids 0..2, 4..6 and 8..10.
	mit.setS(S);
	block buf3[3] = {makeBlock(0, 1), makeBlock(0, 2), makeBlock(0, 3)};
	mit.hash_cir<3, 1>(buf3);
	cout << "  hash_cir<3,1>[0]    = " << buf3[0] << "\n";

	// (4) MITCCRHBulk::renew_ks(gid) repositions the gid stream, so a second
	// tweak dimension can be laid out as gid gaps: here gate 5 uses gids 40..43,
	// one lane per destination, each a distinct (S, gid) with its bucket key and slot.
	MITCCRHBulk<8> bulk;
	bulk.setS(S);
	block buf4[4] = {makeBlock(0, 1), makeBlock(0, 2), makeBlock(0, 3), makeBlock(0, 4)};
	bulk.renew_ks(uint64_t{5} * 8);
	bulk.hash_cir<4, 1>(buf4);
	cout << "  gate 5 / gid 40 lane 0 = " << buf4[0] << "\n";

	// (5) set_delta + hash_pair: a garbler, or an OT sender, holds x and
	// x ^ Delta and hashes both under one gid. The slot map is linear, so the
	// second costs one XOR; the outputs are those of hash<K, 2> on the two.
	mit.setS(S);
	mit.set_delta(makeBlock(0x0123ULL, 0x4567ULL));
	block x[2] = {makeBlock(0, 0xAA), makeBlock(0, 0xBB)}, h0[2], h1[2];
	mit.hash_pair<2>(h0, h1, x);
	cout << "  hash_pair<2> h0[0]  = " << h0[0] << "   H(x[0])\n";
	cout << "  hash_pair<2> h1[0]  = " << h1[0] << "   H(x[0] ^ delta)\n";
}

// ---------- correctness ----------
//
// Reference, one block at a time:
//   ref(x, key, j) = y ^ AES_key(y),  y = c_j(x),
// key = S ^ makeBlock(gid >> RS, 0) and j = gid mod 2^RS; RS = 0 is the
// one-key-per-gid schedule, every gid in slot 0. c_j is computed here from the
// field, bit position by bit position, not from the header's word masks:
// GF(4) = {0, 1, w, w^2} as two bits (a1 a0) = a1 w + a0 with w^2 = w + 1, and
// GF(16) = GF(4)[s] / (s^2 + s + w^2) as (A, B) = A + B s. Bit b of the words
// (d3, d2, d1, d0) of a block, d0 the low word, is A = d3[b] w + d1[b],
// B = d2[b] w + d0[b]. The reference is independent in the construction (key
// derivation, slot maps, Davies-Meyer), not in the cipher: AES_set_encrypt_key /
// AES_ecb_encrypt_blks are the library's own AES, pinned to the FIPS-197 vector
// in test_aes.

static int gf4_mul(int a, int b) {
	const int a1 = a >> 1, a0 = a & 1, b1 = b >> 1, b0 = b & 1;
	const int hi = (a1 & b1) ^ (a1 & b0) ^ (a0 & b1);
	const int lo = (a1 & b1) ^ (a0 & b0);
	return (hi << 1) | lo;
}
struct Gf16 { int A, B; };   // A + B s
static Gf16 gf16_mul(Gf16 x, Gf16 c) {
	const int w2 = 3;
	const int ac = gf4_mul(x.A, c.A), bd = gf4_mul(x.B, c.B);
	return {ac ^ gf4_mul(bd, w2), gf4_mul(x.A, c.B) ^ gf4_mul(x.B, c.A) ^ bd};
}
// c_0 .. c_7 = w, w^2, s, s + 1, s + w, w s + 1, w s + w, w s + w^2.
static const Gf16 kSlotElement[8] = {{2, 0}, {3, 0}, {0, 1}, {1, 1}, {2, 1}, {1, 2}, {2, 2}, {3, 2}};

static block field_mul(block x, Gf16 c) {
	uint32_t d[4], o[4] = {0, 0, 0, 0};
	memcpy(d, &x, sizeof(d));
	for (int b = 0; b < 32; ++b) {
		const Gf16 e{(int)((((d[3] >> b) & 1) << 1) | ((d[1] >> b) & 1)),
		             (int)((((d[2] >> b) & 1) << 1) | ((d[0] >> b) & 1))};
		const Gf16 r = gf16_mul(e, c);
		o[3] |= (uint32_t)((r.A >> 1) & 1) << b;
		o[1] |= (uint32_t)(r.A & 1) << b;
		o[2] |= (uint32_t)((r.B >> 1) & 1) << b;
		o[0] |= (uint32_t)(r.B & 1) << b;
	}
	block y;
	memcpy(&y, o, sizeof(o));
	return y;
}
static block slot_map(block x, int j) { return field_mul(x, kSlotElement[j]); }

static block ref_hash(block x, block key, int j) {
	const block y = slot_map(x, j);
	AES_KEY ak;
	AES_set_encrypt_key(key, &ak);
	block c = y;
	AES_ecb_encrypt_blks<1>(&c, &ak);
	return c ^ y;
}
static block gid_key(block S, uint64_t g, int rs) { return S ^ makeBlock(g >> rs, 0); }
static int gid_slot(uint64_t g, int rs) { return (int)(g & ((uint64_t{1} << rs) - 1)); }
static bool same(block a, block b) { return memcmp(&a, &b, sizeof(block)) == 0; }

static_assert(std::is_same_v<MITCCRH<>, MITCCRH<3, 8>>,
              "MITCCRH's defaults are ReuseShift = 3 (8x key reuse, 3-bit MI deduction) and Ahead = 8");
static_assert(std::is_same_v<MITCCRHBulk<8>, MITCCRHBulk<8, 3>>,
              "MITCCRHBulk's default ReuseShift is 3");
// Both classes hold c_j(Delta) 64-byte aligned for the 512-bit loads, so the
// objects are 64-byte aligned, and memory for one from malloc must be aligned by
// hand before placement new. A change here changes what callers must do.
static_assert(alignof(MITCCRH<>) == 64 && alignof(MITCCRHBulk<8>) == 64,
              "MITCCRH and MITCCRHBulk are 64-byte aligned (detail::MitccrhDelta)");

static void report(const string &what, bool ok) {
	cout << left << setw(64) << what << (ok ? "OK" : "FAIL") << "\n";
}

// ---- the reference's field ----

// The reference implements the field it claims, so that agreement with it says
// the header's word masks are multiplications by c_0 .. c_7: c_0 is sigma,
// w^3 = 1 and w^2 = c_1, s^2 = s + w^2, and s has order 15.
static bool check_reference_field() {
	bool ok = true;
	block x;
	for (int trial = 0; trial < 64; ++trial) {
		PRG().random_block(&x, 1);
		ok &= same(slot_map(x, 0), sigma(x));
		ok &= same(slot_map(slot_map(x, 0), 0), slot_map(x, 1));
		ok &= same(slot_map(slot_map(slot_map(x, 0), 0), 0), x);
		ok &= same(slot_map(slot_map(x, 2), 2), slot_map(x, 2) ^ slot_map(x, 1));
		block p = x;
		for (int e = 1; e <= 15; ++e) {
			p = slot_map(p, 2);
			ok &= (e == 15) == same(p, x);
		}
	}
	report("  [reference: c_0 = sigma, w^3 = 1, s^2 = s + w^2, s^15 = 1]", ok);
	return ok;
}

// ReuseShift = 0 keys every gid, and every gid is in slot 0 with c_0 = sigma:
// the hash of Guo-Katz-Wang-Weng-Yu, E_{S ^ i}(sigma(x)) ^ sigma(x), with
// nothing added. Checked against sigma() itself, not the field reference.
static bool check_reuse_shift_0_is_gkwwy() {
	const block S = makeBlock(0x6b6bULL, 0x9e9eULL);
	auto gkwwy = [&](block x, uint64_t g) {
		const block y = sigma(x);
		AES_KEY ak;
		AES_set_encrypt_key(S ^ makeBlock(g, 0), &ak);
		block c = y;
		AES_ecb_encrypt_blks<1>(&c, &ak);
		return c ^ y;
	};
	MITCCRH<0> stream;
	MITCCRHBulk<8, 0> bulk;
	stream.setS(S);
	bulk.setS(S);
	bool ok = true;
	for (uint64_t g = 0; g < 40; ++g) {
		block in[3], out[3];
		PRG().random_block(in, 3);
		stream.hash<1, 3>(out, in);
		for (int h = 0; h < 3; ++h) ok &= same(out[h], gkwwy(in[h], g));
	}
	for (uint64_t g = 0; g < 40; g += 2) {
		block in[4], out[4];
		PRG().random_block(in, 4);
		bulk.hash<2, 2>(out, in);
		for (int k = 0; k < 2; ++k)
			for (int h = 0; h < 2; ++h) ok &= same(out[k * 2 + h], gkwwy(in[k * 2 + h], g + (uint64_t)k));
	}
	report("  [ReuseShift 0 = E_{S^i}(sigma(x)) ^ sigma(x), both classes]", ok);
	return ok;
}

// ---- known answers ----

// Values this implementation computes, the same on aarch64 and on x86. Every
// other check compares with the reference above, so a change made to both the
// header's maps and the reference's field (kMitccrhSlot and kSlotElement) would
// pass them while changing the bytes on the wire; it does not pass this one.
static bool check_known_answers() {
	const block S = makeBlock(0xdeadbeefULL, 0xcafebabeULL);
	bool ok = true;
	{
		MITCCRH<> h;
		h.setS(S);
		block b[8];
		for (int i = 0; i < 8; ++i) b[i] = makeBlock(0, (uint64_t)i + 1);
		h.hash<8, 1>(b);
		ok &= same(b[0], makeBlock(0x3551f76588c35179ULL, 0x2cf68b7b31301ed2ULL));
		ok &= same(b[7], makeBlock(0x9175b83b598bc176ULL, 0x15a3e8d930d56e0cULL));
	}
	{
		MITCCRH<> h;
		h.setS(S);
		block b[2] = {makeBlock(0, 0xAA), makeBlock(0, 0xBB)};
		h.hash_cir<2, 1>(b);
		ok &= same(b[1], makeBlock(0x126844ab00ab1ae5ULL, 0xd522ad7da9e39c67ULL));
	}
	{
		MITCCRH<0> h;   // a key per gid: the block hashed at gid 0, then at gid 1
		h.setS(S);
		block b[1] = {makeBlock(0, 7)};
		h.hash<1, 1>(b);
		h.hash<1, 1>(b);
		ok &= same(b[0], makeBlock(0x52911dcd94aa7c34ULL, 0x317e3c3d1116372eULL));
	}
	{
		MITCCRHBulk<8> h;
		h.setS(S);
		h.renew_ks(40);
		block b[4] = {makeBlock(0, 1), makeBlock(0, 2), makeBlock(0, 3), makeBlock(0, 4)};
		h.hash_cir<4, 1>(b);
		ok &= same(b[0], makeBlock(0xf2f281128bd07718ULL, 0xe24b1513592fab61ULL));
		ok &= same(b[3], makeBlock(0x2cbffe0769ed3ae7ULL, 0x5517a47019f023c9ULL));
	}
	{
		MITCCRH<> h;
		h.setS(S);
		h.set_delta(makeBlock(0x0123ULL, 0x4567ULL));
		block x[2] = {makeBlock(0, 0xAA), makeBlock(0, 0xBB)}, h0[2], h1[2];
		h.hash_pair<2>(h0, h1, x);
		ok &= same(h0[0], makeBlock(0x0ab1e6e320bbc2bcULL, 0xbcda1124b78ef72aULL));
		ok &= same(h1[1], makeBlock(0x2eac4e9b29c9f603ULL, 0xb15325f078b8a6f9ULL));
	}
	report("  [known answers (stream, ReuseShift 0, bulk, hash_pair)]", ok);
	return ok;
}

// ---- the slot maps' byte-shuffle controls, on every host ----

// One block's three controls applied as the shuffles do: each byte comes from
// the block's own 16 bytes, or is zero when the control byte is 0x80.
static block emulate_shuffles(block x, const uint8_t ctl[3][16]) {
	uint8_t in[16], out[16] = {};
	memcpy(in, &x, 16);
	for (int t = 0; t < 3; ++t)
		for (int q = 0; q < 16; ++q)
			if (!(ctl[t][q] & 0x80)) out[q] ^= in[ctl[t][q] & 15];
	block y;
	memcpy(&y, out, 16);
	return y;
}

// The one-block controls compute the slot maps (checked against the field), and
// every control byte is 0..15 or 0x80, the only values shuffle_bytes accepts.
static bool check_one_block_controls() {
	bool ok = true;
	for (int s = 0; s < 8; ++s) {
		const auto &e = detail::kMitccrhSlotCtl<1>.e[s][0];
		uint8_t ctl[3][16];
		memcpy(ctl, e.ctl, sizeof(ctl));
		for (int t = 0; t < 3; ++t)
			for (int q = 0; q < 16; ++q) ok &= ctl[t][q] < 16 || ctl[t][q] == 0x80;
		for (int trial = 0; trial < 32; ++trial) {
			block x;
			PRG().random_block(&x, 1);
			ok &= same(emulate_shuffles(x, ctl), slot_map(x, s));
		}
	}
	report("  [one-block shuffle controls = slot maps]", ok);
	return ok;
}

// The 2- and 4-block tiers run only on x86 with VAES, so their tables and step
// patterns are checked here on every host: for every run a tile can be given
// (K lanes of Span blocks in one bucket, first slot slot0, any vector offset b0),
// the controls a vector of N blocks loads must be, block by block, the one-block
// controls of that block's slot slot0 + (b0 + j) / Span.
template <int N, int Span>
static bool wide_controls_match() {
	bool ok = true;
	for (int K = 1; K <= 8; ++K)
		for (int slot0 = 0; slot0 + K <= 8; ++slot0)
			for (int b0 = 0; b0 + N <= K * Span; b0 += N) {
				const auto &e =
					detail::kMitccrhSlotCtl<N>.e[slot0 + b0 / Span][detail::mitccrh_slot_steps<N, Span>(b0)];
				for (int j = 0; j < N; ++j) {
					const auto &one = detail::kMitccrhSlotCtl<1>.e[slot0 + (b0 + j) / Span][0];
					for (int t = 0; t < 3; ++t)
						ok &= memcmp(e.ctl[t] + 16 * j, one.ctl[t], 16) == 0;
				}
			}
	return ok;
}
static bool check_wide_controls() {
	bool ok = [&]<int... Span>(std::integer_sequence<int, Span...>) {
		return ((wide_controls_match<2, Span + 1>() && wide_controls_match<4, Span + 1>()) && ...);
	}(std::make_integer_sequence<int, 12>{});
	report("  [2- and 4-block controls = per-block controls, Span 1..12]", ok);
	return ok;
}

// ---- MITCCRH: the stream of single-use tweaks ----

// Model of the stream: a call of K lanes starts at the next multiple of
// bit_ceil(K) and leaves the stream just past its K gids.
struct StreamModel {
	uint64_t gid = 0;
	uint64_t take(int K) {
		const uint64_t a = std::bit_ceil((uint64_t)K);
		const uint64_t g0 = (gid + a - 1) & ~(a - 1);
		gid = g0 + (uint64_t)K;
		return g0;
	}
};

// `calls` calls of hash<K, H> (or hash_cir) against the per-block reference.
// A small Ahead makes the stream refill its key batch often, so calls cross
// batch boundaries, bucket boundaries and (for K not a power of two) the gids
// the alignment skips.
template <int K, int H, int RS, int A, bool Cir>
static bool check_stream_against_reference(int calls) {
	const block S = makeBlock(0xdeadbeefULL, 0xcafebabeULL);
	MITCCRH<RS, A> mit;
	mit.setS(S);
	StreamModel model;
	bool ok = true;
	for (int call = 0; call < calls; ++call) {
		block in[K * H], out[K * H];
		PRG().random_block(in, K * H);
		if constexpr (Cir) mit.template hash_cir<K, H>(out, in);
		else mit.template hash<K, H>(out, in);
		const uint64_t g0 = model.take(K);
		for (int k = 0; k < K; ++k)
			for (int h = 0; h < H; ++h) {
				const uint64_t g = g0 + (uint64_t)k;
				ok &= same(out[k * H + h], ref_hash(in[k * H + h], gid_key(S, g, RS), gid_slot(g, RS)));
			}
	}
	ostringstream os;
	os << "  [MITCCRH<" << RS << "," << A << ">::" << (Cir ? "hash_cir<" : "hash<") << K << ","
	   << H << "> = reference]";
	report(os.str(), ok);
	return ok;
}

// Ahead decides only when keys are scheduled: three depths, one byte stream.
template <int K, int H>
static bool check_stream_ahead_invariance() {
	const block S = makeBlock(0x1111ULL, 0x2222ULL);
	MITCCRH<3, 1> a1;
	MITCCRH<3, 3> a3;
	MITCCRH<3, 8> a8;
	a1.setS(S); a3.setS(S); a8.setS(S);
	bool ok = true;
	for (int call = 0; call < 50; ++call) {
		block in[K * H], o1[K * H], o3[K * H], o8[K * H];
		PRG().random_block(in, K * H);
		a1.template hash_cir<K, H>(o1, in);
		a3.template hash_cir<K, H>(o3, in);
		a8.template hash_cir<K, H>(o8, in);
		ok &= memcmp(o1, o8, sizeof(o1)) == 0 && memcmp(o3, o8, sizeof(o3)) == 0;
	}
	ostringstream os;
	os << "  [MITCCRH Ahead 1/3/8, hash_cir<" << K << "," << H << ">: same bytes]";
	report(os.str(), ok);
	return ok;
}

// A stream and a bulk instance that take the same gids give the same bytes: for
// one power-of-two K per instance, MITCCRH<> hashes exactly as MITCCRHBulk<8>.
template <int K, int H>
static bool check_stream_matches_bulk() {
	static_assert(8 % K == 0, "one power-of-two K that divides the bulk batch");
	const block S = makeBlock(0x3333ULL, 0x4444ULL);
	MITCCRH<> stream;
	MITCCRHBulk<8> bulk;
	stream.setS(S); bulk.setS(S);
	bool ok = true;
	for (int call = 0; call < 50; ++call) {
		block in[K * H], os_[K * H], ob[K * H];
		PRG().random_block(in, K * H);
		stream.template hash<K, H>(os_, in);
		bulk.template hash<K, H>(ob, in);
		ok &= memcmp(os_, ob, sizeof(os_)) == 0;
	}
	ostringstream os;
	os << "  [MITCCRH = MITCCRHBulk<8>, hash<" << K << "," << H << ">]";
	report(os.str(), ok);
	return ok;
}

// setS in the middle of a key batch restarts the stream at gid 0 under the new
// S: the rest hashes as a fresh instance seeded with that S.
static bool check_stream_setS_restart() {
	const block S1 = makeBlock(0x5555ULL, 0x6666ULL), S2 = makeBlock(0x7777ULL, 0x8888ULL);
	MITCCRH<> mit, fresh;
	mit.setS(S1);
	block in[4], out[4], ref[4];
	for (int call = 0; call < 3; ++call) {   // stops inside the first key batch
		PRG().random_block(in, 4);
		mit.hash_cir<2, 2>(out, in);
	}
	mit.setS(S2);
	fresh.setS(S2);
	bool ok = true;
	for (int call = 0; call < 40; ++call) {
		PRG().random_block(in, 4);
		mit.hash_cir<2, 2>(out, in);
		fresh.hash_cir<2, 2>(ref, in);
		ok &= memcmp(out, ref, sizeof(out)) == 0;
	}
	ok &= same(mit.start_point(), S2);
	report("  [MITCCRH setS mid-batch restarts the stream]", ok);
	return ok;
}

// next_gid() is the first gid no hash has taken: it advances by K per call,
// after the call aligns its start to bit_ceil(K), and setS restarts it at 0.
static bool check_stream_next_gid() {
	MITCCRH<> mit;
	const block S1 = makeBlock(1, 2), S2 = makeBlock(3, 4);
	block b[8] = {};
	mit.setS(S1);
	bool ok = mit.next_gid() == 0 && same(mit.start_point(), S1);
	mit.hash<2, 1>(b);
	mit.hash<2, 1>(b);
	ok &= mit.next_gid() == 4;
	mit.hash<3, 1>(b);        // starts at 4 (a multiple of 4)
	ok &= mit.next_gid() == 7;
	mit.hash<8, 1>(b);        // starts at 8
	ok &= mit.next_gid() == 16;
	mit.hash<1, 1>(b);
	ok &= mit.next_gid() == 17;
	mit.setS(S2);
	ok &= mit.next_gid() == 0 && same(mit.start_point(), S2);
	report("  [MITCCRH next_gid / start_point]", ok);
	return ok;
}

// Mixed K on one stream: every call aligns to its own bit_ceil(K).
static bool check_stream_mixed_k() {
	const block S = makeBlock(0x9999ULL, 0xaaaaULL);
	MITCCRH<3, 2> mit;
	mit.setS(S);
	StreamModel model;
	bool ok = true;
	auto run = [&](auto k_tag) {
		constexpr int K = decltype(k_tag)::value;
		block in[K], out[K];
		PRG().random_block(in, K);
		mit.template hash<K, 1>(out, in);
		const uint64_t g0 = model.take(K);
		for (int k = 0; k < K; ++k)
			ok &= same(out[k], ref_hash(in[k], gid_key(S, g0 + (uint64_t)k, 3),
			                            gid_slot(g0 + (uint64_t)k, 3)));
	};
	for (int rep = 0; rep < 6; ++rep) {
		run(std::integral_constant<int, 1>{});
		run(std::integral_constant<int, 3>{});
		run(std::integral_constant<int, 2>{});
		run(std::integral_constant<int, 8>{});
		run(std::integral_constant<int, 5>{});
	}
	report("  [MITCCRH mixed K: each call aligns to bit_ceil(K)]", ok);
	return ok;
}

// Under the default shift, gids 0..7 share one AES key. Hashing the SAME block
// at each of them must give eight distinct values, each equal to the reference
// at its gid. (A bucketed hash without a slot term returns one value eight
// times, which lets a half-gates evaluator XOR two gates' rows down to 0 or
// Delta — see test_halfgate.cpp.)
template <class Hash>
static bool check_same_block_distinct_within_bucket(const char *name) {
	const block S = makeBlock(0x2468ULL, 0x1357ULL);
	Hash mit;
	mit.setS(S);
	block x;
	PRG().random_block(&x, 1);

	block out[8];
	for (int g = 0; g < 8; ++g) {
		out[g] = x;
		mit.template hash_cir<1, 1>(out + g);
	}
	bool ok = true;
	for (int g = 0; g < 8; ++g) {
		ok &= same(out[g], ref_hash(x, gid_key(S, (uint64_t)g, 3), gid_slot((uint64_t)g, 3)));
		for (int g2 = 0; g2 < g; ++g2) ok &= !same(out[g], out[g2]);
	}
	ostringstream os;
	os << "  [" << name << " same block, 8 gids of one bucket: distinct]";
	report(os.str(), ok);
	return ok;
}

// ---- properties both classes share ----

// hash and hash_cir are one function.
template <class Hash, int K, int H>
static bool check_hash_is_hash_cir(const char *name) {
	const block S = makeBlock(0x1234ULL, 0x5678ULL);
	Hash a, b;
	a.setS(S); b.setS(S);
	bool ok = true;
	for (int call = 0; call < 20; ++call) {
		block in[K * H];
		PRG().random_block(in, K * H);
		block via_hash[K * H], via_cir[K * H];
		memcpy(via_hash, in, sizeof(in));
		memcpy(via_cir, in, sizeof(in));
		a.template hash<K, H>(via_hash);
		b.template hash_cir<K, H>(via_cir);
		ok &= memcmp(via_hash, via_cir, sizeof(in)) == 0;
	}
	ostringstream os;
	os << "  [" << name << " hash<" << K << "," << H << "> = hash_cir<" << K << "," << H << ">]";
	report(os.str(), ok);
	return ok;
}

// The reason for the slot maps. A party that chooses the hashed blocks controls
// their differences, not their values: what is hashed is w ^ Delta with Delta
// secret, so x below is random and d = w ^ w' is the chosen part. Under one
// bucket key, x at gid i and x ^ d at gid i' != i must never hash alike, for any
// fixed d. A public XOR offset in place of the slot maps fails here: with
// y = sigma(x) ^ makeBlock(i, 0), the difference d = makeBlock(0, i ^ i')
// collides at every x, and with y = x ^ makeBlock(i, 0) the difference
// makeBlock(i ^ i', 0) does.
template <class Hash>
static bool check_chosen_differences(const char *name) {
	const block S = makeBlock(0x0dd5ULL, 0xd1ffULL);
	Hash mit;
	mit.setS(S);
	PRG prg;
	bool ok = true;
	int pairs = 0;
	for (int i = 0; i < 8; ++i)
		for (int i2 = 0; i2 < 8; ++i2) {
			if (i == i2) continue;
			block random_d;
			prg.random_block(&random_d, 1);
			const block ds[4] = {makeBlock(0, (uint64_t)(i ^ i2)), makeBlock((uint64_t)(i ^ i2), 0),
			                     zero_block, random_d};
			for (const block d : ds) {
				block buf[8];
				prg.random_block(buf, 8);
				buf[i2] = buf[i] ^ d;
				mit.template hash<8, 1>(buf);   // one call: gids 8c .. 8c + 7, one bucket
				ok &= !same(buf[i], buf[i2]);
				++pairs;
			}
		}
	ostringstream os;
	os << "  [" << name << " " << pairs << " chosen differences in a bucket: distinct]";
	report(os.str(), ok);
	return ok;
}

template <class Hash, int K, int H, bool Cir>
static bool check_out_of_place(const char *name) {
	const block S = makeBlock(0x9999ULL, 0xaaaaULL);
	Hash in_place, out_place;
	in_place.setS(S); out_place.setS(S);

	bool ok = true;
	for (int call = 0; call < 3; ++call) {
		block in[K * H];
		PRG().random_block(in, K * H);
		block saved[K * H], via_in_place[K * H], via_out_place[K * H];
		memcpy(saved, in, sizeof(in));
		memcpy(via_in_place, in, sizeof(in));
		if constexpr (Cir) {
			in_place.template hash_cir<K, H>(via_in_place);
			out_place.template hash_cir<K, H>(via_out_place, in);
		} else {
			in_place.template hash<K, H>(via_in_place);
			out_place.template hash<K, H>(via_out_place, in);
		}
		ok &= memcmp(via_in_place, via_out_place, sizeof(in)) == 0 &&
		      memcmp(in, saved, sizeof(in)) == 0;
	}
	ostringstream os;
	os << "  [" << name << (Cir ? " hash_cir<" : " hash<") << K << "," << H
	   << "> out-of-place = in-place]";
	report(os.str(), ok);
	return ok;
}

// ---- hash_pair: x and x ^ Delta under one gid ----

// hash_pair<K> against the reference on x and x ^ Delta at each lane's gid. It
// takes its gids as hash<K, H> does, so the stream model applies. Every fourth
// call is a hash<1, 1> on the same stream, and every other pair call hashes in
// place (h0 = x).
template <int K, int RS, int A>
static bool check_pair_against_reference(int calls) {
	const block S = makeBlock(0xfeedULL, 0xbeefULL);
	block delta;
	PRG().random_block(&delta, 1);
	MITCCRH<RS, A> mit;
	mit.setS(S);
	mit.set_delta(delta);
	StreamModel model;
	bool ok = same(mit.delta(), delta);
	for (int call = 0; call < calls; ++call) {
		if (call % 4 == 3) {
			block one, in;
			PRG().random_block(&one, 1);
			in = one;
			mit.template hash<1, 1>(&one);
			const uint64_t g = model.take(1);
			ok &= same(one, ref_hash(in, gid_key(S, g, RS), gid_slot(g, RS)));
			continue;
		}
		block x[K], saved[K], h0[K], h1[K];
		PRG().random_block(x, K);
		memcpy(saved, x, sizeof(x));
		if (call % 2 == 0) {
			mit.template hash_pair<K>(h0, h1, x);
			ok &= memcmp(x, saved, sizeof(x)) == 0;
		} else {
			memcpy(h0, x, sizeof(x));
			mit.template hash_pair<K>(h0, h1, h0);
		}
		const uint64_t g0 = model.take(K);
		for (int k = 0; k < K; ++k) {
			const uint64_t g = g0 + (uint64_t)k;
			ok &= same(h0[k], ref_hash(saved[k], gid_key(S, g, RS), gid_slot(g, RS)));
			ok &= same(h1[k], ref_hash(saved[k] ^ delta, gid_key(S, g, RS), gid_slot(g, RS)));
		}
	}
	ostringstream os;
	os << "  [MITCCRH<" << RS << "," << A << ">::hash_pair<" << K << "> = reference]";
	report(os.str(), ok);
	return ok;
}

// hash_pair<K> gives the blocks hash<K, 2> gives on the lanes {x[k], x[k] ^ Delta},
// on two instances that take the same gids. A MITCCRHBulk starts at gid0: from
// gid 7 every schedule spans two buckets, and each lane runs under its own key.
template <class Hash, int K>
static bool check_pair_matches_hash(const char *name, uint64_t gid0 = 0) {
	const block S = makeBlock(0xabcdULL, 0xef01ULL);
	block delta;
	PRG().random_block(&delta, 1);
	Hash pair, plain;
	pair.setS(S);
	plain.setS(S);
	if constexpr (requires(Hash h) { h.renew_ks(uint64_t{0}); }) {
		pair.renew_ks(gid0);
		plain.renew_ks(gid0);
	}
	pair.set_delta(delta);
	bool ok = true;
	for (int call = 0; call < 40; ++call) {
		block x[K], h0[K], h1[K], lanes[2 * K];
		PRG().random_block(x, K);
		for (int k = 0; k < K; ++k) {
			lanes[2 * k] = x[k];
			lanes[2 * k + 1] = x[k] ^ delta;
		}
		pair.template hash_pair<K>(h0, h1, x);
		plain.template hash<K, 2>(lanes);
		for (int k = 0; k < K; ++k) ok &= same(h0[k], lanes[2 * k]) && same(h1[k], lanes[2 * k + 1]);
	}
	ostringstream os;
	os << "  [" << name << " hash_pair<" << K << "> = hash<" << K << ",2> of the pairs"
	   << (gid0 ? ", gid " + to_string(gid0) + " on" : string()) << "]";
	report(os.str(), ok);
	return ok;
}

// setS keeps Delta: a stream restarted under S2 hashes its pairs as a fresh
// instance under S2 with the same Delta, which may also be set before setS.
static bool check_pair_delta_kept_by_setS() {
	const block S1 = makeBlock(0x10ULL, 0x20ULL), S2 = makeBlock(0x30ULL, 0x40ULL);
	block delta;
	PRG().random_block(&delta, 1);
	MITCCRH<> mit, fresh;
	mit.set_delta(delta);
	mit.setS(S1);
	block x[2], h0[2], h1[2], r0[2], r1[2];
	PRG().random_block(x, 2);
	mit.hash_pair<2>(h0, h1, x);
	mit.setS(S2);
	fresh.setS(S2);
	fresh.set_delta(delta);
	bool ok = same(mit.delta(), delta);
	for (int call = 0; call < 20; ++call) {
		PRG().random_block(x, 2);
		mit.hash_pair<2>(h0, h1, x);
		fresh.hash_pair<2>(r0, r1, x);
		ok &= memcmp(h0, r0, sizeof(h0)) == 0 && memcmp(h1, r1, sizeof(h1)) == 0;
	}
	report("  [MITCCRH setS keeps Delta]", ok);
	return ok;
}

// The limit of the guarantee. The slot maps keep apart blocks that carry the
// secret offset, not bare blocks: x at slot i and c_i2^-1(c_i(x)) at slot i2 reach
// one cipher input, so their bare hashes are equal. With Delta added, the two
// cipher inputs differ by (c_i ^ c_i2)(Delta), and the hashes must differ.
static block slot_map_inv(block x, int j) {   // c_j^15 = 1, so c_j^14 = c_j^-1
	for (int e = 0; e < 14; ++e) x = slot_map(x, j);
	return x;
}
template <class Hash>
static bool check_equalized_inputs(const char *name) {
	block delta;
	PRG().random_block(&delta, 1);
	Hash mit;
	mit.setS(makeBlock(0xe9a1ULL, 0x12edULL));
	mit.set_delta(delta);
	bool ok = true;
	for (int i = 0; i < 8; ++i)
		for (int i2 = 0; i2 < 8; ++i2) {
			if (i == i2) continue;
			block x[8], h0[8], h1[8];
			PRG().random_block(x, 8);
			x[i2] = slot_map_inv(slot_map(x[i], i), i2);   // one cipher input at both gids
			mit.template hash_pair<8>(h0, h1, x);          // one bucket: lane k in slot k
			ok &= same(h0[i], h0[i2]);
			ok &= !same(h1[i], h1[i2]);
		}
	ostringstream os;
	os << "  [" << name << " equalized: bare blocks meet, offset ones not]";
	report(os.str(), ok);
	return ok;
}

// MITCCRHBulk::hash_pair in place (h0 = x), with Delta set before setS, which
// must keep it. From gid0, schedules of B gids: B = 2 from gid 1 runs uniform
// schedules that start mid-bucket (slots 1, 3, 5) and one that straddles
// ([7, 8]); B = 4 from gid 2 starts mid-bucket at slot 2 and straddles at
// [6, 9]; B = 8 from gid 7 always straddles.
template <int B>
static bool check_bulk_pair_in_place(uint64_t gid0) {
	const block S = makeBlock(0x1357ULL, 0x2468ULL);
	block delta;
	PRG().random_block(&delta, 1);
	MITCCRHBulk<B, 3> mit;
	mit.set_delta(delta);
	mit.setS(S);
	mit.renew_ks(gid0);
	bool ok = same(mit.delta(), delta);
	for (int call = 0; call < 24; ++call) {
		block x[B], saved[B], h1[B];
		PRG().random_block(x, B);
		memcpy(saved, x, sizeof(x));
		mit.template hash_pair<B>(x, h1, x);
		for (int k = 0; k < B; ++k) {
			const uint64_t g = gid0 + (uint64_t)(call * B + k);
			ok &= same(x[k], ref_hash(saved[k], gid_key(S, g, 3), gid_slot(g, 3)));
			ok &= same(h1[k], ref_hash(saved[k] ^ delta, gid_key(S, g, 3), gid_slot(g, 3)));
		}
	}
	ostringstream os;
	os << "  [MITCCRHBulk<" << B << "> hash_pair in place from gid " << gid0 << " = reference]";
	report(os.str(), ok);
	return ok;
}

// ---- MITCCRHBulk: the general form ----

// hash<K, H> from an unaligned gid0 = 7 (RS > 0 exercises the
// bucket-straddling renewal path), two calls back to back: the second call
// continues the schedule when K < B, and renews when K == B (into the same
// bucket when 2^RS > B, taking the cached schedule), against the per-block
// reference. The gid stream is contiguous across both cases, so lane 0 of
// the second call is gid0 + K.
template <int K, int H, int B = 8, int RS = 3>
static bool check_bulk_hash_against_reference(uint64_t gid0 = 7) {
	static_assert(K <= B && B % K == 0, "MITCCRHBulk<B> requires K | B");
	const block S = makeBlock(0xdeadbeefULL, 0xcafebabeULL);

	MITCCRHBulk<B, RS> mit;
	mit.setS(S);
	mit.renew_ks(gid0);

	bool ok = true;
	for (int call = 0; call < 2; ++call) {
		block in[K * H], out[K * H];
		PRG().random_block(in, K * H);
		mit.template hash<K, H>(out, in);
		for (int k = 0; k < K; ++k)
			for (int h = 0; h < H; ++h) {
				const uint64_t g = gid0 + (uint64_t)(call * K + k);
				ok &= same(out[k * H + h],
				           ref_hash(in[k * H + h], gid_key(S, g, RS), gid_slot(g, RS)));
			}
	}
	ostringstream os;
	os << "  [MITCCRHBulk<" << B << "," << RS << ">::hash<" << K << "," << H << "> = reference, gid "
	   << gid0 << "]";
	report(os.str(), ok);
	return ok;
}

// Default-shift bucketing across renewals: 8 consecutive hash<2,2> calls
// advance gid 0..15 = bucket 0 then bucket 1 (two renewals; the second batch
// goes through the single-bucket schedule-once path). Every block must equal
// bucket-keyed reference with each gid's slot map.
static bool check_bulk_bucket_sequence() {
	const block S = makeBlock(0x7777ULL, 0x1111ULL);
	MITCCRHBulk<8> mit;        // default ReuseShift = 3
	mit.setS(S);

	bool ok = true;
	for (int call = 0; call < 8; ++call) {     // lanes for gids 2*call, 2*call+1
		block in[4];
		PRG().random_block(in, 4);
		block out[4];
		mit.hash<2, 2>(out, in);
		for (int k = 0; k < 2; ++k) {
			const uint64_t g = (uint64_t)(2 * call + k);
			for (int j = 0; j < 2; ++j)
				ok &= same(out[k * 2 + j],
				           ref_hash(in[k * 2 + j], gid_key(S, g, 3), gid_slot(g, 3)));
		}
	}
	report("  [MITCCRHBulk default-shift buckets across renewals]", ok);
	return ok;
}

// A bucket wider than the schedule: MITCCRHBulk<2, 3> renews every two gids
// and schedules a bucket's key only on entering the bucket, so three of every
// four renewals reuse the cached schedule. Every block against the reference.
static bool check_bulk_bucket_cache() {
	const block S = makeBlock(0x4242ULL, 0x2424ULL);
	MITCCRHBulk<2, 3> mit;
	mit.setS(S);
	bool ok = true;
	for (int call = 0; call < 12; ++call) {
		block in[2], out[2];
		PRG().random_block(in, 2);
		mit.hash<2, 1>(out, in);
		for (int k = 0; k < 2; ++k) {
			const uint64_t g = (uint64_t)(2 * call + k);
			ok &= same(out[k], ref_hash(in[k], gid_key(S, g, 3), gid_slot(g, 3)));
		}
	}
	report("  [MITCCRHBulk<2,3> cached bucket schedule across renewals]", ok);
	return ok;
}

// renew_ks(gid) repositions the stream: afterwards lane k of the next hash is
// gid + k, bucket key and slot included — the hook for laying a second tweak
// dimension out as gid gaps. Checked at a bucket-aligned gid (uniform batch)
// and at an unaligned one (the batch straddles two buckets).
static bool check_bulk_renew_ks_repositions() {
	const block S = makeBlock(0x5a5aULL, 0xa5a5ULL);
	bool ok = true;
	for (uint64_t g : {uint64_t{40}, uint64_t{1000003}}) {
		MITCCRHBulk<8> mit;
		mit.setS(S);
		block in[4], out[4];
		PRG().random_block(in, 4);
		mit.renew_ks(g);
		mit.hash_cir<4, 1>(out, in);
		for (int k = 0; k < 4; ++k)
			ok &= same(out[k], ref_hash(in[k], gid_key(S, g + k, 3), gid_slot(g + k, 3)));
	}
	report("  [MITCCRHBulk renew_ks(gid) repositions the lanes]", ok);
	return ok;
}

// Out-of-place = in-place from unaligned gids (after renew_ks).
template <int K, int H, bool Cir>
static bool check_bulk_out_of_place_unaligned() {
	const block S = makeBlock(0xbbbbULL, 0xccccULL);
	const uint64_t gid0 = Cir ? 77 : 42;
	MITCCRHBulk<8> in_place, out_place;
	in_place.setS(S); out_place.setS(S);
	in_place.renew_ks(gid0); out_place.renew_ks(gid0);

	block in[K * H];
	PRG().random_block(in, K * H);
	block saved[K * H], via_in_place[K * H], via_out_place[K * H];
	memcpy(saved, in, sizeof(in));
	memcpy(via_in_place, in, sizeof(in));
	if constexpr (Cir) {
		in_place.template hash_cir<K, H>(via_in_place);
		out_place.template hash_cir<K, H>(via_out_place, in);
	} else {
		in_place.template hash<K, H>(via_in_place);
		out_place.template hash<K, H>(via_out_place, in);
	}
	bool ok = memcmp(via_in_place, via_out_place, sizeof(in)) == 0 &&
	          memcmp(in, saved, sizeof(in)) == 0;
	ostringstream os;
	os << "  [MITCCRHBulk" << (Cir ? " hash_cir<" : " hash<") << K << "," << H
	   << "> out-of-place = in-place, gid " << gid0 << "]";
	report(os.str(), ok);
	return ok;
}

// next_gid() through setS, partial and full schedules, renew_ks(gid), and a
// second setS; start_point() returns S.
static bool check_bulk_next_gid() {
	MITCCRHBulk<8> mit;
	const block S1 = makeBlock(1, 2), S2 = makeBlock(3, 4);
	block b[8] = {};
	mit.setS(S1);
	bool ok = mit.next_gid() == 0 && same(mit.start_point(), S1);
	mit.hash<2, 1>(b);
	mit.hash<2, 1>(b);
	ok &= mit.next_gid() == 4;
	mit.hash<4, 1>(b);
	ok &= mit.next_gid() == 8;    // schedule used up: the next one starts at 8
	mit.hash<2, 1>(b);
	ok &= mit.next_gid() == 10;
	mit.renew_ks(99);
	ok &= mit.next_gid() == 99;
	mit.hash<1, 1>(b);
	ok &= mit.next_gid() == 100;
	mit.setS(S2);
	ok &= mit.next_gid() == 0 && same(mit.start_point(), S2);
	report("  [MITCCRHBulk next_gid / start_point]", ok);
	return ok;
}

// One instance hashing with more than one K: hash<1,1>, then hash<2,1> twelve
// times. A hash whose K lanes do not fit the schedule's remaining lanes starts
// a new schedule and skips the leftover lane, so no lane reads past the
// schedule and no gid repeats. Every block is checked against the one-block
// reference at the gid this rule gives (run under ASan to see an over-read).
template <int RS>
static bool check_bulk_mixed_k() {
	const block S = makeBlock(0x5eedULL, 0xf00dULL);
	constexpr int B = 8;
	MITCCRHBulk<B, RS> mit;
	mit.setS(S);
	uint64_t sched0 = 0, next_sched = 0;   // model of the schedule
	int used = B;
	auto take = [&](int K) {
		if (used + K > B) { sched0 = next_sched; next_sched += B; used = 0; }
		const uint64_t g = sched0 + (uint64_t)used;
		used += K;
		return g;
	};
	bool ok = true;
	auto check = [&](const block* in, const block* out, int K, uint64_t g) {
		for (int k = 0; k < K; ++k)
			ok &= same(out[k], ref_hash(in[k], gid_key(S, g + (uint64_t)k, RS),
			                             gid_slot(g + (uint64_t)k, RS)));
	};
	block in[2], out[2];
	PRG().random_block(in, 2);
	mit.template hash<1, 1>(out, in);
	check(in, out, 1, take(1));
	for (int call = 0; call < 12; ++call) {
		PRG().random_block(in, 2);
		mit.template hash<2, 1>(out, in);
		check(in, out, 2, take(2));
	}
	ok &= mit.next_gid() == sched0 + (uint64_t)used;
	ostringstream os;
	os << "  [MITCCRHBulk mixed K, ReuseShift " << RS << "]";
	report(os.str(), ok);
	return ok;
}

static bool run_correctness() {
	cout << "=== correctness: the reference ===\n";
	bool ok = true;
	ok &= check_reference_field();
	ok &= check_reuse_shift_0_is_gkwwy();
	ok &= check_one_block_controls();
	ok &= check_wide_controls();
	ok &= check_known_answers();

	cout << "=== correctness: MITCCRH (stream) ===\n";
	ok &= check_stream_against_reference<1, 1, 3, 8, false>(40);
	ok &= check_stream_against_reference<1, 4, 3, 3, true>(40);
	ok &= check_stream_against_reference<2, 1, 3, 1, true>(40);    // half-gate evaluator; one key per batch
	ok &= check_stream_against_reference<2, 2, 3, 8, true>(40);    // half-gate garbler
	ok &= check_stream_against_reference<4, 1, 3, 3, false>(40);
	ok &= check_stream_against_reference<8, 1, 3, 8, false>(40);   // COT receiver
	ok &= check_stream_against_reference<8, 2, 3, 2, false>(40);   // COT sender
	ok &= check_stream_against_reference<4, 3, 3, 8, true>(40);    // bucket wider than a call; odd span
	ok &= check_stream_against_reference<2, 5, 3, 8, false>(40);   // span 5: vectors cross slots
	ok &= check_stream_against_reference<3, 1, 2, 3, true>(40);    // K not a power of two
	ok &= check_stream_against_reference<6, 2, 3, 8, true>(40);    // 6 lanes in an aligned run of 8
	ok &= check_stream_against_reference<6, 1, 3, 1, true>(40);
	ok &= check_stream_against_reference<7, 2, 3, 4, true>(30);    // 7 lanes in an aligned run of 8
	ok &= check_stream_against_reference<2, 2, 1, 8, true>(40);    // ReuseShift 1: buckets of 2
	ok &= check_stream_against_reference<4, 1, 2, 2, false>(40);   // ReuseShift 2: buckets of 4
	ok &= check_stream_against_reference<1, 2, 0, 5, true>(40);    // ReuseShift 0: a key per gid
	ok &= check_stream_against_reference<1, 6, 3, 8, true>(40);    // many blocks per tweak
	// Runs of 20 or more blocks under one key: on VAES-512 the wide tiles are
	// issued in groups of four (apply_grouped), each group at its own offset.
	ok &= check_stream_against_reference<8, 3, 3, 8, true>(30);    // 24 blocks
	ok &= check_stream_against_reference<8, 4, 3, 2, false>(30);   // 32 blocks
	ok &= check_stream_against_reference<4, 5, 3, 8, true>(30);    // 20 blocks, slot0 0 or 4
	ok &= check_stream_against_reference<2, 10, 3, 8, false>(30);  // 20 blocks, slot0 0, 2, 4 or 6
	ok &= check_stream_ahead_invariance<2, 2>();
	ok &= check_stream_ahead_invariance<6, 1>();
	ok &= check_stream_matches_bulk<1, 1>();
	ok &= check_stream_matches_bulk<2, 2>();
	ok &= check_stream_matches_bulk<4, 1>();
	ok &= check_stream_matches_bulk<8, 2>();
	ok &= check_stream_setS_restart();
	ok &= check_stream_next_gid();
	ok &= check_stream_mixed_k();
	ok &= check_same_block_distinct_within_bucket<MITCCRH<>>("MITCCRH");
	ok &= check_chosen_differences<MITCCRH<>>("MITCCRH");
	ok &= check_hash_is_hash_cir<MITCCRH<>, 2, 1>("MITCCRH");
	ok &= check_hash_is_hash_cir<MITCCRH<>, 2, 2>("MITCCRH");
	ok &= check_hash_is_hash_cir<MITCCRH<>, 8, 1>("MITCCRH");
	ok &= check_out_of_place<MITCCRH<>, 1, 1, false>("MITCCRH");
	ok &= check_out_of_place<MITCCRH<>, 8, 4, false>("MITCCRH");
	ok &= check_out_of_place<MITCCRH<>, 2, 1, true>("MITCCRH");
	ok &= check_out_of_place<MITCCRH<>, 6, 2, true>("MITCCRH");

	cout << "=== correctness: hash_pair (x and x ^ Delta under one gid) ===\n";
	ok &= check_pair_against_reference<1, 3, 8>(40);
	ok &= check_pair_against_reference<2, 3, 8>(60);   // half-gate garbler
	ok &= check_pair_against_reference<2, 3, 1>(40);   // one key per batch
	ok &= check_pair_against_reference<4, 3, 3>(40);
	ok &= check_pair_against_reference<8, 3, 8>(40);   // OT sender
	ok &= check_pair_against_reference<8, 3, 2>(40);
	ok &= check_pair_against_reference<3, 2, 3>(40);   // K not a power of two
	ok &= check_pair_against_reference<6, 3, 8>(40);   // 6 lanes in an aligned run of 8
	ok &= check_pair_against_reference<7, 3, 4>(30);
	ok &= check_pair_against_reference<2, 1, 8>(40);   // ReuseShift 1: buckets of 2
	ok &= check_pair_against_reference<4, 2, 2>(40);   // ReuseShift 2: buckets of 4
	ok &= check_pair_against_reference<1, 0, 5>(40);   // ReuseShift 0: a key per gid
	ok &= check_pair_matches_hash<MITCCRH<>, 2>("MITCCRH");
	ok &= check_pair_matches_hash<MITCCRH<>, 8>("MITCCRH");
	ok &= check_pair_matches_hash<MITCCRHBulk<8>, 2>("MITCCRHBulk");
	ok &= check_pair_matches_hash<MITCCRHBulk<8>, 8>("MITCCRHBulk");
	ok &= check_pair_matches_hash<MITCCRHBulk<8>, 2>("MITCCRHBulk", 7);
	ok &= check_pair_matches_hash<MITCCRHBulk<8>, 8>("MITCCRHBulk", 7);
	ok &= check_pair_matches_hash<MITCCRHBulk<8, 0>, 4>("MITCCRHBulk<8, 0>");
	ok &= check_pair_delta_kept_by_setS();
	ok &= check_equalized_inputs<MITCCRH<>>("MITCCRH");
	ok &= check_equalized_inputs<MITCCRHBulk<8>>("MITCCRHBulk");
	ok &= check_bulk_pair_in_place<2>(1);
	ok &= check_bulk_pair_in_place<4>(2);
	ok &= check_bulk_pair_in_place<8>(0);
	ok &= check_bulk_pair_in_place<8>(7);

	cout << "=== correctness: MITCCRHBulk ===\n";
	ok &= check_bulk_next_gid();
	ok &= check_bulk_mixed_k<0>();
	ok &= check_bulk_mixed_k<3>();
	ok &= check_bulk_hash_against_reference<1, 1>();
	ok &= check_bulk_hash_against_reference<1, 4>();
	ok &= check_bulk_hash_against_reference<2, 1>();
	ok &= check_bulk_hash_against_reference<4, 1>();
	ok &= check_bulk_hash_against_reference<8, 1>();
	ok &= check_bulk_hash_against_reference<8, 4>();
	ok &= check_bulk_hash_against_reference<2, 2, 8, 0>();   // one-key-per-gid schedule
	ok &= check_bulk_hash_against_reference<8, 2, 8, 0>();
	ok &= check_bulk_hash_against_reference<2, 2, 4, 3>();   // bucket wider than the batch
	ok &= check_bulk_hash_against_reference<4, 2, 4, 3>();
	ok &= check_bulk_hash_against_reference<1, 3, 8, 3>();   // odd lane span
	ok &= check_bulk_hash_against_reference<4, 6, 4, 2>();   // B = 4, RS = 2: from gid 7 every schedule straddles
	ok &= check_bulk_hash_against_reference<8, 4>(0);        // aligned: one key, 32-block runs
	ok &= check_bulk_hash_against_reference<4, 6, 4, 3>(0);  // 24-block runs, slot0 0 then 4 (cached bucket)
	ok &= check_bulk_hash_against_reference<1, 4, 1, 3>();   // B = 1 (one lane per schedule)
	ok &= check_bulk_hash_against_reference<16, 1, 16, 3>(); // B = 16: every batch straddles two buckets
	ok &= check_bulk_bucket_sequence();
	ok &= check_bulk_bucket_cache();
	ok &= check_bulk_renew_ks_repositions();
	ok &= check_same_block_distinct_within_bucket<MITCCRHBulk<8>>("MITCCRHBulk");
	ok &= check_chosen_differences<MITCCRHBulk<8>>("MITCCRHBulk");
	ok &= check_hash_is_hash_cir<MITCCRHBulk<8>, 2, 1>("MITCCRHBulk");
	ok &= check_hash_is_hash_cir<MITCCRHBulk<8>, 2, 2>("MITCCRHBulk");
	ok &= check_hash_is_hash_cir<MITCCRHBulk<8>, 8, 1>("MITCCRHBulk");
	ok &= check_bulk_out_of_place_unaligned<1, 1, false>();
	ok &= check_bulk_out_of_place_unaligned<8, 4, false>();
	ok &= check_bulk_out_of_place_unaligned<2, 1, true>();
	ok &= check_bulk_out_of_place_unaligned<8, 1, true>();
	return ok;
}

int main(int /*argc*/, char ** /*argv*/) {
	example();
	cout << "\n";
	if (!run_correctness()) {
		cerr << "CORRECTNESS FAILURE\n";
		return 1;
	}
	return 0;
}
