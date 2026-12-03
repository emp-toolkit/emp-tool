#ifndef EMP_MITCCRH_H__
#define EMP_MITCCRH_H__
#include "emp-tool/runtime/crypto/aes.h"
#include <bit>
#include <cstdint>

namespace emp {

/*
 * [REF] "Better Concrete Security for Half-Gates Garbling (in the Multi-Instance Setting)"
 *       https://eprint.iacr.org/2019/1168.pdf
 * [REF] "Better Security-Efficiency Trade-Offs in Permutation-Based Two-Party Computation"
 *       https://eprint.iacr.org/2022/080.pdf
 *
 * The first paper's hash is MMO^E(x, i) = E_{S ⊕ i}(σ(x)) ⊕ σ(x): a fresh AES key
 * per tweak i (the gate id, gid), with σ(x_L ‖ x_R) = (x_L ⊕ x_R) ‖ x_L.
 * Scheduling a key per gid dominates its cost, so this hash lets a BUCKET of
 * 2^ReuseShift consecutive gids share the key S ⊕ (i >> ReuseShift), and lets the
 * gid's SLOT in its bucket, j = i mod 2^ReuseShift, pick the linear map that σ is
 * in the paper:
 *
 *   H(x, i) = y ⊕ E_{S ⊕ (i >> ReuseShift)}(y),   y = c_j(x).
 *
 * The slot maps c_0, ..., c_7 are multiplications by eight elements of GF(16),
 * none of them 0 or 1 (the field and the maps are given below), and c_0 = σ, so
 * with ReuseShift = 0 this is the first paper's hash. hash and hash_cir compute
 * this one function.
 *
 * The slot maps keep the hash correlation robust when the party that sees its
 * outputs also chooses the hashed blocks, as an OT receiver chooses its strings.
 * Under a secret offset Δ, the queries w at gid i and w' at gid i' of one bucket
 * reach the same cipher input only if (c_j ⊕ c_j')(Δ) = c_j(w) ⊕ c_j'(w'). Distinct
 * field elements make c_j ⊕ c_j' a bijection, so blocks chosen without Δ satisfy
 * this with probability 2^-ρ, ρ the min-entropy of Δ; and since c_j and c_j ⊕ id
 * are bijections too, the first paper's bound carries over with its count μ of
 * queries per tweak taken per key, which the bucket multiplies by 2^ReuseShift.
 * The default ReuseShift = 3 costs 3 bits of the multi-instance bound and runs the
 * key schedule once per 8 gids. Multiplying the input by a field element is the
 * tweak of the second paper's one-call hash, used here inside each key bucket.
 *
 * The guarantee is for blocks that carry the secret offset, which is how garbling
 * and OT use the hash. Blocks hashed with no offset are not kept apart: x at gid i
 * and c_j'^{-1}(c_j(x)) at gid i' of one bucket reach the same cipher input, as
 * one block hashed twice under one tweak does.
 *
 * The slot maps are not optional once keys are shared. Without a slot term the
 * gids of a bucket are one function, and a garbler that hashes one wire label
 * under two gates of a bucket (a wire fanning out into two ANDs, or AND(a, a))
 * publishes rows whose XOR is 0 or Δ. A public XOR offset, y = σ(x) ⊕ T(i), does
 * not suffice either: the blocks w and w ⊕ σ^{-1}(T(i) ⊕ T(i')) reach the same
 * cipher input at gids i and i' whatever Δ is, so a party that chooses its blocks
 * gets equal outputs from two gids of a bucket.
 *
 * The tweak is a running gid, and the class owns it: setS(S) starts the stream
 * at 0 and every hash takes its gids from it. (S, gid) is the whole contract
 * between two parties — they must present the same pair for the same hash, and
 * a start point must never replay a gid. Tweak dimensions beyond the counter (a
 * lane, a party, a destination) are XORed into the low qword of a uniformly
 * random S — the key only ever adds makeBlock(i >> ReuseShift, 0) to it, and S
 * must stay random because the multi-instance bound rests on independent keys
 * across instances — or, with MITCCRHBulk, laid out as gid gaps with
 * renew_ks(gid); either way every hash still has a distinct (S, gid). Both
 * parties must use the same ReuseShift — it changes the keys and the slots, hence
 * the transcript. ReuseShift is 0 to 3: a bucket holds at most 8 gids, one per
 * slot map.
 *
 * A party that holds both x and x ⊕ Δ for a secret offset Δ, as a half-gate
 * garbler holds both labels of a wire and an OT sender both strings of a
 * correlated OT, hashes the two under one gid with hash_pair. The slot maps are
 * linear, so c_j(x ⊕ Δ) = c_j(x) ⊕ c_j(Δ): set_delta(Δ) computes c_j(Δ) for
 * every slot once, and where hash_pair's lanes fill whole vectors the map of
 * x ⊕ Δ costs one XOR. hash_pair returns the values hash returns on the two
 * blocks.
 *
 * Two classes implement the hash. MITCCRH is a stream of single-use tweaks, the
 * way garbling and OT extension hash: gids are taken in order, each by exactly
 * one lane, and every hash runs under one key. MITCCRHBulk is the general form
 * for the rest: it can be repositioned, hash a run of gids that spans buckets,
 * or key every gid of a run separately. A gid hashes the same way in both, so
 * the two give the same bytes wherever they take the same gids.
 */

namespace detail {

// The slot maps. A block is four 32-bit words (d3, d2, d1, d0), d0 the low word.
// Bit b of the four words is the element (d3[b] ω + d1[b]) + (d2[b] ω + d0[b]) s
// of GF(16) = GF(4)[s] / (s^2 + s + ω^2), where GF(4) = {0, 1, ω, ω^2} and
// ω^2 = ω + 1. Multiplying every bit position by one element is a fixed XOR
// network on the words, and σ is the multiplication by ω. The slots multiply by
//
//   j     0   1     2   3      4      5        6        7
//   c_j   ω   ω^2   s   s + 1  s + ω  ω s + 1  ω s + ω  ω s + ω^2
//
// word[r] is the set of input words, as a bit mask, whose XOR is output word r.
struct MitccrhSlotMap { uint8_t word[4]; };

// Listed as the output words (d3', d2', d1', d0'), each a mask over the input
// words d3 d2 d1 d0.
constexpr MitccrhSlotMap mitccrh_slot_map(int d3, int d2, int d1, int d0) {
	return MitccrhSlotMap{{(uint8_t)d0, (uint8_t)d1, (uint8_t)d2, (uint8_t)d3}};
}
inline constexpr MitccrhSlotMap kMitccrhSlot[8] = {
	mitccrh_slot_map(0b1010, 0b0101, 0b1000, 0b0100),   // (d3^d1,    d2^d0,    d3,       d2      )
	mitccrh_slot_map(0b0010, 0b0001, 0b1010, 0b0101),   // (d1,       d0,       d3^d1,    d2^d0   )
	mitccrh_slot_map(0b0001, 0b1100, 0b0101, 0b0011),   // (d0,       d3^d2,    d2^d0,    d1^d0   )
	mitccrh_slot_map(0b1001, 0b1000, 0b0111, 0b0010),   // (d3^d0,    d3,       d2^d1^d0, d1      )
	mitccrh_slot_map(0b1011, 0b1001, 0b1101, 0b0111),   // (d3^d1^d0, d3^d0,    d3^d2^d0, d2^d1^d0)
	mitccrh_slot_map(0b1100, 0b1011, 0b0011, 0b1101),   // (d3^d2,    d3^d1^d0, d1^d0,    d3^d2^d0)
	mitccrh_slot_map(0b1110, 0b1010, 0b1001, 0b1000),   // (d3^d2^d1, d3^d1,    d3^d0,    d3      )
	mitccrh_slot_map(0b0110, 0b1110, 0b1011, 0b1001),   // (d2^d1,    d3^d2^d1, d3^d1^d0, d3^d0   )
};

// The map c ⊕ c': each output word's mask is the XOR of the two maps' masks.
constexpr MitccrhSlotMap mitccrh_slot_map_xor(MitccrhSlotMap a, MitccrhSlotMap b) {
	MitccrhSlotMap m{};
	for (int r = 0; r < 4; ++r) m.word[r] = (uint8_t)(a.word[r] ^ b.word[r]);
	return m;
}
// Rank over GF(2) of a map's 4x4 matrix, row r the mask word[r]. The maps are
// passed by value: GCC's -fsanitize=null turns a pointer test into code that
// is not a constant expression, and this runs in a static_assert.
constexpr int mitccrh_rank4(MitccrhSlotMap m) {
	int rank = 0;
	for (int bit = 0; bit < 4; ++bit) {
		int piv = -1;
		for (int i = rank; i < 4; ++i)
			if ((m.word[i] >> bit) & 1) { piv = i; break; }
		if (piv < 0) continue;
		const uint8_t t = m.word[rank]; m.word[rank] = m.word[piv]; m.word[piv] = t;
		for (int i = 0; i < 4; ++i)
			if (i != rank && ((m.word[i] >> bit) & 1)) m.word[i] = (uint8_t)(m.word[i] ^ m.word[rank]);
		++rank;
	}
	return rank;
}
// What the security argument needs of the slot maps: for every j ≠ j', c_j,
// c_j ⊕ id and c_j ⊕ c_j' are bijections. Also checked: slot 0 is σ, and every
// output word takes one to three input words (three byte shuffles suffice).
constexpr bool mitccrh_slot_maps_ok() {
	constexpr MitccrhSlotMap id{{1, 2, 4, 8}};
	constexpr uint8_t sigma_map[4] = {0b0100, 0b1000, 0b0101, 0b1010};
	for (int r = 0; r < 4; ++r)
		if (kMitccrhSlot[0].word[r] != sigma_map[r]) return false;
	for (int j = 0; j < 8; ++j) {
		if (mitccrh_rank4(kMitccrhSlot[j]) != 4) return false;
		if (mitccrh_rank4(mitccrh_slot_map_xor(kMitccrhSlot[j], id)) != 4) return false;
		for (int k = j + 1; k < 8; ++k)
			if (mitccrh_rank4(mitccrh_slot_map_xor(kMitccrhSlot[j], kMitccrhSlot[k])) != 4) return false;
		for (int r = 0; r < 4; ++r) {
			const int terms = std::popcount((unsigned)kMitccrhSlot[j].word[r]);
			if (terms < 1 || terms > 3) return false;
		}
	}
	return true;
}
static_assert(mitccrh_slot_maps_ok(),
              "MITCCRH: slot 0 must be sigma and every c_j, c_j + 1 and c_j + c_k (j != k) a bijection");

// Byte-shuffle controls of the slot maps for a vector of N blocks (AesLane<N>).
// A block's map is the XOR of three shuffles of the block: control t routes to
// each output word the bytes of the t-th input word in its mask, or zeroes the
// word (0x80) when the mask has fewer words. e[s][p] serves a vector whose first
// block is in slot s, block j sitting one slot after block j - 1 when bit j - 1
// of p is set.
template <int N>
struct alignas(16 * N) MitccrhSlotCtl { uint8_t ctl[3][16 * N]; };

template <int N>
struct MitccrhSlotCtlTable { MitccrhSlotCtl<N> e[8][1 << (N - 1)]; };

template <int N>
constexpr MitccrhSlotCtlTable<N> make_mitccrh_slot_ctl() {
	MitccrhSlotCtlTable<N> t{};
	for (int s = 0; s < 8; ++s)
		for (int p = 0; p < (1 << (N - 1)); ++p) {
			int slot = s;
			for (int j = 0; j < N; ++j) {
				if (j > 0 && ((p >> (j - 1)) & 1)) ++slot;
				const MitccrhSlotMap &m = kMitccrhSlot[slot & 7];
				for (int r = 0; r < 4; ++r) {
					int term = 0;
					for (int w = 0; w < 4; ++w) {
						if (!((m.word[r] >> w) & 1)) continue;
						for (int q = 0; q < 4; ++q)
							t.e[s][p].ctl[term][16 * j + 4 * r + q] = (uint8_t)(4 * w + q);
						++term;
					}
					for (; term < 3; ++term)
						for (int q = 0; q < 4; ++q)
							t.e[s][p].ctl[term][16 * j + 4 * r + q] = 0x80;
				}
			}
		}
	return t;
}
template <int N>
inline constexpr MitccrhSlotCtlTable<N> kMitccrhSlotCtl = make_mitccrh_slot_ctl<N>();

// The p of a vector of N blocks that starts at block b0 of a run of Span blocks
// per gid.
template <int N, int Span>
constexpr int mitccrh_slot_steps(int b0) {
	int p = 0;
	for (int j = 1; j < N; ++j)
		if ((b0 + j) / Span != (b0 + j - 1) / Span) p |= 1 << (j - 1);
	return p;
}

// The slot maps of the blocks of x, under the controls c: three byte shuffles of
// x and a three-way XOR, in registers.
template <class L>
EMP_AES_TARGET_ATTR inline typename L::vec_t mitccrh_slot_apply(typename L::vec_t x,
                                                                const MitccrhSlotCtl<L::N> &c) {
	return L::xor3(L::shuffle_bytes(x, L::load(reinterpret_cast<const block *>(c.ctl[0]))),
	               L::shuffle_bytes(x, L::load(reinterpret_cast<const block *>(c.ctl[1]))),
	               L::shuffle_bytes(x, L::load(reinterpret_cast<const block *>(c.ctl[2]))));
}

// Davies-Meyer over the slot maps: dst = y ⊕ AES(y), y = c_slot(src). Block b of
// the key's run lies in slot slot0 + b / Span (Span blocks per gid), and slot0,
// the slot of the run's first gid, is the per-key aux value. The run's gids lie
// in one bucket, so every slot is below 8. The map is three byte shuffles and a
// three-way XOR in registers, and y stays live as the Davies-Meyer XOR-back
// operand. The source is read with load_per_block: a run's blocks are usually
// written one at a time just before the hash, and a load as wide as the tile
// could not be forwarded from those stores. The cost falls on chained calls,
// whose source was just written by full-width stores: there the per-block loads
// add latency to the chain that a single wide load avoids.
template <int Span>
struct AesMemSlotMapTile {
	template <class L, int n_tiles>
	EMP_AES_TARGET_ATTR
	static void apply(block *dst, const block *src, const AES_KEY *kk, int off, int slot0) {
		aes_tiles_src<L, n_tiles>(
			[src, off, slot0](int t) {
				const int b0 = off + t * L::N;
				return mitccrh_slot_apply<L>(
					L::load_per_block(src + (size_t)t * L::N),
					kMitccrhSlotCtl<L::N>.e[slot0 + b0 / Span][mitccrh_slot_steps<L::N, Span>(b0)]);
			},
			[dst](int t, typename L::vec_t x, typename L::vec_t pt) {
				L::store(dst + (size_t)t * L::N, L::xorv(x, pt));
			}, kk);
	}
};

// Δ for hash_pair, and c_j(Δ) for every slot j, 64-byte aligned. A vector of
// lanes in consecutive slots loads its c_j(Δ) with one load; it stays in one
// cache line when the run starts at a multiple of the vector width, as
// MITCCRH's runs do, and may span two when a MITCCRHBulk schedule starts
// mid-bucket.
struct MitccrhDelta {
	alignas(64) block slot[8] = {};
	block delta = zero_block;
	bool set = false;

	EMP_AES_TARGET_ATTR void assign(block d) {
		for (int j = 0; j < 8; ++j)
			slot[j] = mitccrh_slot_apply<AesLane<1>>(d, kMitccrhSlotCtl<1>.e[j][0]);
		delta = d;
		set = true;
	}
};

// hash_pair over V vectors of L::N lanes under one key, lane k in slot
// slot0 + k: h0[k] = y ⊕ AES(y) for y = c(x[k]), and h1[k] the same for
// y ⊕ c(Δ), the map of x[k] ⊕ Δ, read from slot_delta. One vector at a time,
// its two cipher inputs together; the core overlaps consecutive vectors. All
// vectors' rounds written together would hold every state at once, which spills
// on the 16-register tiers. A vector's x is loaded before its h0 is stored, so
// h0 may be x.
template <class L, int V>
EMP_AES_TARGET_ATTR inline void mitccrh_pair_tiles(block *h0, block *h1, const block *x,
                                                   const AES_KEY *kk, int slot0,
                                                   const block *slot_delta) {
	using vec = typename L::vec_t;
	constexpr int kEverySlot = (1 << (L::N - 1)) - 1;   // block j one slot after block j - 1
	vec rk[11];
	for (int r = 0; r < 11; ++r) rk[r] = L::broadcast(kk->rd_key[r]);
	// Unrolled on every compiler: an iteration holds two cipher states, so the
	// full unroll stays in registers, unlike a whole tile run (aes_tiles_src).
#pragma GCC unroll 16
	for (int v = 0; v < V; ++v) {
		const int b0 = v * L::N;
		const vec y0 = mitccrh_slot_apply<L>(L::load_per_block(x + b0),
		                                     kMitccrhSlotCtl<L::N>.e[slot0 + b0][kEverySlot]);
		const vec y1 = L::xorv(y0, L::load(slot_delta + slot0 + b0));
		vec e[2] = {y0, y1};
		L::template encrypt_n<2>(e, rk);
		L::store(h0 + b0, L::xorv(e[0], y0));
		L::store(h1 + b0, L::xorv(e[1], y1));
	}
}

// hash_pair's body for a run of K lanes under one key, its first lane in slot
// slot0. When the K lanes fill whole vectors of the widest tier, each lane's map
// runs once and x ⊕ Δ takes one XOR (mitccrh_pair_tiles). When they do not, as
// two lanes on VAES-512, the 2K blocks x[k] and x[k] ⊕ Δ fill the vectors in
// their place, and they are hashed as hash<K, 2> hashes them: the map saves
// nothing there, since one vector holds them all.
template <int K>
EMP_AES_TARGET_ATTR inline void mitccrh_pair(block *h0, block *h1, const block *x, const AES_KEY *kk,
                                             int slot0, const MitccrhDelta &d) {
#if EMP_HAS_VAES512
	constexpr int kWidest = 4;
#elif EMP_HAS_VAES256
	constexpr int kWidest = 2;
#else
	constexpr int kWidest = 1;
#endif
	if constexpr (K % kWidest == 0) {
		mitccrh_pair_tiles<AesLane<kWidest>, K / kWidest>(h0, h1, x, kk, slot0, d.slot);
	} else {
		block pads[2 * K];
		for (int k = 0; k < K; ++k) {
			pads[2 * k] = x[k];
			pads[2 * k + 1] = x[k] ^ d.delta;
		}
		ParaEnc_mem_tiles_impl<AesMemSlotMapTile<2>, 1, 2 * K>(pads, pads, kk, &slot0);
		for (int k = 0; k < K; ++k) {
			h0[k] = pads[2 * k];
			h1[k] = pads[2 * k + 1];
		}
	}
}

}  // namespace detail

// A stream of single-use tweaks. setS(S) starts it at gid 0. A hash<K, H> call
// of K lanes takes the next run of K gids that starts at a multiple of
// bit_ceil(K): lane k hashes its H blocks under gid g0 + k. The gids the
// alignment passes over are never hashed, so for K a power of two the stream is
// gapless, K gids per call. bit_ceil(K) must not exceed 2^ReuseShift, so every
// call lies in one bucket and runs as one wide tile under one key; a caller that
// needs more lanes per call than a bucket holds uses MITCCRHBulk.
//
// The stream only moves forward, so the keys it needs next are known in
// advance: when a call enters a bucket that is not scheduled yet, the keys of
// Ahead consecutive buckets from there are scheduled in one interleaved batch
// (AES_opt_key_schedule<Ahead>), which costs far less per key than scheduling
// them one at a time. Ahead changes only when keys are scheduled, never which
// key hashes which gid, so it is a per-machine choice that the other party
// need not match; it costs Ahead AES key schedules of state. Hence the order:
// ReuseShift, which both parties must match, first; Ahead last, with its
// default.
template<int ReuseShift = 3, int Ahead = 8>
class MITCCRH {
	static_assert(Ahead > 0, "MITCCRH: Ahead must be positive");
	static_assert(ReuseShift >= 0 && ReuseShift <= 3,
	              "MITCCRH: ReuseShift out of range (0 to 3: a bucket holds at most 8 gids, one per slot map)");

	template<int K, int H>
	static constexpr void validate_hash_shape() {
		static_assert(K > 0, "MITCCRH: K must be positive");
		static_assert(H > 0, "MITCCRH: H must be positive");
		if constexpr (K > 0)
			static_assert(std::bit_ceil((unsigned)K) <= (1u << ReuseShift),
			              "MITCCRH: bit_ceil(K) must not exceed 2^ReuseShift (see MITCCRHBulk)");
	}

public:
	// Install the parties' shared random start point S and restart the stream
	// at gid 0. Hashing before the first setS() stops the process.
	void setS(block sin) {
		start_point_ = sin;
		start_set_ = true;
		gid_ = 0;
		bucket0_ = ~0ull;   // no key is scheduled under the new S
	}

	// The start point S installed by setS().
	block start_point() const { return start_point_; }

	// The first gid no hash has taken: a call of K lanes starts at the next
	// multiple of bit_ceil(K) from here. 0 after setS(). For a stream that
	// hashes one power-of-two K, it is the number of gids hashed since setS().
	uint64_t next_gid() const { return gid_; }

	// On VAES builds every entry point below reads its input one block at a
	// time (AesLane::load_per_block). That suits input the caller has just
	// written block by block, as half-gate garbling does. It does not suit
	// chained calls: when the input was just written by full-width stores, such
	// as the previous call's output hashed again in place, the per-block loads
	// lengthen that chain and run slower than one wide load would.
	//
	// In-place: blks[k*H + h] = y ^ AES_{key}(y), y = c_j(blks[k*H + h]), where
	// j = (g0 + k) mod 2^ReuseShift is the slot of lane k's gid. The slot map is
	// fused into the AES tile source (AesMemSlotMapTile).
	template<int K, int H>
	void hash(block * blks) {
		consume<K, H, true>(blks, blks);
	}

	// Out-of-place: out[i] = y ^ AES(y), y = c_j(in[i]). out and in must not
	// overlap.
	template<int K, int H>
	void hash(block * __restrict__ out, const block * __restrict__ in) {
		consume<K, H, false>(out, in);
	}

	// The same function as hash: every slot map, σ included, makes the hash
	// circular correlation robust.
	template<int K, int H>
	void hash_cir(block * blks) {
		consume<K, H, true>(blks, blks);
	}

	// Out-of-place: out and in must not overlap.
	template<int K, int H>
	void hash_cir(block * __restrict__ out, const block * __restrict__ in) {
		consume<K, H, false>(out, in);
	}

	// Install Δ, the secret offset hash_pair hashes its input with. The hash
	// keeps a copy of it, and setS keeps it.
	void set_delta(block delta) { delta_.assign(delta); }

	// The Δ that set_delta installed.
	block delta() const {
		expecting(delta_.set, "MITCCRH: set_delta() was never called");
		return delta_.delta;
	}

	// The pair a half-gate garbler or an OT sender hashes, x and x ^ Δ, under
	// one gid: lane k (k < K) takes the gid hash<K, 2> would give it, and
	//   h0[k] = H(x[k]),   h1[k] = H(x[k] ^ Δ),
	// the two blocks hash<K, 2> returns for the lane {x[k], x[k] ^ Δ}. Where
	// the K lanes fill whole vectors, the map of x[k] ^ Δ is c_j(x[k]) ^ c_j(Δ),
	// one XOR. x[k] is read before h0[k] is written, so h0 may be x; otherwise
	// x, h0 and h1 must not overlap.
	template<int K>
	void hash_pair(block * h0, block * h1, const block * x) {
		validate_hash_shape<K, 2>();
		expecting(delta_.set, "MITCCRH: set_delta() was never called");
		const uint64_t g0 = take_run<K>();
		detail::mitccrh_pair<K>(h0, h1, x, bucket_key(g0), (int)(g0 & kSlotMask), delta_);
	}

private:
	static constexpr uint64_t kSlotMask = (uint64_t{1} << ReuseShift) - 1;

	// Δ and c_j(Δ), for hash_pair.
	detail::MitccrhDelta delta_;
	// Keys of buckets bucket0_ .. bucket0_ + Ahead - 1.
	AES_KEY scheduled_key_[Ahead];
	// Zero only so a fresh object is never indeterminate. An unseeded object is
	// not a keyed instance: setS() must install the parties' shared random S,
	// and a hash before it stops at the first key schedule (start_set_).
	block start_point_ = zero_block;
	bool start_set_ = false;
	// The first gid no hash has taken.
	uint64_t gid_ = 0;
	// First bucket scheduled_key_ covers; ~0 = none.
	uint64_t bucket0_ = ~0ull;

	// Take the next bit_ceil(K)-aligned run of K gids, scheduling its bucket's
	// key if it is not scheduled yet, and return the run's first gid. Every
	// first hash after setS() schedules keys, so the setS() check lives here.
	template<int K>
	uint64_t take_run() {
		constexpr uint64_t align = std::bit_ceil((uint64_t)K);
		const uint64_t g0 = (gid_ + align - 1) & ~(align - 1);
		gid_ = g0 + K;
		const uint64_t bucket = g0 >> ReuseShift;
		if (bucket < bucket0_ || bucket - bucket0_ >= (uint64_t)Ahead) {
			expecting(start_set_, "MITCCRH: setS() was never called");
			alignas(16) block keys[Ahead];
			for (int i = 0; i < Ahead; ++i)
				keys[i] = start_point_ ^ makeBlock(bucket + (uint64_t)i, 0);
			AES_opt_key_schedule<Ahead>(keys, scheduled_key_);
			bucket0_ = bucket;
		}
		return g0;
	}

	// The scheduled key of gid g's bucket, for a g that take_run returned.
	const AES_KEY *bucket_key(uint64_t g) const {
		return scheduled_key_ + ((g >> ReuseShift) - bucket0_);
	}

	// Shared body of hash / hash_cir: hash the K*H blocks of the next run of K
	// gids as one wide run under the run's bucket key; the tile finds lane k's
	// slot from the slot of g0 and the block index (Span = H). InPlace says dst
	// and src are the same buffer, so the tile is handed one pointer and keeps
	// the exact aliasing knowledge (loads hoisted above stores) of the in-place
	// form; otherwise they must not overlap.
	template<int K, int H, bool InPlace>
	void consume(block * dst, const block * src) {
		validate_hash_shape<K, H>();
		const uint64_t g0 = take_run<K>();
		const block * const s = InPlace ? dst : src;
		const int slot0 = (int)(g0 & kSlotMask);
		detail::ParaEnc_mem_tiles_impl<detail::AesMemSlotMapTile<H>, 1, K * H>(
			dst, s, bucket_key(g0), &slot0);
	}
};

// The general form of the same hash, for what MITCCRH does not do. It keys the
// gid stream in schedules of BatchSize consecutive gids: a hash<K, H> call (K
// dividing BatchSize) takes the next K lanes of the current schedule, or starts
// the next schedule when they do not fit, skipping the leftover lanes;
// renew_ks(gid) repositions the stream; and a schedule that spans buckets
// (2^ReuseShift < BatchSize, an unaligned gid, or ReuseShift = 0) keys each of
// its gids separately. For an instance that hashes one K, BatchSize changes
// only how many gids are keyed per refill, not the bytes.
template<int BatchSize = 8, int ReuseShift = 3>
class MITCCRHBulk {
	static_assert(BatchSize > 0, "MITCCRHBulk: BatchSize must be positive");

	template<int K, int H>
	static constexpr void validate_hash_shape() {
		static_assert(K > 0, "MITCCRHBulk: K must be positive");
		static_assert(H > 0, "MITCCRHBulk: H must be positive");
		if constexpr (K > 0) {
			static_assert(K <= BatchSize, "MITCCRHBulk: K must not exceed BatchSize");
			static_assert(BatchSize % K == 0, "MITCCRHBulk: K must divide BatchSize");
		}
	}

public:
	static_assert(ReuseShift >= 0 && ReuseShift <= 3,
	              "MITCCRHBulk: ReuseShift out of range (0 to 3: a bucket holds at most 8 gids, one per slot map)");

	// Install the parties' shared random start point S and restart the gid
	// stream at 0. Hashing, or renew_ks(), before the first setS() stops the
	// process.
	void setS(block sin) {
		start_point_ = sin;
		start_set_ = true;
		gid_ = 0;
		key_used_ = BatchSize;  // drop pre-scheduled keys; next hash re-keys under the new S
		scheduled_bucket_ = ~0ull;
		lane_gid0_ = 0;
	}

	// Reposition the gid stream: schedule from `gid`, so the next hash's first
	// lane hashes gid `gid`. A caller with a multi-dimensional tweak lays it
	// out as gid gaps (e.g. gid = gate * stride, one lane per destination) and
	// the class keeps every (S, gid) distinct, buckets and slots included.
	void renew_ks(uint64_t gid) {
		gid_ = gid;
		renew_ks();
	}

	// The start point S installed by setS().
	block start_point() const { return start_point_; }

	// The gid the next hash's first lane takes when its K lanes fit in the
	// current schedule; a hash whose lanes do not fit starts a new schedule
	// instead (see consume()). 0 after setS(). For an instance that always
	// hashes the same K, it is the number of gids hashed since setS().
	uint64_t next_gid() const {
		return key_used_ < BatchSize ? lane_gid0_ + (uint64_t)key_used_ : gid_;
	}

	// The entry points read their input as MITCCRH's do (one block at a time on
	// VAES builds) and compute the same blocks:
	// blks[k*H + h] = y ^ AES_{key(lane k)}(y), y = c_j(blks[k*H + h]), j the slot
	// of lane k's gid. hash and hash_cir are the same function.
	template<int K, int H>
	void hash(block * blks) {
		consume<K, H, true>(blks, blks);
	}

	// Out-of-place: out and in must not overlap.
	template<int K, int H>
	void hash(block * __restrict__ out, const block * __restrict__ in) {
		consume<K, H, false>(out, in);
	}

	template<int K, int H>
	void hash_cir(block * blks) {
		consume<K, H, true>(blks, blks);
	}

	// Out-of-place: out and in must not overlap.
	template<int K, int H>
	void hash_cir(block * __restrict__ out, const block * __restrict__ in) {
		consume<K, H, false>(out, in);
	}

	// As MITCCRH's: set_delta installs Δ, a secret the hash keeps a copy of
	// (setS and renew_ks keep it), and
	// hash_pair<K>(h0, h1, x) gives h0[k] = H(x[k]) and h1[k] = H(x[k] ^ Δ) at the
	// K lanes hash<K, 2> would take. h0 may be x; otherwise x, h0 and h1 must not
	// overlap.
	void set_delta(block delta) { delta_.assign(delta); }

	block delta() const {
		expecting(delta_.set, "MITCCRHBulk: set_delta() was never called");
		return delta_.delta;
	}

	template<int K>
	void hash_pair(block * h0, block * h1, const block * x) {
		validate_hash_shape<K, 2>();
		expecting(delta_.set, "MITCCRHBulk: set_delta() was never called");
		const uint64_t g0 = take_lanes<K>();
		if constexpr (ReuseShift > 0) {
			if (scheduled_bucket_ != ~0ull) {   // uniform batch: every key == key 0
				detail::mitccrh_pair<K>(h0, h1, x, scheduled_key_, (int)(g0 & kSlotMask), delta_);
				key_used_ += K;
				return;
			}
		}
		// A straddling schedule: lane k under its own key. Lane k reads x[k]
		// before it writes h0[k], so h0 may be x.
		for (int k = 0; k < K; ++k)
			detail::mitccrh_pair<1>(h0 + k, h1 + k, x + k, scheduled_key_ + key_used_ + k,
			                        (int)((g0 + (uint64_t)k) & kSlotMask), delta_);
		key_used_ += K;
	}

private:
	static constexpr uint64_t kSlotMask = (uint64_t{1} << ReuseShift) - 1;

	// Δ and c_j(Δ), for hash_pair.
	detail::MitccrhDelta delta_;
	AES_KEY scheduled_key_[BatchSize];
	block keys_[BatchSize];
	int key_used_ = BatchSize;
	// Zero only so a fresh object is never indeterminate. An unseeded object is
	// not a keyed instance: setS() must install the parties' shared random S,
	// and renew_ks() stops if it has not (start_set_).
	block start_point_ = zero_block;
	bool start_set_ = false;
	// First gid of the next schedule renew_ks() builds.
	uint64_t gid_ = 0;
	// Bucket the current schedule covers (ReuseShift > 0 only); ~0 = none.
	uint64_t scheduled_bucket_ = ~0ull;
	// gid hashed under scheduled_key_[0]: lane k of the current schedule hashes
	// gid lane_gid0_ + k, and that gid's slot map applies to its blocks.
	uint64_t lane_gid0_ = 0;

	// Schedule BatchSize lanes starting at gid_. Every hash's first schedule
	// comes through here, so the setS() check does too.
	void renew_ks() {
		expecting(start_set_, "MITCCRHBulk: setS() was never called");
		lane_gid0_ = gid_;
		if constexpr (ReuseShift == 0) {
			for(int i = 0; i < BatchSize; ++i)
				keys_[i] = start_point_ ^ makeBlock(gid_++, 0);
			AES_opt_key_schedule<BatchSize>(keys_, scheduled_key_);
		} else {
			uint64_t first = gid_ >> ReuseShift;
			uint64_t last  = (gid_ + BatchSize - 1) >> ReuseShift;
			if (first == last) {
				// Whole batch in one bucket (the aligned steady state): one
				// schedule into scheduled_key_[0] only — the hash detects the
				// uniform batch via scheduled_bucket_ and runs every block
				// under key 0, so no replication is needed. Skipped entirely
				// if the bucket is already scheduled (2^ReuseShift >
				// BatchSize spans renewals).
				if (first != scheduled_bucket_) {
					keys_[0] = start_point_ ^ makeBlock(first, 0);
					AES_opt_key_schedule<1>(keys_, scheduled_key_);
					scheduled_bucket_ = first;
				}
			} else {
				// Batch straddles buckets (unaligned gid, or
				// 2^ReuseShift < BatchSize): schedule per-gid bucket keys.
				for (int i = 0; i < BatchSize; ++i)
					keys_[i] = start_point_ ^ makeBlock((gid_ + i) >> ReuseShift, 0);
				AES_opt_key_schedule<BatchSize>(keys_, scheduled_key_);
				scheduled_bucket_ = ~0ull;   // mixed batch; don't cache
			}
			gid_ += BatchSize;
		}
		key_used_ = 0;
	}

	// The gid of the first of the next K scheduled lanes. Renews when they do
	// not fit. With one K per schedule this is exactly key_used_ == BatchSize;
	// a caller that mixes K within a schedule skips the leftover lanes instead
	// of reading past the schedule or hashing a gid under a neighbouring
	// bucket's key, and a skipped gid is never reused.
	template<int K>
	uint64_t take_lanes() {
		if (key_used_ + K > BatchSize) renew_ks();
		return lane_gid0_ + (uint64_t)key_used_;
	}

	// Shared body of hash / hash_cir: consume the next K scheduled lanes, H
	// blocks each, through the slot-map tile. Lane k hashes gid g0 + k,
	// g0 = lane_gid0_ + key_used_. A uniform bucket runs all K*H blocks under
	// key 0 as one wide run; its tile finds lane k's slot from the slot of g0
	// and the block index (Span = H). A straddling schedule runs lane k under
	// scheduled_key_[key_used_ + k] with the slot of g0 + k as that key's slot.
	// InPlace says dst and src are the same buffer, so the tile is handed one
	// pointer and keeps the exact aliasing knowledge (loads hoisted above
	// stores) of the in-place form; otherwise they must not overlap.
	template<int K, int H, bool InPlace>
	void consume(block * dst, const block * src) {
		validate_hash_shape<K, H>();
		const uint64_t g0 = take_lanes<K>();
		const block * const s = InPlace ? dst : src;
		if constexpr (ReuseShift > 0) {
			if (scheduled_bucket_ != ~0ull) {   // uniform batch: every key == key 0
				const int slot0 = (int)(g0 & kSlotMask);
				detail::ParaEnc_mem_tiles_impl<detail::AesMemSlotMapTile<H>, 1, K * H>(
					dst, s, scheduled_key_, &slot0);
				key_used_ += K;
				return;
			}
		}
		int slot[K];
		for (int k = 0; k < K; ++k) slot[k] = (int)((g0 + (uint64_t)k) & kSlotMask);
		detail::ParaEnc_mem_tiles_impl<detail::AesMemSlotMapTile<H>, K, H>(
			dst, s, scheduled_key_ + key_used_, static_cast<const int *>(slot));
		key_used_ += K;
	}
};
}
#endif// MITCCRH_H__
