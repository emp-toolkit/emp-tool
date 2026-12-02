#ifndef EMP_SIMD_TIER_H__
#define EMP_SIMD_TIER_H__

#include <cstdint>

// Centralized SIMD tier detection + Lane abstractions used by emp-tool's
// AES and F2K kernels. Two sections:
//   1. ISA tier macros: EMP_HAS_AVX2 / AVX512F / VAES / VPCLMULQDQ /
//      AVX512VBMI and the composed flags EMP_HAS_VAES{256,512},
//      EMP_HAS_VPCLMUL{256,512}, EMP_HAS_R256_VPERMB512, plus per-module
//      __attribute__((target)) packs EMP_AES_TARGET_ATTR / EMP_R256_TARGET_ATTR /
//      EMP_F2K_TARGET_ATTR.
//   2. SIMD Lane traits. AesLane<N> and ClmulLane<N> share N = blocks per
//      vector (1 = xmm, 2 = ymm, 4 = zmm). The struct bodies expose the
//      per-tier intrinsics the kernels need; no shared base, since the
//      module-specific primitives diverge.

// --- Section 1: ISA tier macros ------------------------------------------

#if defined(__x86_64__) && defined(__AVX2__)
  #define EMP_HAS_AVX2 1
#else
  #define EMP_HAS_AVX2 0
#endif

#if defined(__x86_64__) && defined(__AVX512F__)
  #define EMP_HAS_AVX512F 1
#else
  #define EMP_HAS_AVX512F 0
#endif

// AVX-512BW (byte/word) — separate ISA extension from AVX-512F. Required for
// _mm512_movepi8_mask, _mm512_unpacklo_epi8/16, _mm512_slli_epi64. Shipped on
// Skylake-X and later Intel server parts, all current AMD Zen 4+. Used by the
// wide sse_trans_n128 fast path in core/transpose.hpp.
#if defined(__x86_64__) && defined(__AVX512BW__)
  #define EMP_HAS_AVX512BW 1
#else
  #define EMP_HAS_AVX512BW 0
#endif

// GFNI + AVX-512VBMI (+BW) — the bit-matrix affine (vgf2p8affineqb) and
// byte-permute (vpermi2b) pair used by the GFNI sse_trans_n128 fast path in
// core/transpose.hpp. The three extensions ship together on Icelake+ Intel and
// all AMD Zen 4+.
#if defined(__x86_64__) && defined(__GFNI__) && defined(__AVX512VBMI__) && \
    defined(__AVX512BW__)
  #define EMP_HAS_GFNI512 1
#else
  #define EMP_HAS_GFNI512 0
#endif

// VEX-encoded GFNI at 256-bit — vgf2p8affineqb on ymm without any AVX-512.
// This is the consumer-Intel shape (Alder/Raptor/Arrow Lake ship GFNI but
// have AVX-512 fused off); used by transpose.hpp's GFNI256 tier when the
// full GFNI512 tier is unavailable.
#if defined(__x86_64__) && defined(__GFNI__) && defined(__AVX2__)
  #define EMP_HAS_GFNI256 1
#else
  #define EMP_HAS_GFNI256 0
#endif

#if defined(__x86_64__) && defined(__VAES__)
  #define EMP_HAS_VAES 1
#else
  #define EMP_HAS_VAES 0
#endif

#if defined(__x86_64__) && defined(__VPCLMULQDQ__)
  #define EMP_HAS_VPCLMULQDQ 1
#else
  #define EMP_HAS_VPCLMULQDQ 0
#endif

// AVX-512 VBMI: vpermb, a byte permutation across a whole zmm. Shipped on
// Icelake+ Intel and all AMD Zen 4+.
#if defined(__x86_64__) && defined(__AVX512VBMI__)
  #define EMP_HAS_AVX512VBMI 1
#else
  #define EMP_HAS_AVX512VBMI 0
#endif

#define EMP_HAS_VAES256    (EMP_HAS_VAES       && EMP_HAS_AVX2)
#define EMP_HAS_VAES512    (EMP_HAS_VAES       && EMP_HAS_AVX512F)
#define EMP_HAS_VPCLMUL256 (EMP_HAS_VPCLMULQDQ && EMP_HAS_AVX2)
#define EMP_HAS_VPCLMUL512 (EMP_HAS_VPCLMULQDQ && EMP_HAS_AVX512F)

#if EMP_HAS_VAES512
  #define EMP_AES_TARGET_ATTR __attribute__((target("vaes,avx512f,avx2,aes,sse2")))
#elif EMP_HAS_VAES256
  #define EMP_AES_TARGET_ATTR __attribute__((target("vaes,avx2,aes,sse2")))
#elif defined(__x86_64__)
  // SSSE3 for AesLane<1>::shuffle_bytes (pshufb).
  #define EMP_AES_TARGET_ATTR __attribute__((target("aes,sse2,ssse3")))
#else
  #define EMP_AES_TARGET_ATTR
#endif

// Rijndael-256 (crypto/rijndael256.hpp) takes the VAES-512 tier only with
// vpermb; without it, the VAES-256 or AES-NI kernels, which also need SSSE3
// pshufb and SSE4.1 pblendvb.
#define EMP_HAS_R256_VPERMB512 (EMP_HAS_VAES512 && EMP_HAS_AVX512VBMI)

#if EMP_HAS_R256_VPERMB512
  #define EMP_R256_TARGET_ATTR __attribute__((target("vaes,avx512f,avx512vbmi,avx2,aes,sse4.1,ssse3")))
#elif EMP_HAS_VAES256
  #define EMP_R256_TARGET_ATTR __attribute__((target("vaes,avx2,aes,sse4.1,ssse3")))
#elif defined(__x86_64__)
  #define EMP_R256_TARGET_ATTR __attribute__((target("aes,sse4.1,ssse3")))
#else
  #define EMP_R256_TARGET_ATTR
#endif

#if EMP_HAS_VPCLMUL512
  #define EMP_F2K_TARGET_ATTR __attribute__((target("vpclmulqdq,avx512f,avx2,sse2,pclmul")))
#elif EMP_HAS_VPCLMUL256
  #define EMP_F2K_TARGET_ATTR __attribute__((target("vpclmulqdq,avx2,sse2,pclmul")))
#elif defined(__x86_64__)
  #define EMP_F2K_TARGET_ATTR __attribute__((target("sse2,pclmul")))
#else
  #define EMP_F2K_TARGET_ATTR
#endif

// --- Section 2: SIMD Lane traits -----------------------------------------
//
// AesLane<N> lives in emp:: (public). ClmulLane<N> lives in emp::detail.

#include "emp-tool/runtime/core/block.h"

#ifdef __x86_64__

namespace emp {

// AesLane<N>: AES-round primitives over N AES blocks per vector register.
// AesLane<1> = xmm (AES-NI baseline); <2> = ymm (VAES+AVX2); <4> = zmm
// (VAES+AVX512F). ctr_xor_tweak builds N counters in one vec_t XORed
// with a broadcasted tweak (used by fixed-key-AES-CTR callers that
// generate plaintexts inline). encrypt / encrypt_n run the whole cipher
// in the tier's own round order, so one caller body serves every tier.
// They are always_inline: a caller's tile loop then holds the rounds before
// it is optimized, and unrolls and inlines as if they were written in it.
template<int N> struct AesLane;

template<>
struct AesLane<1> {
	static constexpr int N = 1;
	using vec_t = block;
	EMP_AES_TARGET_ATTR static vec_t broadcast(__m128i k)             { return k; }
	EMP_AES_TARGET_ATTR static vec_t load(const block *p)             { return _mm_loadu_si128((const __m128i *)p); }
	EMP_AES_TARGET_ATTR static void  store(block *p, vec_t v)         { _mm_storeu_si128((__m128i *)p, v); }
	EMP_AES_TARGET_ATTR static vec_t load_per_block(const block *p)   { return load(p); }
	EMP_AES_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)           { return _mm_xor_si128(a, b); }
	EMP_AES_TARGET_ATTR static vec_t aesenc(vec_t s, vec_t k)         { return _mm_aesenc_si128(s, k); }
	EMP_AES_TARGET_ATTR static vec_t aesenclast(vec_t s, vec_t k)     { return _mm_aesenclast_si128(s, k); }
	// AES-128 encryption of every block of x under the broadcast round keys
	// rk[0..10]: XOR rk[0], nine aesenc, one aesenclast. encrypt_n does the
	// same for M states in place, all M advancing one round before the next.
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static vec_t encrypt(vec_t x, const vec_t *rk) {
		x = xorv(x, rk[0]);
		for (int r = 1; r < 10; ++r) x = aesenc(x, rk[r]);
		return aesenclast(x, rk[10]);
	}
	template<int M>
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static void encrypt_n(vec_t (&x)[M], const vec_t *rk) {
		for (int t = 0; t < M; ++t) x[t] = xorv(x[t], rk[0]);
		for (int r = 1; r < 10; ++r)
			for (int t = 0; t < M; ++t) x[t] = aesenc(x[t], rk[r]);
		for (int t = 0; t < M; ++t) x[t] = aesenclast(x[t], rk[10]);
	}
	EMP_AES_TARGET_ATTR static vec_t ctr_xor_tweak(uint64_t b0, int slot, vec_t tw) {
		const uint64_t c0 = b0 + static_cast<uint64_t>(slot);
		return _mm_xor_si128(_mm_set_epi64x(0, static_cast<int64_t>(c0)), tw);
	}
	// sigma(a) = swap_halves(a) ^ (a & {hi=~0, lo=0}); see block.hpp.
	EMP_AES_TARGET_ATTR static vec_t sigma(vec_t a) {
		return _mm_xor_si128(_mm_shuffle_epi32(a, 78),
		                     _mm_and_si128(a, makeBlock(0xFFFFFFFFFFFFFFFFull, 0x0ull)));
	}
	// 64-bit lane add: aes.hpp's CTR kernel steps its counters with it.
	EMP_AES_TARGET_ATTR static vec_t add64(vec_t a, vec_t b)          { return _mm_add_epi64(a, b); }
	// Byte shuffle within each block: byte q of the result is byte ctl[q] of
	// the same block of x when ctl[q] is 0..15, and zero when ctl[q] is 0x80
	// (pshufb; tbl on aarch64). Control bytes take only those values.
	EMP_AES_TARGET_ATTR static vec_t shuffle_bytes(vec_t x, vec_t ctl) { return _mm_shuffle_epi8(x, ctl); }
	EMP_AES_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)  { return _mm_xor_si128(_mm_xor_si128(a, b), c); }
};

#if EMP_HAS_VAES256
template<>
struct AesLane<2> {
	static constexpr int N = 2;
	using vec_t = __m256i;
	EMP_AES_TARGET_ATTR static vec_t broadcast(__m128i k)             { return _mm256_broadcastsi128_si256(k); }
	EMP_AES_TARGET_ATTR static vec_t load(const block *p)             { return _mm256_loadu_si256((const __m256i *)p); }
	// One 16-byte load per block. Blocks the caller has just written with
	// 16-byte stores are forwarded from those stores; a single 32-byte load
	// spanning them cannot be, and waits until the stores reach the cache.
	EMP_AES_TARGET_ATTR static vec_t load_per_block(const block *p) {
		return _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)p)),
		                               _mm_loadu_si128((const __m128i *)(p + 1)), 1);
	}
	EMP_AES_TARGET_ATTR static void  store(block *p, vec_t v)         { _mm256_storeu_si256((__m256i *)p, v); }
	EMP_AES_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)           { return _mm256_xor_si256(a, b); }
	EMP_AES_TARGET_ATTR static vec_t aesenc(vec_t s, vec_t k)         { return _mm256_aesenc_epi128(s, k); }
	EMP_AES_TARGET_ATTR static vec_t aesenclast(vec_t s, vec_t k)     { return _mm256_aesenclast_epi128(s, k); }
	// As AesLane<1>, on every block of the vector.
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static vec_t encrypt(vec_t x, const vec_t *rk) {
		x = xorv(x, rk[0]);
		for (int r = 1; r < 10; ++r) x = aesenc(x, rk[r]);
		return aesenclast(x, rk[10]);
	}
	template<int M>
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static void encrypt_n(vec_t (&x)[M], const vec_t *rk) {
		for (int t = 0; t < M; ++t) x[t] = xorv(x[t], rk[0]);
		for (int r = 1; r < 10; ++r)
			for (int t = 0; t < M; ++t) x[t] = aesenc(x[t], rk[r]);
		for (int t = 0; t < M; ++t) x[t] = aesenclast(x[t], rk[10]);
	}
	// Block j of the slot holds counter b0 + 2 * slot + j: b0 broadcast into
	// every block's low qword (the same vector for every slot of a call, so it
	// is formed once) plus the slot's lane offsets. The 64-bit lane adds wrap
	// exactly as the scalar sum does, and the high qwords stay zero.
	EMP_AES_TARGET_ATTR static vec_t ctr_xor_tweak(uint64_t b0, int slot, vec_t tw) {
		const int64_t c = 2 * static_cast<int64_t>(slot);
		const vec_t base = _mm256_and_si256(_mm256_set1_epi64x(static_cast<int64_t>(b0)),
		                                    _mm256_set_epi64x(0, -1, 0, -1));
		const vec_t off = _mm256_set_epi64x(0, c + 1, 0, c);
		return _mm256_xor_si256(_mm256_add_epi64(base, off), tw);
	}
	// _mm256_shuffle_epi32 / the broadcast mask are per-128-bit-lane, so this
	// is sigma() applied independently to each block.
	EMP_AES_TARGET_ATTR static vec_t sigma(vec_t a) {
		const vec_t m = broadcast(makeBlock(0xFFFFFFFFFFFFFFFFull, 0x0ull));
		return _mm256_xor_si256(_mm256_shuffle_epi32(a, 78), _mm256_and_si256(a, m));
	}
	EMP_AES_TARGET_ATTR static vec_t add64(vec_t a, vec_t b)          { return _mm256_add_epi64(a, b); }
	// As AesLane<1>; vpshufb shuffles each 128-bit lane on its own.
	EMP_AES_TARGET_ATTR static vec_t shuffle_bytes(vec_t x, vec_t ctl) { return _mm256_shuffle_epi8(x, ctl); }
	EMP_AES_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)  { return _mm256_xor_si256(_mm256_xor_si256(a, b), c); }
};
#endif

#if EMP_HAS_VAES512
template<>
struct AesLane<4> {
	static constexpr int N = 4;
	using vec_t = __m512i;
	EMP_AES_TARGET_ATTR static vec_t broadcast(__m128i k)             { return _mm512_broadcast_i32x4(k); }
	EMP_AES_TARGET_ATTR static vec_t load(const block *p)             { return _mm512_loadu_si512((const __m512i *)p); }
	// One 16-byte load per block, for the reason given at AesLane<2>, joined as
	// two independent halves so the inserts form a two-step chain.
	EMP_AES_TARGET_ATTR static vec_t load_per_block(const block *p) {
		const __m256i lo = _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)p)),
		                                           _mm_loadu_si128((const __m128i *)(p + 1)), 1);
		const __m256i hi = _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)(p + 2))),
		                                           _mm_loadu_si128((const __m128i *)(p + 3)), 1);
		return _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
	}
	EMP_AES_TARGET_ATTR static void  store(block *p, vec_t v)         { _mm512_storeu_si512((__m512i *)p, v); }
	// Stores blocks 0..R-1 of v at p, with a write mask over their qwords: the
	// bytes of blocks R..3 at p are never written, and a masked-off lane does
	// not fault.
	template<int R>
	EMP_AES_TARGET_ATTR static void store_first(block *p, vec_t v) {
		static_assert(R >= 1 && R <= 3, "AesLane<4>::store_first: 1 to 3 blocks");
		_mm512_mask_storeu_epi64((void *)p, (__mmask8)((1u << (2 * R)) - 1), v);
	}
	EMP_AES_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)           { return _mm512_xor_si512(a, b); }
	EMP_AES_TARGET_ATTR static vec_t aesenc(vec_t s, vec_t k)         { return _mm512_aesenc_epi128(s, k); }
	EMP_AES_TARGET_ATTR static vec_t aesenclast(vec_t s, vec_t k)     { return _mm512_aesenclast_epi128(s, k); }
	// As AesLane<1>, on every block of the vector.
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static vec_t encrypt(vec_t x, const vec_t *rk) {
		x = xorv(x, rk[0]);
		for (int r = 1; r < 10; ++r) x = aesenc(x, rk[r]);
		return aesenclast(x, rk[10]);
	}
	template<int M>
	EMP_AES_TARGET_ATTR __attribute__((always_inline)) static void encrypt_n(vec_t (&x)[M], const vec_t *rk) {
		for (int t = 0; t < M; ++t) x[t] = xorv(x[t], rk[0]);
		for (int r = 1; r < 10; ++r)
			for (int t = 0; t < M; ++t) x[t] = aesenc(x[t], rk[r]);
		for (int t = 0; t < M; ++t) x[t] = aesenclast(x[t], rk[10]);
	}
	// As AesLane<2>, with counter b0 + 4 * slot + j in block j: one masked
	// broadcast of b0 into the low qwords (mask 0x55) per call, one add per slot.
	EMP_AES_TARGET_ATTR static vec_t ctr_xor_tweak(uint64_t b0, int slot, vec_t tw) {
		const int64_t c = 4 * static_cast<int64_t>(slot);
		const vec_t base = _mm512_maskz_set1_epi64(0x55, static_cast<long long>(b0));
		const vec_t off = _mm512_set_epi64(0, c + 3, 0, c + 2, 0, c + 1, 0, c);
		return _mm512_xor_si512(_mm512_add_epi64(base, off), tw);
	}
	// _MM_PERM_BADC == 0x4E == 78: the per-128-lane half-swap of sigma().
	EMP_AES_TARGET_ATTR static vec_t sigma(vec_t a) {
		const vec_t m = broadcast(makeBlock(0xFFFFFFFFFFFFFFFFull, 0x0ull));
		return _mm512_xor_si512(_mm512_shuffle_epi32(a, _MM_PERM_BADC),
		                        _mm512_and_si512(a, m));
	}
	EMP_AES_TARGET_ATTR static vec_t add64(vec_t a, vec_t b)          { return _mm512_add_epi64(a, b); }
	// As AesLane<1>. The zmm vpshufb needs AVX-512BW; without it, two ymm
	// shuffles.
	EMP_AES_TARGET_ATTR static vec_t shuffle_bytes(vec_t x, vec_t ctl) {
#if EMP_HAS_AVX512BW
		return _mm512_shuffle_epi8(x, ctl);
#else
		const __m256i lo = _mm256_shuffle_epi8(_mm512_castsi512_si256(x), _mm512_castsi512_si256(ctl));
		const __m256i hi = _mm256_shuffle_epi8(_mm512_extracti64x4_epi64(x, 1),
		                                       _mm512_extracti64x4_epi64(ctl, 1));
		return _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
#endif
	}
	// vpternlogq with truth table 0x96 is the three-way XOR.
	EMP_AES_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)  { return _mm512_ternarylogic_epi64(a, b, c, 0x96); }
};
#endif

}  // namespace emp

namespace emp { namespace detail {

// ClmulLane<N>: carryless-multiply primitives over N AES blocks per
// vector. <1> = scalar PCLMULQDQ (universal on x86_64), <2> = ymm
// VPCLMULQDQ + AVX2, <4> = zmm VPCLMULQDQ + AVX-512. The four
// clmul_*_* methods bake the imm8 selector at compile time (the
// intrinsic requires a constant). clmul_lo_lo / clmul_hi_hi multiply the
// matching halves of both operands; clmul_hi_lo and clmul_lo_hi are only
// meaningful as a pair (their sum is the cross term), since x86 and aarch64
// assign their operand halves the opposite way round. broadcast copies one
// block into every lane. fold_to_xmm reduces the lane-wide accumulator to a
// single xmm via halving XOR-reductions.
template<int N> struct ClmulLane;

template<>
struct ClmulLane<1> {
	static constexpr int N = 1;
	using vec_t = block;
	EMP_F2K_TARGET_ATTR static vec_t zero()                            { return _mm_setzero_si128(); }
	EMP_F2K_TARGET_ATTR static vec_t broadcast(block k)                { return k; }
	EMP_F2K_TARGET_ATTR static vec_t loadu(const block *p)             { return _mm_loadu_si128((const __m128i *)p); }
	EMP_F2K_TARGET_ATTR static void  storeu(block *p, vec_t v)         { _mm_storeu_si128((__m128i *)p, v); }
	EMP_F2K_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)            { return _mm_xor_si128(a, b); }
	EMP_F2K_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)   { return _mm_xor_si128(a, _mm_xor_si128(b, c)); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_lo(vec_t a, vec_t b)     { return _mm_clmulepi64_si128(a, b, 0x00); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_hi(vec_t a, vec_t b)     { return _mm_clmulepi64_si128(a, b, 0x11); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_lo(vec_t a, vec_t b)     { return _mm_clmulepi64_si128(a, b, 0x10); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_hi(vec_t a, vec_t b)     { return _mm_clmulepi64_si128(a, b, 0x01); }
	EMP_F2K_TARGET_ATTR static vec_t bslli_8(vec_t v)                  { return _mm_slli_si128(v, 8); }
	EMP_F2K_TARGET_ATTR static vec_t bsrli_8(vec_t v)                  { return _mm_srli_si128(v, 8); }
	EMP_F2K_TARGET_ATTR static block fold_to_xmm(vec_t v)              { return v; }
};

#if EMP_HAS_VPCLMUL256
template<>
struct ClmulLane<2> {
	static constexpr int N = 2;
	using vec_t = __m256i;
	EMP_F2K_TARGET_ATTR static vec_t zero()                            { return _mm256_setzero_si256(); }
	EMP_F2K_TARGET_ATTR static vec_t broadcast(block k)                { return _mm256_broadcastsi128_si256(k); }
	EMP_F2K_TARGET_ATTR static vec_t loadu(const block *p)             { return _mm256_loadu_si256((const __m256i *)p); }
	EMP_F2K_TARGET_ATTR static void  storeu(block *p, vec_t v)         { _mm256_storeu_si256((__m256i *)p, v); }
	EMP_F2K_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)            { return _mm256_xor_si256(a, b); }
	// Three-way XOR. AVX-512VL would let us use _mm256_ternarylogic_epi64
	// here, but VPCLMULQDQ + AVX2 hosts typically lack AVX-512VL.
	EMP_F2K_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)   { return _mm256_xor_si256(a, _mm256_xor_si256(b, c)); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_lo(vec_t a, vec_t b)     { return _mm256_clmulepi64_epi128(a, b, 0x00); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_hi(vec_t a, vec_t b)     { return _mm256_clmulepi64_epi128(a, b, 0x11); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_lo(vec_t a, vec_t b)     { return _mm256_clmulepi64_epi128(a, b, 0x10); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_hi(vec_t a, vec_t b)     { return _mm256_clmulepi64_epi128(a, b, 0x01); }
	EMP_F2K_TARGET_ATTR static vec_t bslli_8(vec_t v)                  { return _mm256_bslli_epi128(v, 8); }
	EMP_F2K_TARGET_ATTR static vec_t bsrli_8(vec_t v)                  { return _mm256_bsrli_epi128(v, 8); }
	EMP_F2K_TARGET_ATTR static block fold_to_xmm(vec_t v) {
		return _mm_xor_si128(_mm256_castsi256_si128(v),
		                     _mm256_extracti128_si256(v, 1));
	}
};
#endif

#if EMP_HAS_VPCLMUL512
template<>
struct ClmulLane<4> {
	static constexpr int N = 4;
	using vec_t = __m512i;
	EMP_F2K_TARGET_ATTR static vec_t zero()                            { return _mm512_setzero_si512(); }
	EMP_F2K_TARGET_ATTR static vec_t broadcast(block k)                { return _mm512_broadcast_i32x4(k); }
	EMP_F2K_TARGET_ATTR static vec_t loadu(const block *p)             { return _mm512_loadu_si512((const __m512i *)p); }
	EMP_F2K_TARGET_ATTR static void  storeu(block *p, vec_t v)         { _mm512_storeu_si512((__m512i *)p, v); }
	EMP_F2K_TARGET_ATTR static vec_t xorv(vec_t a, vec_t b)            { return _mm512_xor_si512(a, b); }
	// vpternlogq with truth table 0x96 fuses the mid-accumulator update
	// (mid ^= p10 ^ p01) into one instruction.
	EMP_F2K_TARGET_ATTR static vec_t xor3(vec_t a, vec_t b, vec_t c)   { return _mm512_ternarylogic_epi64(a, b, c, 0x96); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_lo(vec_t a, vec_t b)     { return _mm512_clmulepi64_epi128(a, b, 0x00); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_hi(vec_t a, vec_t b)     { return _mm512_clmulepi64_epi128(a, b, 0x11); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_hi_lo(vec_t a, vec_t b)     { return _mm512_clmulepi64_epi128(a, b, 0x10); }
	EMP_F2K_TARGET_ATTR static vec_t clmul_lo_hi(vec_t a, vec_t b)     { return _mm512_clmulepi64_epi128(a, b, 0x01); }
	EMP_F2K_TARGET_ATTR static vec_t bslli_8(vec_t v)                  { return _mm512_bslli_epi128(v, 8); }
	EMP_F2K_TARGET_ATTR static vec_t bsrli_8(vec_t v)                  { return _mm512_bsrli_epi128(v, 8); }
	EMP_F2K_TARGET_ATTR static block fold_to_xmm(vec_t v) {
		__m256i y = _mm256_xor_si256(_mm512_castsi512_si256(v),
		                              _mm512_extracti64x4_epi64(v, 1));
		return _mm_xor_si128(_mm256_castsi256_si128(y),
		                     _mm256_extracti128_si256(y, 1));
	}
};
#endif

}}  // namespace emp::detail

#endif  // __x86_64__

#ifdef __aarch64__

namespace emp {

// aarch64 AesLane<1>. NEON has no widening VAES, so only N=1 exists.
// The single-round aesenc / aesenclast keep x86's "key-after" semantics:
// vaeseq_u8 with a zero key, then XOR the real key. NEON's AESE adds its
// key before SubBytes, so folding each XOR into the next round's AESE is
// left to the compiler, which may not do it. encrypt / encrypt_n run the
// whole cipher in NEON's own order instead, with no zero-key AESE and no
// per-round XOR (always_inline, as on x86).
template<int N> struct AesLane;

template<>
struct AesLane<1> {
	static constexpr int N = 1;
	using vec_t = block;
	static vec_t broadcast(__m128i k)                                  { return k; }
	static vec_t load(const block *p)                                  { return _mm_loadu_si128((const __m128i *)p); }
	// A byte store: p may point anywhere (PRG fills write straight into
	// unaligned buffers), and vst1q_u8 claims no alignment, where
	// sse2neon's _mm_storeu_si128 stores through an int32_t *.
	static void  store(block *p, vec_t v)                              { vst1q_u8(reinterpret_cast<uint8_t *>(p), vreinterpretq_u8_m128i(v)); }
	static vec_t load_per_block(const block *p)                        { return load(p); }
	static vec_t xorv(vec_t a, vec_t b)                                { return _mm_xor_si128(a, b); }
	static vec_t aesenc(vec_t s, vec_t k) {
		const uint8x16_t zero = vdupq_n_u8(0);
		uint8x16_t r = vaesmcq_u8(vaeseq_u8(vreinterpretq_u8_m128i(s), zero));
		return _mm_xor_si128(vreinterpretq_m128i_u8(r), k);
	}
	static vec_t aesenclast(vec_t s, vec_t k) {
		const uint8x16_t zero = vdupq_n_u8(0);
		uint8x16_t r = vaeseq_u8(vreinterpretq_u8_m128i(s), zero);
		return _mm_xor_si128(vreinterpretq_m128i_u8(r), k);
	}
	// The same cipher as the x86 lanes' encrypt / encrypt_n. AESE(s, rk[r])
	// then AESMC adds round key r and runs round r + 1 up to its own key
	// addition, so r = 0..8 are AESE + AESMC, the last round is AESE with
	// rk[9] (no MixColumns), and rk[10] is one closing XOR.
	__attribute__((always_inline)) static vec_t encrypt(vec_t x, const vec_t *rk) {
		uint8x16_t s = vreinterpretq_u8_m128i(x);
		for (int r = 0; r < 9; ++r)
			s = vaesmcq_u8(vaeseq_u8(s, vreinterpretq_u8_m128i(rk[r])));
		s = vaeseq_u8(s, vreinterpretq_u8_m128i(rk[9]));
		return _mm_xor_si128(vreinterpretq_m128i_u8(s), rk[10]);
	}
	template<int M>
	__attribute__((always_inline)) static void encrypt_n(vec_t (&x)[M], const vec_t *rk) {
		uint8x16_t s[M];
		for (int t = 0; t < M; ++t) s[t] = vreinterpretq_u8_m128i(x[t]);
		for (int r = 0; r < 9; ++r)
			for (int t = 0; t < M; ++t)
				s[t] = vaesmcq_u8(vaeseq_u8(s[t], vreinterpretq_u8_m128i(rk[r])));
		for (int t = 0; t < M; ++t)
			x[t] = _mm_xor_si128(vreinterpretq_m128i_u8(vaeseq_u8(s[t], vreinterpretq_u8_m128i(rk[9]))),
			                     rk[10]);
	}
	static vec_t ctr_xor_tweak(uint64_t b0, int slot, vec_t tw) {
		const uint64_t c0 = b0 + static_cast<uint64_t>(slot);
		return _mm_xor_si128(_mm_set_epi64x(0, static_cast<int64_t>(c0)), tw);
	}
	// Same body as the x86 lane; _mm_* resolve via the sse2neon shim, exactly
	// as the scalar sigma() in block.hpp already does on aarch64.
	static vec_t sigma(vec_t a) {
		return _mm_xor_si128(_mm_shuffle_epi32(a, 78),
		                     _mm_and_si128(a, makeBlock(0xFFFFFFFFFFFFFFFFull, 0x0ull)));
	}
	static vec_t add64(vec_t a, vec_t b)                               { return _mm_add_epi64(a, b); }
	// See the x86 AesLane<1>. tbl zeroes the bytes whose index is 16 or more.
	static vec_t shuffle_bytes(vec_t x, vec_t ctl) {
		return vreinterpretq_m128i_u8(vqtbl1q_u8(vreinterpretq_u8_m128i(x), vreinterpretq_u8_m128i(ctl)));
	}
	static vec_t xor3(vec_t a, vec_t b, vec_t c)                       { return _mm_xor_si128(_mm_xor_si128(a, b), c); }
};

}  // namespace emp

namespace emp { namespace detail {

// ClmulLane<1> aarch64: NEON poly64 carryless multiply, one block per
// iter.
template<int N> struct ClmulLane;

template<>
struct ClmulLane<1> {
	static constexpr int N = 1;
	using vec_t = block;
	static vec_t zero()                                                { return _mm_setzero_si128(); }
	static vec_t broadcast(block k)                                    { return k; }
	static vec_t loadu(const block *p)                                 { return _mm_loadu_si128((const __m128i *)p); }
	static void  storeu(block *p, vec_t v)                             { _mm_storeu_si128((__m128i *)p, v); }
	static vec_t xorv(vec_t a, vec_t b)                                { return _mm_xor_si128(a, b); }
	static vec_t xor3(vec_t a, vec_t b, vec_t c)                       { return _mm_xor_si128(a, _mm_xor_si128(b, c)); }
	static vec_t clmul_lo_lo(vec_t a, vec_t b) {
		poly64_t al = (poly64_t)vget_low_u64(vreinterpretq_u64_m128i(a));
		poly64_t bl = (poly64_t)vget_low_u64(vreinterpretq_u64_m128i(b));
		return (block)vmull_p64(al, bl);
	}
	static vec_t clmul_hi_hi(vec_t a, vec_t b) {
		poly64_t ah = (poly64_t)vget_high_u64(vreinterpretq_u64_m128i(a));
		poly64_t bh = (poly64_t)vget_high_u64(vreinterpretq_u64_m128i(b));
		return (block)vmull_p64(ah, bh);
	}
	static vec_t clmul_hi_lo(vec_t a, vec_t b) {
		poly64_t ah = (poly64_t)vget_high_u64(vreinterpretq_u64_m128i(a));
		poly64_t bl = (poly64_t)vget_low_u64(vreinterpretq_u64_m128i(b));
		return (block)vmull_p64(ah, bl);
	}
	static vec_t clmul_lo_hi(vec_t a, vec_t b) {
		poly64_t al = (poly64_t)vget_low_u64(vreinterpretq_u64_m128i(a));
		poly64_t bh = (poly64_t)vget_high_u64(vreinterpretq_u64_m128i(b));
		return (block)vmull_p64(al, bh);
	}
	static vec_t bslli_8(vec_t v)                                      { return _mm_slli_si128(v, 8); }
	static vec_t bsrli_8(vec_t v)                                      { return _mm_srli_si128(v, 8); }
	static block fold_to_xmm(vec_t v)                                  { return v; }
};

}}  // namespace emp::detail

#endif  // __aarch64__

#endif  // EMP_SIMD_TIER_H__
