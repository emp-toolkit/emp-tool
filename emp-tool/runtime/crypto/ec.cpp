#include "emp-tool/runtime/crypto/ec.h"
#include "emp-tool/runtime/core/deterministic_mode.h"
#include "emp-tool/runtime/core/utils.h"
#include "emp-tool/runtime/crypto/prg.h"
#include "emp-tool/runtime/crypto/hash.h"   // for the hash-ABI build-consistency marker

#include <openssl/evp.h>
#include <openssl/err.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>

namespace emp {

namespace {

// One RFC 9380 SSWU_RO_ suite: the expand_message_xmd hash with its output
// and input-block sizes, the hash_to_field length L per field element, and
// the SSWU constant Z = -minus_z (mod p) with sqrt(-Z) mod p, big-endian
// (either root: the map's sgn0 step fixes the sign of y).
struct H2CSuite {
	const EVP_MD *md;
	size_t b_in_bytes;
	size_t s_in_bytes;
	size_t L;
	BN_ULONG minus_z;
	const unsigned char *sqrt_minus_z;
	size_t sqrt_minus_z_len;
};

constexpr size_t kMaxHashBytes = 48;      // SHA-384 output
constexpr size_t kMaxHashBlock = 128;     // SHA-384 input block
constexpr size_t kMaxFieldL = 72;         // L of the P-384 suite

// P256_XMD:SHA-256_SSWU_RO_ (Z = -10, L = 48) and
// P384_XMD:SHA-384_SSWU_RO_ (Z = -12, L = 72), RFC 9380 §8.2 and §8.3.
// Adding a curve = a new branch here.
const H2CSuite &h2c_suite_for_curve(int curve_nid) {
	static constexpr unsigned char kSqrt10P256[32] = {
		0xda, 0x53, 0x8e, 0x3b, 0xe1, 0xd8, 0x9b, 0x99,
		0xc9, 0x78, 0xfc, 0x67, 0x51, 0x80, 0xaa, 0xb2,
		0x7b, 0x8d, 0x1f, 0xf8, 0x4c, 0x55, 0xd5, 0xb6,
		0x2c, 0xcd, 0x34, 0x27, 0xe4, 0x33, 0xc4, 0x7f,
	};
	static constexpr unsigned char kSqrt12P384[48] = {
		0x2a, 0xcc, 0xb4, 0xa6, 0x56, 0xb0, 0x24, 0x9c,
		0x71, 0xf0, 0x50, 0x0e, 0x83, 0xda, 0x2f, 0xdd,
		0x7f, 0x98, 0xe3, 0x83, 0xd6, 0x8b, 0x53, 0x87,
		0x1f, 0x87, 0x2f, 0xcb, 0x9c, 0xcb, 0x80, 0xc5,
		0x3c, 0x0d, 0xe1, 0xf8, 0xa8, 0x0f, 0x7e, 0x19,
		0x14, 0xe2, 0xec, 0x69, 0xf5, 0xa6, 0x26, 0xb3,
	};
	static const H2CSuite p256 = {EVP_sha256(), 32, 64, 48, 10,
	                              kSqrt10P256, sizeof(kSqrt10P256)};
	static const H2CSuite p384 = {EVP_sha384(), 48, 128, 72, 12,
	                              kSqrt12P384, sizeof(kSqrt12P384)};
	switch (curve_nid) {
	case NID_X9_62_prime256v1: return p256;
	case NID_secp384r1:        return p384;
	default:
		expecting(false, "hash_to_point: unsupported curve (no RFC 9380 suite)");
	}
	return p384;
}

// RFC 9380 §5.3.1 — expand_message_xmd with the suite's hash.
inline void expand_message_xmd(const H2CSuite &suite,
		unsigned char *out, size_t out_len,
		const unsigned char *msg, size_t msg_len,
		const unsigned char *dst, size_t dst_len) {
	const size_t b_in_bytes = suite.b_in_bytes;
	const size_t s_in_bytes = suite.s_in_bytes;
	expecting(out_len <= 65535 && dst_len <= 255, "H2C XMD len");

	size_t ell = (out_len + b_in_bytes - 1) / b_in_bytes;
	expecting(ell <= 255, "H2C XMD ell");

	// DST_prime = DST || I2OSP(len(DST), 1). dst_len ≤ 255 checked above.
	constexpr size_t kMaxDstPrime = 256;
	unsigned char dst_prime[kMaxDstPrime];
	std::memcpy(dst_prime, dst, dst_len);
	dst_prime[dst_len] = (unsigned char)dst_len;
	size_t dst_prime_len = dst_len + 1;

	unsigned char z_pad[kMaxHashBlock] = {0};
	unsigned char l_i_b_str[2] = {
		(unsigned char)(out_len >> 8), (unsigned char)(out_len & 0xff)
	};
	unsigned char zero = 0x00, one = 0x01;

	unsigned char b0[kMaxHashBytes], bi[kMaxHashBytes], prev[kMaxHashBytes];
	unsigned int outlen = 0;
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	expecting(md != nullptr, "H2C XMD: EVP_MD_CTX_new");

	// b_0 = H(Z_pad || msg || l_i_b_str || 0x00 || DST_prime)
	expecting(EVP_DigestInit_ex(md, suite.md, NULL) == 1
	          && EVP_DigestUpdate(md, z_pad, s_in_bytes) == 1
	          && EVP_DigestUpdate(md, msg, msg_len) == 1
	          && EVP_DigestUpdate(md, l_i_b_str, 2) == 1
	          && EVP_DigestUpdate(md, &zero, 1) == 1
	          && EVP_DigestUpdate(md, dst_prime, dst_prime_len) == 1
	          && EVP_DigestFinal_ex(md, b0, &outlen) == 1,
	          "H2C XMD: EVP_Digest* (b0)");

	// b_1 = H(b_0 || 0x01 || DST_prime)
	expecting(EVP_DigestInit_ex(md, suite.md, NULL) == 1
	          && EVP_DigestUpdate(md, b0, b_in_bytes) == 1
	          && EVP_DigestUpdate(md, &one, 1) == 1
	          && EVP_DigestUpdate(md, dst_prime, dst_prime_len) == 1
	          && EVP_DigestFinal_ex(md, bi, &outlen) == 1,
	          "H2C XMD: EVP_Digest* (b1)");

	std::memcpy(out, bi, std::min(out_len, b_in_bytes));
	std::memcpy(prev, bi, b_in_bytes);

	// b_i = H((b_0 XOR b_{i-1}) || I2OSP(i,1) || DST_prime), i=2..ell
	for (size_t i = 2; i <= ell; i++) {
		unsigned char tmp[kMaxHashBytes];
		for (size_t j = 0; j < b_in_bytes; j++) tmp[j] = b0[j] ^ prev[j];
		unsigned char ib = (unsigned char)i;
		expecting(EVP_DigestInit_ex(md, suite.md, NULL) == 1
		          && EVP_DigestUpdate(md, tmp, b_in_bytes) == 1
		          && EVP_DigestUpdate(md, &ib, 1) == 1
		          && EVP_DigestUpdate(md, dst_prime, dst_prime_len) == 1
		          && EVP_DigestFinal_ex(md, bi, &outlen) == 1,
		          "H2C XMD: EVP_Digest* (bi)");

		size_t off = (i - 1) * b_in_bytes;
		std::memcpy(out + off, bi, std::min(out_len - off, b_in_bytes));
		std::memcpy(prev, bi, b_in_bytes);
	}
	EVP_MD_CTX_free(md);
}

// RFC 9380 hash_to_field: count = 2, L bytes per element (the suite's L).
inline void hash_to_field(const H2CSuite &suite, BIGNUM *u0, BIGNUM *u1,
		const BIGNUM *p, const unsigned char *msg, size_t msg_len,
		const unsigned char *dst, size_t dst_len, BN_CTX *ctx) {
	const size_t L = suite.L;
	unsigned char buf[2 * kMaxFieldL];
	expand_message_xmd(suite, buf, 2 * L, msg, msg_len, dst, dst_len);
	expecting(BN_bin2bn(buf, (int)L, u0) != nullptr, "hash_to_field: BN_bin2bn u0");
	expecting(BN_mod(u0, u0, p, ctx) != 0, "hash_to_field: BN_mod u0");
	expecting(BN_bin2bn(buf + L, (int)L, u1) != nullptr, "hash_to_field: BN_bin2bn u1");
	expecting(BN_mod(u1, u1, p, ctx) != 0, "hash_to_field: BN_mod u1");
}

// Simplified SWU for P-256 and P-384 (A = -3, Z from the suite). RFC 9380
// §6.6.2 non-optimized version, with one modular exponentiation per map.
// Variable time: the input is public.
//
// Both primes are ≡ 3 (mod 4), so y = gx1^((p+1)/4) is a square root of gx1
// when gx1 is a square and of -gx1 when it is not (gx1 != 0: neither curve
// has a point of order 2). In the second case the map takes x2 = t·x1 with t = Z·u^2, and for
// x1 = (-B/A)·(1 + 1/(t^2 + t)) the curve equation gives
// gx2 = t^3·gx1, so y2 = sqrt(-Z)·t·u·y squares to
// (-Z)·t^2·u^2·(-gx1) = t^3·gx1 = gx2. The exceptional x1 = B/(Z·A) has a
// square g(x1) by RFC 9380's choice of Z, so it never takes the second
// branch. Each candidate's root is fixed up to sign and the sgn0 step picks
// the sign, so the output is the RFC's. A wrong root cannot pass unseen:
// EC_POINT_set_affine_coordinates rejects an (x, y) off the curve.
//
// BN_mod_* failures (OOM on intermediate growth) leave the destination
// BIGNUM in an indeterminate state — not null — so downstream reads
// of garbage rather than crashing. Checked at every block boundary.
inline void map_to_curve_sswu(BIGNUM *x_out, BIGNUM *y_out,
		const BIGNUM *u, const BIGNUM *p, const BIGNUM *A, const BIGNUM *B,
		const BIGNUM *Z, const BIGNUM *sqrt_minus_z, const BIGNUM *sqrt_exp,
		BN_CTX *ctx) {
	BIGNUM *u2 = BN_new(), *t = BN_new(), *tv1 = BN_new(), *tmp = BN_new();
	BIGNUM *x1 = BN_new(), *gx = BN_new(), *y = BN_new();
	expecting(u2 && t && tv1 && tmp && x1 && gx && y, "SSWU: BN_new");

	// t = Z * u^2 ; tv1 = t^2 + t
	expecting(BN_mod_sqr(u2, u, p, ctx) == 1
	          && BN_mod_mul(t, Z, u2, p, ctx) == 1
	          && BN_mod_sqr(tmp, t, p, ctx) == 1
	          && BN_mod_add(tv1, tmp, t, p, ctx) == 1,
	          "SSWU: BN_mod_* (t/tv1)");

	if (BN_is_zero(tv1)) {
		// x1 = B / (Z * A)
		expecting(BN_mod_mul(tmp, Z, A, p, ctx) == 1,
		          "SSWU: BN_mod_mul (Z*A)");
		expecting(BN_mod_inverse(tmp, tmp, p, ctx) != nullptr,
		          "SSWU: Z*A not invertible");
		expecting(BN_mod_mul(x1, B, tmp, p, ctx) == 1,
		          "SSWU: BN_mod_mul (x1=B/(Z*A))");
	} else {
		// x1 = (-B / A) * (1 + tv1^{-1})
		BIGNUM *inv = BN_new(), *one_plus = BN_new();
		BIGNUM *negB = BN_new(), *Ainv = BN_new();
		expecting(inv && one_plus && negB && Ainv, "SSWU: BN_new");
		expecting(BN_mod_inverse(inv, tv1, p, ctx) != nullptr,
		          "SSWU: tv1 not invertible");
		expecting(BN_one(one_plus) == 1, "SSWU: BN_one");
		expecting(BN_mod_add(one_plus, one_plus, inv, p, ctx) == 1
		          && BN_sub(negB, p, B) == 1,
		          "SSWU: BN_mod_add/sub (else-branch)");
		expecting(BN_mod_inverse(Ainv, A, p, ctx) != nullptr,
		          "SSWU: A not invertible");
		expecting(BN_mod_mul(tmp, negB, Ainv, p, ctx) == 1
		          && BN_mod_mul(x1, tmp, one_plus, p, ctx) == 1,
		          "SSWU: BN_mod_mul (x1)");
		BN_free(inv); BN_free(one_plus); BN_free(negB); BN_free(Ainv);
	}

	// gx1 = x1^3 + A*x1 + B
	expecting(BN_mod_sqr(tmp, x1, p, ctx) == 1
	          && BN_mod_mul(gx, tmp, x1, p, ctx) == 1
	          && BN_mod_mul(tmp, A, x1, p, ctx) == 1
	          && BN_mod_add(gx, gx, tmp, p, ctx) == 1
	          && BN_mod_add(gx, gx, B, p, ctx) == 1,
	          "SSWU: BN_mod_* (gx1)");

	// y = gx1^((p+1)/4); gx1 is a square exactly when y^2 == gx1.
	expecting(BN_mod_exp(y, gx, sqrt_exp, p, ctx) == 1
	          && BN_mod_sqr(tmp, y, p, ctx) == 1,
	          "SSWU: BN_mod_exp/sqr (gx1 root)");
	if (BN_cmp(tmp, gx) != 0) {
		// x2 = t * x1 ; y2 = sqrt(-Z) * t * u * y
		expecting(!BN_is_zero(tv1), "H2C SSWU: exceptional x1 with nonsquare g(x1)");
		expecting(BN_mod_mul(x1, t, x1, p, ctx) == 1
		          && BN_mod_mul(y, y, sqrt_minus_z, p, ctx) == 1
		          && BN_mod_mul(y, y, t, p, ctx) == 1
		          && BN_mod_mul(y, y, u, p, ctx) == 1,
		          "SSWU: BN_mod_mul (x2/y2)");
	}
	expecting(BN_copy(x_out, x1) != NULL, "SSWU: BN_copy x_out");

	// sgn0 correction: if sgn0(u) != sgn0(y), y = -y
	if (BN_is_bit_set(u, 0) != BN_is_bit_set(y, 0)) {
		expecting(BN_sub(y, p, y) == 1, "SSWU: BN_sub (sgn0)");
	}
	expecting(BN_copy(y_out, y) != NULL, "SSWU: BN_copy y_out");

	BN_free(u2); BN_free(t); BN_free(tv1); BN_free(tmp);
	BN_free(x1); BN_free(gx); BN_free(y);
}

// The suite's SSWU constants as field elements: Z, sqrt(-Z), and, as
// p ≡ 3 (mod 4), the square-root exponent (p+1)/4 = (p >> 2) + 1.
void sswu_constants(BIGNUM * z_out, BIGNUM * sqrt_minus_z_out,
		BIGNUM * sqrt_exp_out, const BIGNUM * p, const H2CSuite & suite) {
	expecting(BN_set_word(z_out, suite.minus_z) == 1 &&
	              BN_sub(z_out, p, z_out) == 1 &&
	              BN_bin2bn(suite.sqrt_minus_z, (int)suite.sqrt_minus_z_len,
	                        sqrt_minus_z_out) != nullptr &&
	              BN_rshift(sqrt_exp_out, p, 2) == 1 &&
	              BN_add_word(sqrt_exp_out, 1) == 1,
	          "hash_to_point: derive SSWU constants");
}

}  // namespace

// ===== Scalar =====

Scalar::Scalar() {
	n_ = BN_new();
	expecting(n_ != nullptr, "Scalar: BN_new");
}
Scalar::Scalar(const Scalar &oth) {
	n_ = BN_new();
	expecting(n_ != nullptr, "Scalar: BN_new");
	expecting(BN_copy(n_, oth.n_) != nullptr, "Scalar: BN_copy");
}
Scalar::Scalar(Scalar && oth) noexcept : n_(oth.n_) {
	oth.n_ = nullptr;
}
Scalar & Scalar::operator=(Scalar oth) {
	std::swap(n_, oth.n_);
	return *this;
}
Scalar::~Scalar() {
	if (n_ != nullptr) BN_free(n_);
}

int Scalar::size() const {
	return BN_num_bytes(n_);
}

void Scalar::to_bin(unsigned char * out) const {
	BN_bn2bin(n_, out);
}

void Scalar::to_bin_padded(unsigned char * out, int64_t fixed_len) const {
	expecting(fixed_len >= 0, "Scalar::to_bin_padded: negative length");
	const int64_t actual = BN_num_bytes(n_);
	expecting(actual <= fixed_len,
	          "Scalar::to_bin_padded: number too large");
	std::memset(out, 0, (size_t)(fixed_len - actual));
	BN_bn2bin(n_, out + (fixed_len - actual));
}

void Scalar::from_bin(const unsigned char * in, int64_t length) {
	expecting(length >= 0 && length <= std::numeric_limits<int>::max(),
	          "Scalar::from_bin: length must be in [0, INT_MAX]");
	if (n_ != nullptr) BN_free(n_);
	n_ = BN_bin2bn(in, (int)length, nullptr);
	expecting(n_ != nullptr, "Scalar::from_bin: BN_bin2bn");
}

Scalar Scalar::add(const Scalar &oth) const {
	Scalar ret;
	expecting(BN_add(ret.n_, n_, oth.n_) == 1, "Scalar::add: BN_add");
	return ret;
}

Scalar Scalar::mul_mod(const Scalar & b, const Scalar &m, BN_CTX *ctx) const {
	Scalar ret;
	expecting(BN_mod_mul(ret.n_, n_, b.n_, m.n_, ctx) == 1,
	          "Scalar::mul_mod: BN_mod_mul");
	return ret;
}

Scalar Scalar::add_mod(const Scalar & b, const Scalar &m, BN_CTX *ctx) const {
	Scalar ret;
	expecting(BN_mod_add(ret.n_, n_, b.n_, m.n_, ctx) == 1,
	          "Scalar::add_mod: BN_mod_add");
	return ret;
}

Scalar Scalar::mul(const Scalar &oth, BN_CTX *ctx) const {
	Scalar ret;
	expecting(BN_mul(ret.n_, n_, oth.n_, ctx) == 1, "Scalar::mul: BN_mul");
	return ret;
}

Scalar Scalar::mod(const Scalar &oth, BN_CTX *ctx) const {
	Scalar ret;
	expecting(BN_mod(ret.n_, n_, oth.n_, ctx) == 1, "Scalar::mod: BN_mod");
	return ret;
}

// ===== Point =====

Point::Point(ECGroup * g) {
	if (g == nullptr) return;
	group_ = g;
	point_ = EC_POINT_new(g->ec_group());
	expecting(point_ != nullptr, "Point: EC_POINT_new");
}

Point::~Point() {
	if (point_ != nullptr) EC_POINT_free(point_);
}

Point::Point(const Point & p) {
	if (p.group_ == nullptr) return;
	group_ = p.group_;
	point_ = EC_POINT_new(group_->ec_group());
	expecting(point_ != nullptr, "Point: EC_POINT_new");
	expecting(EC_POINT_copy(point_, p.point_) != 0, "ECC COPY");
}

Point::Point(Point && p) noexcept
		: point_(p.point_), group_(p.group_) {
	p.point_ = nullptr;
	p.group_ = nullptr;
}

Point& Point::operator=(Point p) {
	std::swap(p.point_, point_);
	std::swap(p.group_, group_);
	return *this;
}

void Point::to_bin(unsigned char * buf, int64_t buf_len) const {
	expecting(group_ != nullptr, "Point::to_bin on uninitialized point");
	expecting(buf_len >= 0, "Point::to_bin: negative length");
	int ret = EC_POINT_point2oct(group_->ec_group(), point_,
	                             POINT_CONVERSION_UNCOMPRESSED, buf, (size_t)buf_len,
	                             group_->bn_ctx());
	expecting(ret != 0, "ECC TO_BIN");
}

size_t Point::size() const {
	expecting(group_ != nullptr, "Point::size on uninitialized point");
	size_t ret = EC_POINT_point2oct(group_->ec_group(), point_,
	                                POINT_CONVERSION_UNCOMPRESSED, NULL, 0, group_->bn_ctx());
	expecting(ret != 0, "ECC SIZE_BIN");
	return ret;
}

void Point::from_bin(ECGroup * g, const unsigned char * buf, int64_t buf_len) {
	expecting(g != nullptr, "Point::from_bin: null group");
	expecting(buf_len >= 0, "Point::from_bin: negative length");
	// Accept only the encoding to_bin writes: uncompressed SEC1, 0x04 || X || Y.
	// oct2point also decodes the compressed (0x02/0x03 || X) and hybrid
	// (0x06/0x07 || X || Y) forms of the same point. The Fiat-Shamir transcript
	// absorbs the wire bytes, so each point must have exactly one encoding.
	const int64_t field_bytes = (EC_GROUP_get_degree(g->ec_group()) + 7) / 8;
	expecting(buf != nullptr && buf_len == 1 + 2 * field_bytes &&
	              buf[0] == POINT_CONVERSION_UNCOMPRESSED,
	          "Point::from_bin: not an uncompressed point encoding");
	// If already initialized against a different group, drop the old
	// point and re-allocate against `g`; otherwise the decode would run
	// on the prior group's curve and silently ignore `g`.
	if (point_ != nullptr && group_ != g) {
		EC_POINT_free(point_);
		point_ = nullptr;
	}
	if (point_ == nullptr) {
		group_ = g;
		point_ = EC_POINT_new(group_->ec_group());
		expecting(point_ != nullptr, "Point::from_bin: EC_POINT_new");
	}
	int ret = EC_POINT_oct2point(group_->ec_group(), point_, buf, (size_t)buf_len,
	                             group_->bn_ctx());
	expecting(ret != 0, "ECC FROM_BIN");
	// from_bin is the deserialization entry for externally-supplied bytes,
	// so validate the decoded point before returning it. oct2point already
	// rejects off-curve encodings, but assert the on-curve invariant
	// explicitly so it stays local and survives a backend change. Likewise
	// reject the point at infinity, which oct2point accepts and the encoding
	// check above already excludes: callers expect a usable group element.
	// On a cofactor-1 curve (P-256 and P-384, the curves wired up)
	// on-curve + non-identity implies prime-order subgroup membership, so
	// no separate subgroup check is required.
	expecting(EC_POINT_is_on_curve(group_->ec_group(), point_, group_->bn_ctx()) == 1,
	          "Point::from_bin: point not on curve");
	expecting(!EC_POINT_is_at_infinity(group_->ec_group(), point_),
	          "Point::from_bin: point at infinity");
}

Point Point::add(const Point & rhs) const {
	expecting(group_ != nullptr, "Point::add on uninitialized point");
	expecting(rhs.group_ == group_, "Point::add: group mismatch");
	Point ret(group_);
	int res = EC_POINT_add(group_->ec_group(), ret.point_, point_, rhs.point_, group_->bn_ctx());
	expecting(res != 0, "ECC ADD");
	return ret;
}

Point Point::mul(const Scalar &m) const {
	expecting(group_ != nullptr, "Point::mul on uninitialized point");
	Point ret(group_);
	int res = EC_POINT_mul(group_->ec_group(), ret.point_, NULL, point_, m.n(), group_->bn_ctx());
	expecting(res != 0, "ECC MUL");
	return ret;
}

Point Point::inv() const {
	expecting(group_ != nullptr, "Point::inv on uninitialized point");
	Point ret(*this);
	int res = EC_POINT_invert(group_->ec_group(), ret.point_, group_->bn_ctx());
	expecting(res != 0, "ECC INV");
	return ret;
}

bool Point::operator==(const Point & rhs) const {
	expecting(group_ != nullptr && rhs.group_ != nullptr,
	          "Point::operator== on uninitialized point");
	expecting(rhs.group_ == group_, "Point::operator==: group mismatch");
	int ret = EC_POINT_cmp(group_->ec_group(), point_, rhs.point_, group_->bn_ctx());
	expecting(ret != -1, "ECC CMP");
	return (ret == 0);
}

// ===== ECGroup =====

ECGroup::ECGroup(int curve_nid) : curve_nid_(curve_nid) {
	// Point deserialization relies on the supported curves having cofactor 1,
	// and hash_to_point implements only the RFC 9380 P-256 and P-384 suites.
	// Do not create a partially supported group whose security invariants
	// differ from theirs.
	expecting(curve_nid == NID_secp384r1 || curve_nid == NID_X9_62_prime256v1,
	          "ECGroup: only NID_secp384r1 (P-384) and "
	          "NID_X9_62_prime256v1 (P-256) are supported");
	ec_group_ = EC_GROUP_new_by_curve_name(curve_nid);
	expecting(ec_group_ != nullptr, "ECGroup: EC_GROUP_new_by_curve_name");
	bn_ctx_ = BN_CTX_new();
	expecting(bn_ctx_ != nullptr, "ECGroup: BN_CTX_new");
	expecting(EC_GROUP_get_order(ec_group_, order_.n(), bn_ctx_) != 0,
	          "ECGroup: EC_GROUP_get_order");
	scratch_ = new unsigned char[scratch_size_];
}

ECGroup::~ECGroup() {
	// Manual frees first, nulled out so the (no-op) member dtors that
	// run after this body can't observe stale handles.
	if (ec_group_ != nullptr) { EC_GROUP_free(ec_group_); ec_group_ = nullptr; }
	if (bn_ctx_ != nullptr)   { BN_CTX_free(bn_ctx_);     bn_ctx_   = nullptr; }
	if (scratch_ != nullptr)  { delete[] scratch_;        scratch_  = nullptr; }
}

void ECGroup::resize_scratch(int64_t size) {
	expecting(size >= 0, "ECGroup::resize_scratch: negative size");
	if ((size_t)size > scratch_size_) {
		delete[] scratch_;
		scratch_size_ = (size_t)size;
		scratch_ = new unsigned char[scratch_size_];
	}
}

Scalar ECGroup::rand_scalar() {
	Scalar n;
	if constexpr (!is_deterministic_mode()) {
		do {
			expecting(BN_priv_rand_range(n.n(), order_.n()) == 1,
			          "ECGroup::rand_scalar: BN_priv_rand_range");
		} while (BN_is_zero(n.n()));
		return n;
	}
	// Deterministic-mode build: deterministic uniform sample in [1, order_) via
	// emp::PRG. Rejection sampling: draw n_bits-wide random bytes, retry if zero
	// or ≥ order_. The order of each supported curve is just under a power
	// of two, so the per-iteration reject probability is ≪ 1.
	// One PRG per call, seeded from the caller's lane like any other: the
	// scalar then depends only on that lane's program order, not on which
	// thread ran earlier draws, as a PRG kept per thread would.
	PRG prg;
	const int n_bits = BN_num_bits(order_.n());
	const int n_bytes = (n_bits + 7) / 8;
	const unsigned char top_mask = (n_bits % 8 == 0)
		? (unsigned char)0xff
		: (unsigned char)((1u << (n_bits % 8)) - 1);
	std::vector<unsigned char> buf((size_t)n_bytes);
	do {
		prg.random_data_unaligned(buf.data(), n_bytes);
		buf[0] &= top_mask;
		expecting(BN_bin2bn(buf.data(), n_bytes, n.n()) != nullptr,
		          "ECGroup::rand_scalar: BN_bin2bn");
	} while (BN_is_zero(n.n()) || BN_cmp(n.n(), order_.n()) >= 0);
	return n;
}

Point ECGroup::get_generator() {
	Point res(this);
	int ret = EC_POINT_copy(res.point_, EC_GROUP_get0_generator(ec_group_));
	expecting(ret != 0, "ECC GEN");
	return res;
}

Point ECGroup::mul_gen(const Scalar &m) {
	Point res(this);
	int ret = EC_POINT_mul(ec_group_, res.point_, m.n(), NULL, NULL, bn_ctx_);
	expecting(ret != 0, "ECC GEN MUL");
	return res;
}

Point ECGroup::hash_to_point(const char * msg, int64_t length,
                             const char * dst, int64_t dst_len) {
	expecting(length >= 0, "hash_to_point: negative message length");
	expecting(dst_len >= 1 && dst_len <= 255,
	          "hash_to_point: DST length must be in [1, 255]");
	Point out(this);
	BIGNUM *p = BN_new(), *A = BN_new(), *B = BN_new(), *Z = BN_new();
	BIGNUM *sqrt_minus_z = BN_new(), *sqrt_exp = BN_new();
	expecting(p && A && B && Z && sqrt_minus_z && sqrt_exp, "hash_to_point: BN_new");
	expecting(EC_GROUP_get_curve(ec_group_, p, A, B, bn_ctx_) == 1,
	          "hash_to_point: EC_GROUP_get_curve");
	const H2CSuite &suite = h2c_suite_for_curve(curve_nid_);
	sswu_constants(Z, sqrt_minus_z, sqrt_exp, p, suite);

	BIGNUM *u0 = BN_new(), *u1 = BN_new();
	expecting(u0 && u1, "hash_to_point: BN_new");
	hash_to_field(suite, u0, u1, p,
	              reinterpret_cast<const unsigned char*>(msg), (size_t)length,
	              reinterpret_cast<const unsigned char*>(dst), (size_t)dst_len,
	              bn_ctx_);

	BIGNUM *x0 = BN_new(), *y0 = BN_new();
	BIGNUM *x1 = BN_new(), *y1 = BN_new();
	expecting(x0 && y0 && x1 && y1, "hash_to_point: BN_new");
	map_to_curve_sswu(x0, y0, u0, p, A, B, Z, sqrt_minus_z, sqrt_exp, bn_ctx_);
	map_to_curve_sswu(x1, y1, u1, p, A, B, Z, sqrt_minus_z, sqrt_exp, bn_ctx_);

	EC_POINT *Q0 = EC_POINT_new(ec_group_);
	EC_POINT *Q1 = EC_POINT_new(ec_group_);
	expecting(Q0 && Q1, "hash_to_point: EC_POINT_new");
	expecting(EC_POINT_set_affine_coordinates(ec_group_, Q0, x0, y0, bn_ctx_) == 1
	          && EC_POINT_set_affine_coordinates(ec_group_, Q1, x1, y1, bn_ctx_) == 1,
	          "hash_to_point: EC_POINT_set_affine_coordinates");

	expecting(EC_POINT_add(ec_group_, out.point_, Q0, Q1, bn_ctx_) != 0,
	          "H2C ADD");
	// Cofactor h = 1 on both curves — clear_cofactor is identity, skip it.
	expecting(EC_POINT_is_on_curve(ec_group_, out.point_, bn_ctx_) == 1,
	          "H2C result not on curve");

	EC_POINT_free(Q0); EC_POINT_free(Q1);
	BN_free(p); BN_free(A); BN_free(B); BN_free(Z);
	BN_free(sqrt_minus_z); BN_free(sqrt_exp);
	BN_free(u0); BN_free(u1);
	BN_free(x0); BN_free(y0); BN_free(x1); BN_free(y1);
	return out;
}

#ifdef EMP_WITH_BLAKE3
// Hash-ABI build-consistency marker (see runtime/crypto/hash.h): define the
// symbol for the EMP_HASH_DEFAULT this emp-tool was built with. A consumer built
// with a different default references a marker this build did not define and
// fails to link, instead of silently mismatching Hash's layout.
template <> const char HashAbiMarker<EMP_HASH_DEFAULT>::sym = 0;
#endif

// FS-variant layout marker (see hash.h): define the symbol for whether this
// emp-tool build compiled the BLAKE3 alternative into the IOChannel FS state.
// A consumer whose EMP_WITH_BLAKE3 disagrees references the other marker and
// fails to link.
template <> const char FsVariantAbiMarker<EMP_FS_VARIANT_HAS_BLAKE3>::sym = 0;

// Deterministic-mode marker (see deterministic_mode.h): define the symbol for
// whether this emp-tool build is a deterministic-mode build. A consumer built the
// other way references the other marker and fails to link.
template <> const char DeterministicModeAbiMarker<EMP_DETERMINISTIC_MODE_ENABLED>::sym = 0;

}  // namespace emp
