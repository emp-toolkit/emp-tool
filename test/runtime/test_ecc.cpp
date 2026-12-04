#include "emp-tool/emp-tool.h"
#include <cctype>
#include <fcntl.h>
#include <iostream>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <cstring>
#include <sys/wait.h>
#include <utility>
#include <unistd.h>
#include <vector>

using namespace std;
using namespace emp;

// Rejection paths are fatal by design: error() _Exit(1)s the process.
template <class F>
static bool dies(F&& f) {
	pid_t pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) dup2(devnull, 2);
		f();
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	return !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

class MemoryIO : public IOChannel {
public:
	explicit MemoryIO(std::vector<unsigned char> in) : in_(std::move(in)) {}
	void send_data_internal(const void *data, int64_t nbyte) override {
		const auto *p = static_cast<const unsigned char *>(data);
		out_.insert(out_.end(), p, p + nbyte);
	}
	void recv_data_internal(void *data, int64_t nbyte) override {
		expecting(nbyte >= 0 && off_ <= in_.size() &&
		              static_cast<size_t>(nbyte) <= in_.size() - off_,
		          "MemoryIO: read past input");
		std::memcpy(data, in_.data() + off_, (size_t)nbyte);
		off_ += (size_t)nbyte;
	}
	std::vector<unsigned char> in_, out_;
	size_t off_ = 0;
};

// Lowercase hex of n, zero-padded to `bytes` bytes.
static string hex_padded(const BIGNUM *n, size_t bytes) {
	char *raw = BN_bn2hex(n);
	expecting(raw != nullptr, "ECC test: BN_bn2hex");
	string result(raw);
	OPENSSL_free(raw);
	for (char &c : result) c = (char)tolower((unsigned char)c);
	while (result.size() > 2 * bytes && result[0] == '0') result.erase(0, 1);
	while (result.size() < 2 * bytes) result.insert(0, "0");
	return result;
}

static vector<unsigned char> enc(const Point &p) {
	vector<unsigned char> out(p.size());
	p.to_bin(out.data(), (int64_t)out.size());
	return out;
}

// The RFC 9380 SSWU_RO_ suite of each supported curve: the XMD hash with its
// output and input-block sizes, hash_to_field's L, and -Z.
struct Suite {
	const EVP_MD *md;
	size_t b, s, L;
	BN_ULONG minus_z;
};
static Suite suite_of(const ECGroup &G) {
	if (G.curve_nid() == NID_secp384r1) return {EVP_sha384(), 48, 128, 72, 12};
	expecting(G.curve_nid() == NID_X9_62_prime256v1, "ECC test: curve without a suite");
	return {EVP_sha256(), 32, 64, 48, 10};
}

// RFC 9380 §5.3.1 expand_message_xmd for the 2·L bytes that hash_to_field
// reads, written independently of ec.cpp's.
static vector<unsigned char> xmd(const Suite &su, const vector<unsigned char> &msg,
                                 const vector<unsigned char> &dst) {
	auto hash = [&](const vector<unsigned char> &in) {
		vector<unsigned char> out(su.b);
		unsigned int len = 0;
		expecting(EVP_Digest(in.data(), in.size(), out.data(), &len,
		                     su.md, nullptr) == 1 && len == su.b,
		          "ECC test: EVP_Digest");
		return out;
	};
	const size_t out_len = 2 * su.L;
	vector<unsigned char> dst_prime = dst;
	dst_prime.push_back((unsigned char)dst.size());
	vector<unsigned char> in(su.s, 0);                     // Z_pad
	in.insert(in.end(), msg.begin(), msg.end());
	in.insert(in.end(), {(unsigned char)(out_len >> 8),    // I2OSP(out_len, 2) || 0x00
	                     (unsigned char)(out_len & 0xff), 0});
	in.insert(in.end(), dst_prime.begin(), dst_prime.end());
	const vector<unsigned char> b0 = hash(in);
	vector<unsigned char> out, b(su.b, 0);
	for (unsigned char i = 1; out.size() < out_len; ++i) { // b_i = H((b_0 ^ b_{i-1}) || i || DST')
		in.assign(su.b, 0);
		for (size_t j = 0; j < su.b; ++j) in[j] = b0[j] ^ b[j];
		in.push_back(i);
		in.insert(in.end(), dst_prime.begin(), dst_prime.end());
		b = hash(in);
		out.insert(out.end(), b.begin(), b.end());
	}
	out.resize(out_len);
	return out;
}

// BN_mod_sqrt, with an expected nonsquare returned as false and its error
// popped off OpenSSL's queue.
static bool sqrt_mod_p(BIGNUM *out, const BIGNUM *v, const BIGNUM *p, BN_CTX *ctx) {
	ERR_set_mark();
	const bool square = BN_mod_sqrt(out, v, p, ctx) != nullptr;
	ERR_pop_to_mark();
	return square;
}

// out = x^3 + A·x + B mod p
static void curve_rhs(BIGNUM *out, const BIGNUM *x, const BIGNUM *A,
                      const BIGNUM *B, const BIGNUM *p, BN_CTX *ctx) {
	BN_CTX_start(ctx);
	BIGNUM *ax = BN_CTX_get(ctx);
	expecting(ax != nullptr &&
	              BN_mod_sqr(out, x, p, ctx) == 1 &&
	              BN_mod_mul(out, out, x, p, ctx) == 1 &&
	              BN_mod_mul(ax, A, x, p, ctx) == 1 &&
	              BN_mod_add(out, out, ax, p, ctx) == 1 &&
	              BN_mod_add(out, out, B, p, ctx) == 1,
	          "ECC test: curve_rhs");
	BN_CTX_end(ctx);
}

// RFC 9380 §6.6.2 simplified SWU as the RFC states it, one square root per
// candidate: the oracle for hash_to_point's one-exponentiation map. Counts in
// `second` the inputs that take the second candidate.
static void sswu_two_roots(BIGNUM *x, BIGNUM *y, const BIGNUM *u,
                           const BIGNUM *p, const BIGNUM *A, const BIGNUM *B,
                           const BIGNUM *Z, BN_CTX *ctx, int &second) {
	BN_CTX_start(ctx);
	BIGNUM *t = BN_CTX_get(ctx), *tv1 = BN_CTX_get(ctx);
	BIGNUM *tmp = BN_CTX_get(ctx), *gx = BN_CTX_get(ctx);
	expecting(gx != nullptr, "ECC test: BN_CTX_get");
	// t = Z·u^2 ; tv1 = t^2 + t
	expecting(BN_mod_sqr(tmp, u, p, ctx) == 1 &&
	              BN_mod_mul(t, Z, tmp, p, ctx) == 1 &&
	              BN_mod_sqr(tmp, t, p, ctx) == 1 &&
	              BN_mod_add(tv1, tmp, t, p, ctx) == 1,
	          "ECC test: SSWU t");
	if (BN_is_zero(tv1)) {
		// x1 = B / (Z·A)
		expecting(BN_mod_mul(tmp, Z, A, p, ctx) == 1 &&
		              BN_mod_inverse(tmp, tmp, p, ctx) != nullptr &&
		              BN_mod_mul(x, B, tmp, p, ctx) == 1,
		          "ECC test: SSWU exceptional x1");
	} else {
		// x1 = (-B / A)·(1 + 1/tv1)
		expecting(BN_mod_inverse(tmp, tv1, p, ctx) != nullptr &&
		              BN_add_word(tmp, 1) == 1 &&
		              BN_sub(gx, p, B) == 1 &&
		              BN_mod_mul(x, gx, tmp, p, ctx) == 1 &&
		              BN_mod_inverse(tmp, A, p, ctx) != nullptr &&
		              BN_mod_mul(x, x, tmp, p, ctx) == 1,
		          "ECC test: SSWU x1");
	}
	curve_rhs(gx, x, A, B, p, ctx);
	if (!sqrt_mod_p(y, gx, p, ctx)) {
		// x2 = t·x1
		++second;
		expecting(BN_mod_mul(x, t, x, p, ctx) == 1, "ECC test: SSWU x2");
		curve_rhs(gx, x, A, B, p, ctx);
		expecting(sqrt_mod_p(y, gx, p, ctx), "ECC test: no SSWU candidate square");
	}
	// sgn0(y) = sgn0(u)
	if (BN_is_bit_set(u, 0) != BN_is_bit_set(y, 0))
		expecting(BN_sub(y, p, y) == 1, "ECC test: SSWU sgn0");
	BN_CTX_end(ctx);
}

// hash_to_point composed from the pieces above (RFC 9380 §3): hash to two
// field elements, map each, add (the cofactor is 1).
static Point hash_to_point_two_roots(ECGroup &G, const vector<unsigned char> &msg,
                                     const vector<unsigned char> &dst,
                                     BN_CTX *ctx, int &second) {
	const Suite su = suite_of(G);
	BN_CTX_start(ctx);
	BIGNUM *p = BN_CTX_get(ctx), *A = BN_CTX_get(ctx), *B = BN_CTX_get(ctx);
	BIGNUM *Z = BN_CTX_get(ctx), *u = BN_CTX_get(ctx);
	BIGNUM *x = BN_CTX_get(ctx), *y = BN_CTX_get(ctx);
	expecting(y != nullptr &&
	              EC_GROUP_get_curve(G.ec_group(), p, A, B, ctx) == 1 &&
	              BN_set_word(Z, su.minus_z) == 1 && BN_sub(Z, p, Z) == 1,
	          "ECC test: SSWU constants");
	const vector<unsigned char> uniform = xmd(su, msg, dst);
	Point sum(&G);
	for (int i = 0; i < 2; ++i) {
		expecting(BN_bin2bn(uniform.data() + su.L * i, (int)su.L, u) != nullptr &&
		              BN_mod(u, u, p, ctx) == 1,
		          "ECC test: hash_to_field");
		sswu_two_roots(x, y, u, p, A, B, Z, ctx, second);
		Point Qi(&G);
		expecting(EC_POINT_set_affine_coordinates(G.ec_group(), Qi.point(),
		                                          x, y, ctx) == 1,
		          "ECC test: SSWU point");
		sum = sum.add(Qi);
	}
	BN_CTX_end(ctx);
	return sum;
}

// hash_to_point against the two-root oracle on random messages and DSTs. A
// map takes the second candidate for about half of its inputs, so both
// branches run many times. A caller's OpenSSL error stays on the queue
// throughout.
static bool check_h2c_two_roots(ECGroup &G) {
	BN_CTX *ctx = BN_CTX_new();
	expecting(ctx != nullptr, "ECC test: BN_CTX_new");
	PRG prg;
	ERR_clear_error();
	ERR_raise(ERR_LIB_USER, 0x346);
	const unsigned long sentinel = ERR_peek_last_error();
	const int kMessages = 1000;
	int second = 0;
	bool ok = true;
	for (int i = 0; i < kMessages; ++i) {
		unsigned char lens[2];
		prg.random_data_unaligned(lens, sizeof(lens));
		vector<unsigned char> msg(lens[0] % 200), dst(1 + lens[1] % 255);
		prg.random_data_unaligned(msg.data(), (int64_t)msg.size());
		prg.random_data_unaligned(dst.data(), (int64_t)dst.size());
		Point got = G.hash_to_point((const char *)msg.data(), (int64_t)msg.size(),
		                            (const char *)dst.data(), (int64_t)dst.size());
		ok = ok && ERR_peek_error() == sentinel && ERR_peek_last_error() == sentinel;
		Point want = hash_to_point_two_roots(G, msg, dst, ctx, second);
		ok = ok && got == want && enc(got) == enc(want);
	}
	ok = ok && second > kMessages / 2 && second < 3 * kMessages / 2;
	ERR_clear_error();
	BN_CTX_free(ctx);
	return ok;
}

int main() {
	bool ok = true;
	ECGroup G;
	ECGroup G256(NID_X9_62_prime256v1);
	bool default_is_p384 = G.curve_nid() == NID_secp384r1 &&
	                       G.get_generator().size() == 97 &&
	                       G256.get_generator().size() == 65;
	cout << "default curve is P-384, P-256 selectable: " << default_is_p384 << endl;
	ok = ok && default_is_p384;
	bool unsupported_curve_rejected = dies([] {
		ECGroup unsupported(NID_secp224r1);
	});
	cout << "unsupported EC curve rejected: " << unsupported_curve_rejected << endl;
	ok = ok && unsupported_curve_rejected;
	const Scalar &order = G.order();
	const BIGNUM *order_handle = order.n();
	ok = ok && order_handle != nullptr;

	Scalar ia = G.rand_scalar();
	Scalar ib = G.rand_scalar();
	Scalar ic = G.rand_scalar();
	Scalar id = G.rand_scalar();
	Point a;
	Point b;
	a = G.mul_gen(ia);//g^a
	b = G.mul_gen(ib);//g^a
	ic = ia.add_mod(ib, G.order(), G.bn_ctx());
	Point c = G.mul_gen(ic);//g^{a+b}
	Point d = a.add(b);
	int res = (d == c);
	cout << res<<endl;
	ok = ok && res;


	c = a.mul(ib);//c=a^ib = g^ab
	d = b.mul(ia);//c=a^ib = g^ab
	
	res = (d == c);
	cout << res<<endl;
	ok = ok && res;

	int size = a.size();
	std::vector<unsigned char> tmp(size);
	a.to_bin(tmp.data(), size);
	b.from_bin(&G, tmp.data(), size);

	res = (a==b);
	cout << res<<endl;
	ok = ok && res;

	// Exercise the nonzero/range contract of this build's generator: OpenSSL's
	// private generator, or the deterministic path in a deterministic-mode build.
	for (int i = 0; i < 64; ++i) {
		Scalar s = G.rand_scalar();
		ok = ok && !BN_is_zero(s.n()) && BN_cmp(s.n(), order.n()) < 0;
	}

	// Peer-controlled point lengths must be rejected in Release too. This
	// exercises IOChannel::recv_pt without opening sockets.
	{
		uint32_t bad_len = MAX_POINT_BYTES + 1;
		std::vector<unsigned char> wire(sizeof(bad_len));
		std::memcpy(wire.data(), &bad_len, sizeof(bad_len));
		MemoryIO io(std::move(wire));
		Point p;
		bool rejected = dies([&] { io.recv_pt(&G, &p); });
		cout << "recv_pt oversized length rejected: " << rejected << endl;
		ok = ok && rejected;
	}

	{
		const unsigned char infinity[] = {0x00};
		const unsigned char malformed[] = {0x05};
		bool infinity_rejected = dies([&] {
			Point p;
			p.from_bin(&G, infinity, sizeof(infinity));
		});
		bool malformed_rejected = dies([&] {
			Point p;
			p.from_bin(&G, malformed, sizeof(malformed));
		});
		cout << "infinity/malformed points rejected: "
		     << (infinity_rejected && malformed_rejected) << endl;
		ok = ok && infinity_rejected && malformed_rejected;
	}

	// Every point has one wire encoding: the uncompressed form to_bin writes.
	// OpenSSL decodes the compressed and hybrid forms of the same point, and
	// from_bin must refuse them, also through recv_pt.
	{
		const std::vector<unsigned char> u = tmp;   // a's canonical encoding
		const unsigned char y_odd = u[size - 1] & 1;
		std::vector<unsigned char> compressed(u.begin(), u.begin() + 1 + (size - 1) / 2);
		compressed[0] = (unsigned char)(0x02 | y_odd);
		std::vector<unsigned char> hybrid = u;
		hybrid[0] = (unsigned char)(0x06 | y_odd);
		std::vector<unsigned char> truncated(u.begin(), u.end() - 1);
		std::vector<unsigned char> trailing = u;
		trailing.push_back(0);
		bool rejected = true;
		for (const auto *enc : {&compressed, &hybrid, &truncated, &trailing})
			rejected = rejected && dies([&] {
				Point p;
				p.from_bin(&G, enc->data(), (int64_t)enc->size());
			});
		uint32_t len = (uint32_t)compressed.size();
		std::vector<unsigned char> wire(sizeof(len));
		std::memcpy(wire.data(), &len, sizeof(len));
		wire.insert(wire.end(), compressed.begin(), compressed.end());
		MemoryIO io(std::move(wire));
		Point p;
		rejected = rejected && dies([&] { io.recv_pt(&G, &p); });
		cout << "non-canonical point encodings rejected: " << rejected << endl;
		ok = ok && rejected;
	}

	// Signed public point counts must fail before pointer arithmetic or
	// conversion to an unsigned library size.
	{
		MemoryIO io(std::vector<unsigned char>{});
		bool rejected =
			dies([&] { io.send_pt(nullptr, -1); }) &&
			dies([&] { io.recv_pt(&G, nullptr, -1); });
		cout << "IO negative point counts rejected: " << rejected << endl;
		ok = ok && rejected;
	}

	// hash_to_point against the RFC 9380 vectors of each curve's suite:
	// §J.1.1 P256_XMD:SHA-256_SSWU_RO_ and §J.2.1 P384_XMD:SHA-384_SSWU_RO_
	// (DST = "QUUX-V01-CS02-with-<suite>").
	struct H2C_Vec { const char *msg; const char *x_hex; const char *y_hex; };
	const H2C_Vec vecs256[] = {
		{"",                 "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
		                         "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415"},
		{"abc",              "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
		                         "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e"},
		{"abcdef0123456789", "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
		                         "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3"},
	};
	const H2C_Vec vecs384[] = {
		{"",
		 "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
		 "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a"},
		{"abc",
		 "e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
		 "01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6"},
		{"abcdef0123456789",
		 "bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
		 "57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c"},
	};
	static constexpr const char kRFC9380DST256[] =
		"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
	static constexpr const char kRFC9380DST[] =
		"QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
	bool empty_dst_rejected = dies([&] {
		G.hash_to_point("abc", 3, "", 0);
	});
	string long_dst(256, 'd');
	bool long_dst_rejected = dies([&] {
		G.hash_to_point("abc", 3, long_dst.data(), long_dst.size());
	});
	cout << "invalid H2C DST lengths rejected: "
	     << (empty_dst_rejected && long_dst_rejected) << endl;
	ok = ok && empty_dst_rejected && long_dst_rejected;

	struct H2C_Case { ECGroup *g; const H2C_Vec *v; size_t n; const char *dst; size_t field; };
	const H2C_Case cases[] = {
		{&G, vecs384, 3, kRFC9380DST, 48},
		{&G256, vecs256, 3, kRFC9380DST256, 32},
	};
	ERR_clear_error();
	for (const auto &c : cases) for (size_t i = 0; i < c.n; ++i) {
		const H2C_Vec &v = c.v[i];
		Point P = c.g->hash_to_point(v.msg, strlen(v.msg), c.dst, strlen(c.dst));
		bool queue_clean = ERR_peek_error() == 0;
		BIGNUM *xb = BN_new(), *yb = BN_new();
		expecting(xb && yb, "ECC test: BN_new");
		expecting(EC_POINT_get_affine_coordinates(
		              c.g->ec_group(), P.point(), xb, yb, c.g->bn_ctx()) == 1,
		          "ECC test: EC_POINT_get_affine_coordinates");
		bool match = hex_padded(xb, c.field) == v.x_hex && hex_padded(yb, c.field) == v.y_hex;
		cout << "h2c P-" << 8 * c.field << " \"" << v.msg << "\" coordinates/error queue: "
		     << (match && queue_clean) << endl;
		ok = ok && match && queue_clean;
		BN_free(xb); BN_free(yb);
	}

	// A successful hash-to-curve must not consume or obscure errors owned by
	// its caller, even when an expected nonsquare occurs internally.
	ERR_clear_error();
	ERR_raise(ERR_LIB_USER, 0x345);
	const unsigned long sentinel = ERR_peek_last_error();
	expecting(sentinel != 0, "ECC test: install OpenSSL error sentinel");
	G.hash_to_point("preserve-error-queue", 20,
	                kRFC9380DST, sizeof(kRFC9380DST) - 1);
	bool sentinel_preserved = ERR_peek_error() == sentinel &&
	                          ERR_peek_last_error() == sentinel;
	cout << "h2c preserves caller OpenSSL errors: " << sentinel_preserved << endl;
	ok = ok && sentinel_preserved;
	ERR_clear_error();

	bool h2c_two_roots = check_h2c_two_roots(G) && check_h2c_two_roots(G256);
	cout << "h2c == two-root SSWU oracle on random messages: " << h2c_two_roots << endl;
	ok = ok && h2c_two_roots;


	return ok ? 0 : 1;
}
