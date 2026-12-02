// crypto/mitccrh.h — Multi-Instance Tweakable CCRH (Guo–Katz–Wang–Weng–Yu,
// eprint 2019/1168). A bucketed-key Davies-Meyer AES hash used by half-gates
// garbling and OT extension. Throughput benchmark.
//
// What's in mitccrh.h:
//   MITCCRH<ReuseShift, Ahead>               a stream of single-use tweaks; start_point(),
//                                            next_gid()
//   setS(s)                                  install S, restart the gid stream at 0
//   hash<K, H>(blks)                         take the next bit_ceil(K)-aligned run of K
//                                            gids, hash K*H blocks under its bucket key:
//                                              y ^ AES_{S ^ (gid>>RS)}(y), y = c_j(x),
//                                            c_j the map of the gid's slot j = gid mod 2^RS
//   hash_cir<K, H>(blks)                     the same function
//   set_delta(delta), hash_pair<K>(h0, h1, x)  x and x ^ Delta under one gid per lane:
//                                            h0[k] = H(x[k]), h1[k] = H(x[k] ^ Delta)
//   MITCCRHBulk<BatchSize, ReuseShift>       the general form: start_point(), next_gid(),
//                                            renew_ks(gid), runs that span buckets

#include "emp-tool/emp-tool.h"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace emp;
using namespace std;
using clk = chrono::high_resolution_clock;

// ---------- throughput bench ----------

template <typename Fn>
static double run_for(double seconds, Fn &&fn, void *clob) {
	for (int i = 0; i < 32; ++i) {
		fn();
		asm volatile("" : "+m"(*(char *)clob) : : "memory");
	}
	int64_t iters = 64;
	while (true) {
		auto a = clk::now();
		for (int64_t i = 0; i < iters; ++i) {
			fn();
			asm volatile("" : "+m"(*(char *)clob) : : "memory");
		}
		double el = chrono::duration<double>(clk::now() - a).count();
		if (el >= seconds) return double(iters) / el;
		iters *= 2;
	}
}

static void print_vec(const string &lbl, double calls, int blocks_per_call) {
	double GiBps = calls * (double)blocks_per_call * 16.0 / (1024.0 * 1024.0 * 1024.0);
	double cy_per_blk = 3e9 / (calls * blocks_per_call);
	cout << "  " << left << setw(36) << lbl
	     << fixed << setprecision(2)
	     << right << setw(8) << GiBps << " GiB/s "
	     << setw(7) << cy_per_blk << " cy/blk @3GHz\n";
}

template <class Hash, int K, int H>
static double bench_hash(double sec) {
	Hash mit;
	mit.setS(makeBlock(1, 2));
	block buf[K * H];
	PRG().random_block(buf, K * H);
	return run_for(sec, [&]() { mit.template hash<K, H>(buf); }, &buf[0]);
}

template <class Hash, int K, int H>
static double bench_hash_cir(double sec) {
	Hash mit;
	mit.setS(makeBlock(1, 2));
	block buf[K * H];
	PRG().random_block(buf, K * H);
	return run_for(sec, [&]() { mit.template hash_cir<K, H>(buf); }, &buf[0]);
}

template <class Hash, int K, int H>
static double bench_hash_cir_out_of_place(double sec) {
	Hash mit;
	mit.setS(makeBlock(1, 2));
	block in[K * H], out[K * H];
	PRG().random_block(in, K * H);
	return run_for(sec, [&]() { mit.template hash_cir<K, H>(out, in); }, &out[0]);
}

// MITCCRHBulk only: start the stream at `gid` (gid = 1 leaves every batch
// unaligned, so each spans two buckets).
template <int K, int H>
static double bench_bulk_hash_cir_at(double sec, uint64_t gid) {
	MITCCRHBulk<8> mit;
	mit.setS(makeBlock(1, 2));
	mit.renew_ks(gid);
	block buf[K * H];
	PRG().random_block(buf, K * H);
	return run_for(sec, [&]() { mit.template hash_cir<K, H>(buf); }, &buf[0]);
}

// The rows above hash one buffer in place, so each call's input is the
// previous call's output. A half-gate caller instead writes each call's input
// block by block from labels it has just read; these rows do the same, drawing
// every block from a different slot of a table that stays in cache.
template <class Hash, int K, int H, bool Cir>
static double bench_gathered(double sec) {
	constexpr int N = K * H;
	constexpr uint64_t kLabels = 1 << 12;
	vector<block> labels(kLabels);
	PRG().random_block(labels.data(), (int64_t)kLabels);
	Hash mit;
	mit.setS(makeBlock(1, 2));
	block buf[N], sink = zero_block;
	uint64_t call = 0;
	return run_for(sec, [&]() {
		for (int i = 0; i < N; ++i)
			buf[i] = labels[(call * N + (uint64_t)i * 1031) & (kLabels - 1)];
		++call;
		if constexpr (Cir) mit.template hash_cir<K, H>(buf);
		else mit.template hash<K, H>(buf);
		for (int i = 0; i < N; ++i) sink = sink ^ buf[i];
	}, &sink);
}

// The pairs a garbler or an OT sender hashes, x and x ^ Delta, through hash_pair:
// K blocks written before each call, as in the gathered rows, and 2K hashes out.
template <class Hash, int K>
static double bench_pair_gathered(double sec) {
	constexpr uint64_t kLabels = 1 << 12;
	vector<block> labels(kLabels);
	PRG().random_block(labels.data(), (int64_t)kLabels);
	Hash mit;
	mit.setS(makeBlock(1, 2));
	mit.set_delta(labels[0] | makeBlock(0, 1));
	block x[K], h0[K], h1[K], sink = zero_block;
	uint64_t call = 0;
	return run_for(sec, [&]() {
		for (int i = 0; i < K; ++i)
			x[i] = labels[(call * K + (uint64_t)i * 1031) & (kLabels - 1)];
		++call;
		mit.template hash_pair<K>(h0, h1, x);
		for (int i = 0; i < K; ++i) sink = sink ^ h0[i] ^ h1[i];
	}, &sink);
}

static void bench(double sec) {
#if EMP_HAS_VAES512
	cout << "AES SIMD tier: VAES-512 (4 blocks/vector)\n\n";
#elif EMP_HAS_VAES256
	cout << "AES SIMD tier: VAES-256 (2 blocks/vector)\n\n";
#elif defined(__aarch64__)
	cout << "AES SIMD tier: ARMv8 Crypto (1 block/vector)\n\n";
#else
	cout << "AES SIMD tier: AES-NI (1 block/vector)\n\n";
#endif
	using Stream = MITCCRH<>;
	using Bulk = MITCCRHBulk<8>;

	cout << "=== hash<K, H>: MITCCRH<> stream | MITCCRHBulk<8>  (ReuseShift=3: one key per 8-gid bucket) ===\n";
	print_vec("stream hash<1,1>", bench_hash<Stream, 1, 1>(sec), 1);
	print_vec("bulk   hash<1,1>", bench_hash<Bulk, 1, 1>(sec), 1);
	print_vec("stream hash<2,1>", bench_hash<Stream, 2, 1>(sec), 2);
	print_vec("bulk   hash<2,1>", bench_hash<Bulk, 2, 1>(sec), 2);
	print_vec("stream hash<2,4>", bench_hash<Stream, 2, 4>(sec), 8);
	print_vec("bulk   hash<2,4>", bench_hash<Bulk, 2, 4>(sec), 8);
	print_vec("stream hash<8,1>", bench_hash<Stream, 8, 1>(sec), 8);
	print_vec("bulk   hash<8,1>", bench_hash<Bulk, 8, 1>(sec), 8);
	print_vec("stream hash<8,2>", bench_hash<Stream, 8, 2>(sec), 16);
	print_vec("bulk   hash<8,2>", bench_hash<Bulk, 8, 2>(sec), 16);
	print_vec("stream hash<8,8>", bench_hash<Stream, 8, 8>(sec), 64);
	print_vec("bulk   hash<8,8>", bench_hash<Bulk, 8, 8>(sec), 64);

	cout << "\n=== hash_cir<K, H>  (the same function as hash) ===\n";
	print_vec("stream hash_cir<2,1>", bench_hash_cir<Stream, 2, 1>(sec), 2);
	print_vec("bulk   hash_cir<2,1>", bench_hash_cir<Bulk, 2, 1>(sec), 2);
	print_vec("stream hash_cir<2,2>", bench_hash_cir<Stream, 2, 2>(sec), 4);
	print_vec("bulk   hash_cir<2,2>", bench_hash_cir<Bulk, 2, 2>(sec), 4);
	print_vec("stream hash_cir<8,2>", bench_hash_cir<Stream, 8, 2>(sec), 16);
	print_vec("bulk   hash_cir<8,2>", bench_hash_cir<Bulk, 8, 2>(sec), 16);
	print_vec("stream hash_cir<2,2> out-of-place", bench_hash_cir_out_of_place<Stream, 2, 2>(sec), 4);
	print_vec("bulk   hash_cir<2,2> out-of-place", bench_hash_cir_out_of_place<Bulk, 2, 2>(sec), 4);

	cout << "\n=== input written block by block before each call ===\n";
	print_vec("stream hash_cir<2,2> gathered", bench_gathered<Stream, 2, 2, true>(sec), 4);
	print_vec("bulk   hash_cir<2,2> gathered", bench_gathered<Bulk, 2, 2, true>(sec), 4);
	print_vec("stream hash_cir<2,1> gathered", bench_gathered<Stream, 2, 1, true>(sec), 2);
	print_vec("bulk   hash_cir<2,1> gathered", bench_gathered<Bulk, 2, 1, true>(sec), 2);
	print_vec("stream hash_cir<8,2> gathered", bench_gathered<Stream, 8, 2, true>(sec), 16);
	print_vec("bulk   hash_cir<8,2> gathered", bench_gathered<Bulk, 8, 2, true>(sec), 16);
	print_vec("stream hash<8,1> gathered", bench_gathered<Stream, 8, 1, false>(sec), 8);
	print_vec("bulk   hash<8,1> gathered", bench_gathered<Bulk, 8, 1, false>(sec), 8);

	cout << "\n=== hash_pair<K>: x and x ^ Delta under one gid, x written before each call ===\n";
	print_vec("stream hash_pair<2> gathered", bench_pair_gathered<Stream, 2>(sec), 4);
	print_vec("bulk   hash_pair<2> gathered", bench_pair_gathered<Bulk, 2>(sec), 4);
	print_vec("stream hash_pair<8> gathered", bench_pair_gathered<Stream, 8>(sec), 16);
	print_vec("bulk   hash_pair<8> gathered", bench_pair_gathered<Bulk, 8>(sec), 16);

	cout << "\n=== MITCCRHBulk<8, 0>  (one key per gid, every gid in slot 0) ===\n";
	print_vec("hash<2,4>  shift0", bench_hash<MITCCRHBulk<8, 0>, 2, 4>(sec), 8);
	print_vec("hash<8,2>  shift0", bench_hash<MITCCRHBulk<8, 0>, 8, 2>(sec), 16);
	print_vec("hash_cir<2,2> shift0", bench_hash_cir<MITCCRHBulk<8, 0>, 2, 2>(sec), 4);

	cout << "\n=== MITCCRHBulk<8> hash_cir<2,2> and gid alignment ===\n";
	print_vec("gid=0", bench_bulk_hash_cir_at<2, 2>(sec, 0), 4);
	print_vec("gid=1 (every batch spans two buckets)", bench_bulk_hash_cir_at<2, 2>(sec, 1), 4);
}

int main(int argc, char **argv) {
	double sec = (argc >= 2) ? atof(argv[1]) : 0.2;
	bench(sec);
	return 0;
}
