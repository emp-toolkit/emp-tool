#include "emp-tool/emp-tool.h"
#include <iostream>
#include <vector>
using namespace std;
using namespace emp;

// put() hashes its inputs in the order they were put, whatever their sizes:
// short inputs are buffered, and one of HASH_BUFFER_SIZE bytes or more goes
// straight to the hash, after the buffered ones.
static bool put_keeps_order() {
	const int sizes[][3] = {{100, HASH_BUFFER_SIZE, 0}, {100, HASH_BUFFER_SIZE + 1, 7},
	                        {HASH_BUFFER_SIZE - 1, HASH_BUFFER_SIZE, 1}, {1, 2, 3 * HASH_BUFFER_SIZE},
	                        {HASH_BUFFER_SIZE / 2, HASH_BUFFER_SIZE / 2, HASH_BUFFER_SIZE}};
	PRG prg(&zero_block);
	for (const auto &s : sizes) {
		std::vector<char> all(s[0] + s[1] + s[2]);
		prg.random_data(all.data(), all.size());
		char inc[Hash::DIGEST_SIZE], once[Hash::DIGEST_SIZE];
		Hash h;
		h.put(all.data(), s[0]);
		h.put(all.data() + s[0], s[1]);
		h.put(all.data() + s[0] + s[1], s[2]);
		h.digest(inc);
		Hash::hash_once(once, all.data(), all.size());
		if (memcmp(inc, once, sizeof(inc)) != 0) return false;
	}
	return true;
}

int main() {
	bool order_ok = put_keeps_order();
	cout << "put keeps input order: " << order_ok << endl;
	if (!order_ok) return 1;

	Hash hash;

	char * data = new char[1024*1024];
	hash.put(data, 1024*1024);
	char dig[Hash::DIGEST_SIZE];
	hash.digest(dig);
	delete[] data;	

	PRG prg;
	for (long long length = 2; length <= 8192; length*=2) {
		long long times = 1024*1024*32/length;
		block * data = new block[length];
		prg.random_block(data, length);
		auto start = clock_start();
		for (int i = 0; i < times; ++i) {
			hash.put(data, length*sizeof(block));
			hash.digest(dig);
		}
		double interval = time_from(start);
		delete[] data;
		cout << "Hash speed with block size "<<length<<" :\t"<<(length*times*128)/(interval+0.0)*1e6*1e-9<<" Gbps\n";
	}
	return 0;
}
