// Run-time misuse of the crypto API, one case per argv[1]. Each case must stop
// the process with its message; test/CMakeLists.txt runs every case and matches
// the message. Reaching the end of main means the misuse went through.
#include "emp-tool/runtime/crypto/mitccrh.h"

#include <cstdio>
#include <cstdlib>

using namespace emp;

int main(int argc, char **argv) {
	const int c = argc > 1 ? std::atoi(argv[1]) : 0;
	block x[8] = {}, h0[8], h1[8];
	if (c == 1) {   // without Delta, the pair would be x and x ^ 0
		MITCCRH<> hash;
		hash.setS(makeBlock(1, 2));
		hash.hash_pair<2>(h0, h1, x);
	} else if (c == 2) {
		MITCCRH<> hash;
		(void)hash.delta();
	} else if (c == 3) {
		MITCCRHBulk<8> hash;
		hash.setS(makeBlock(1, 2));
		hash.hash_pair<8>(h0, h1, x);
	} else if (c == 4) {
		MITCCRHBulk<8> hash;
		(void)hash.delta();
	} else if (c == 5) {   // without setS, every instance would hash under one key
		MITCCRH<> hash;
		hash.hash<8, 1>(x);
	} else if (c == 6) {
		MITCCRHBulk<8> hash;
		hash.hash<8, 1>(x);
	} else if (c == 7) {
		MITCCRH<> hash;
		hash.set_delta(makeBlock(3, 4));
		hash.hash_pair<2>(h0, h1, x);
	}
	std::printf("case %d: the misuse was not stopped\n", c);
	return 0;
}
