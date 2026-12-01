#include "emp-tool/emp-tool.h"
#include <iostream>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace std;
using namespace emp;

// Rejection paths are fatal: error() calls exit(1). Run f in a child and
// return its exit code, or -1 if it did not exit normally (a crash).
template <class F>
static int exit_code(F f) {
	pid_t pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) dup2(devnull, 2);
		f();
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main() {
	Group G;
	BigInt ia, ib, ic, id;
	G.get_rand_bn(ia);
	G.get_rand_bn(ib);
	G.get_rand_bn(ic);
	G.get_rand_bn(id);
	Point * a = new Point();
	Point b;
	*a = G.mul_gen(ia);//g^a
	b = G.mul_gen(ib);//g^a
	ic = ia.add_mod(ib, G.order, G.bn_ctx);
	Point c = G.mul_gen(ic);//g^{a+b}
	Point d = a->add(b);
	int res = (d == c);
	cout << res<<endl;


	c = a->mul(ib);//c=a^ib = g^ab
	d = b.mul(ia);//c=a^ib = g^ab
	
	res = (d == c);
	cout << res<<endl;

	int size = a->size();
	unsigned char * tmp = new unsigned char[size];
	a->to_bin(tmp, size);
	b.from_bin(&G, tmp, size);

	res = (*a==b);
	cout << res<<endl;

	// Every point has one wire encoding, the uncompressed form to_bin writes.
	// OpenSSL also decodes the compressed and hybrid forms of the same point;
	// from_bin must refuse them.
	std::vector<unsigned char> u(tmp, tmp + size);
	unsigned char y_odd = u[size - 1] & 1;
	std::vector<unsigned char> compressed(u.begin(), u.begin() + 1 + (size - 1) / 2);
	compressed[0] = (unsigned char)(0x02 | y_odd);
	std::vector<unsigned char> hybrid = u;
	hybrid[0] = (unsigned char)(0x06 | y_odd);
	std::vector<unsigned char> truncated(u.begin(), u.end() - 1);
	std::vector<unsigned char> trailing = u;
	trailing.push_back(0);
	std::vector<unsigned char> * bad[] = {&compressed, &hybrid, &truncated, &trailing};
	bool rejected = exit_code([&] { Point p; p.from_bin(&G, u.data(), u.size()); }) == 0;
	for (auto enc : bad)
		rejected = rejected && exit_code([&] { Point p; p.from_bin(&G, enc->data(), enc->size()); }) == 1;
	cout << "non-canonical point encodings rejected: " << rejected << endl;
	if (!rejected) return 1;

	return 0;
}
