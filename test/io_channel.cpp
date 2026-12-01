#include "emp-tool/emp-tool.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <iostream>
#include <thread>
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
template <class F> static bool dies(F f) { return exit_code(f) == 1; }
template <class F> static bool survives(F f) { return exit_code(f) == 0; }

// Records the size of every transport call.
class CallLogIO : public IOChannel<CallLogIO> { public:
	vector<size_t> sends, recvs;
	vector<char> wire;
	size_t read_pos = 0;
	void send_data_internal(const void * data, size_t len) {
		sends.push_back(len);
		wire.insert(wire.end(), (const char *)data, (const char *)data + len);
	}
	void recv_data_internal(void * data, size_t len) {
		recvs.push_back(len);
		if (len > 0) memcpy(data, wire.data() + read_pos, len);
		read_pos += len;
	}
};

// A channel that switches direction on each call (HighSpeedNetIO flushes
// when a recv follows a send and the other way round) stays in step only if
// recv_bool calls the transport whenever send_bool does, length 0 included.
static bool bool_calls_match() {
	alignas(8) bool b[24] = {};
	for (int off = 0; off < 8; ++off)
		for (int len = 0; len + off <= 24; ++len) {
			CallLogIO io;
			io.send_bool(b + off, len);
			io.recv_bool(b + off, len);
			if (io.sends.empty() != io.recvs.empty()) return false;
		}
	return true;
}

// recv_bool decodes what send_bool encodes for every length and buffer
// offset: short arrays, an unaligned head, packed bytes, and a tail. The
// encoding depends on the buffer's alignment, so both sides use the same one.
static bool bool_round_trip() {
	PRG prg(&zero_block);
	alignas(8) bool sent[48], got[48];
	unsigned char rnd[48];
	for (int off = 0; off < 8; ++off)
		for (int len = 0; len + off <= 48; ++len) {
			prg.random_data(rnd, sizeof(rnd));
			for (int i = 0; i < 48; ++i) sent[i] = rnd[i] & 1;
			MemIO io;
			io.send_bool(sent + off, len);
			io.recv_bool(got + off, len);
			for (int i = 0; i < len; ++i)
				if (got[off + i] != sent[off + i]) return false;
		}
	return true;
}

// recv_bool reads the short, head and tail bools one byte each; a byte other
// than 0 or 1 from the peer must abort, not land in a bool.
static bool bool_bytes_checked() {
	bool ok = true;
	alignas(8) bool out[16];
	// short: fewer than 8 bools, all sent as bytes
	ok = ok && survives([&] { MemIO io; unsigned char w[3] = {0, 1, 1}; io.send_data(w, 3); io.recv_bool(out, 3); });
	ok = ok && dies([&] { MemIO io; unsigned char w[3] = {0, 1, 2}; io.send_data(w, 3); io.recv_bool(out, 3); });
	// head: buffer at offset 1, 7 byte-bools then one packed byte
	ok = ok && survives([&] { MemIO io; unsigned char w[8] = {1, 0, 1, 0, 1, 0, 1, 0xff}; io.send_data(w, 8); io.recv_bool(out + 1, 15); });
	ok = ok && dies([&] { MemIO io; unsigned char w[8] = {1, 0, 1, 0xff, 1, 0, 1, 0xff}; io.send_data(w, 8); io.recv_bool(out + 1, 15); });
	// tail: aligned buffer, one packed byte then one byte-bool
	ok = ok && survives([&] { MemIO io; unsigned char w[2] = {0xff, 1}; io.send_data(w, 2); io.recv_bool(out, 9); });
	ok = ok && dies([&] { MemIO io; unsigned char w[2] = {0xff, 0x80}; io.send_data(w, 2); io.recv_bool(out, 9); });
	return ok;
}

// HighSpeedNetIO's sender pads each flush to a whole number of
// NETWORK_BUFFER_SIZE2 chunks. Messages larger than its buffer leave the
// stream unaligned before the padding; the receiver must still read every
// message intact, and the padding it discards (the rest of its current
// chunk at a flush) must be zeros, not sender memory. Each pair of
// sub-channels runs over a socketpair.
static bool highspeed_padding() {
	const int N = NETWORK_BUFFER_SIZE2;
	// message sizes; 0 marks a flush on both sides
	const int script[] = {N + 1, N, 0, 100, 0, 2 * N - 1, 2, 0, N - 1, 3 * N + 7, 5, 0, 1, 0};
	const int steps = sizeof(script) / sizeof(script[0]);
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;
	vector<vector<char> > msgs(steps);
	PRG prg(&zero_block);
	for (int s = 0; s < steps; ++s) {
		msgs[s].resize(script[s]);
		if (script[s] > 0) prg.random_data(msgs[s].data(), script[s]);
	}
	bool recv_ok = true;
	std::thread receiver([&] {
		RecverSubChannel r(sv[1]);
		for (int s = 0; s < steps; ++s) {
			if (script[s] == 0) {
				for (int i = r.ptr; i < N; ++i)
					if (r.buf[i] != 0) recv_ok = false;
				r.flush();
				continue;
			}
			vector<char> buf(script[s]);
			r.recv_data(buf.data(), script[s]);
			if (buf != msgs[s]) recv_ok = false;
		}
	});
	{
		SenderSubChannel w(sv[0]);
		for (int s = 0; s < steps; ++s) {
			if (script[s] == 0) w.flush();
			else w.send_data(msgs[s].data(), script[s]);
		}
	}
	receiver.join();
	return recv_ok;
}

int main() {
	bool ok = true;
	bool r;
	r = bool_round_trip();     cout << "recv_bool round trip:              " << r << endl; ok = ok && r;
	r = bool_bytes_checked();  cout << "recv_bool rejects bytes not 0/1:   " << r << endl; ok = ok && r;
	r = bool_calls_match();    cout << "recv_bool calls match send_bool:   " << r << endl; ok = ok && r;
	r = highspeed_padding();   cout << "HighSpeedNetIO padding keeps sync: " << r << endl; ok = ok && r;
	return ok ? 0 : 1;
}
