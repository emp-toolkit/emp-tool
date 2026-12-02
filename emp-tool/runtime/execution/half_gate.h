#ifndef EMP_HALF_GATE_H__
#define EMP_HALF_GATE_H__

#include "emp-tool/runtime/core/utils.h"
#include "emp-tool/runtime/crypto/mitccrh.h"

namespace emp {

// Half-gate garbling [Zahur-Rosulek-Evans 2014, eprint 2014/756]: the per-AND
// garble / evaluate primitives over block labels and a shared MITCCRH. XOR and
// NOT are free (label XOR with delta), handled by the caller; only AND needs a
// ciphertext pair (`table`). Generic over the hash instance (MITCCRH or
// MITCCRHBulk, or any type with their hash_pair, delta and hash_cir) so the
// protocol picks ReuseShift / Ahead. Each call takes the next two gids, one
// per half. Both parties use the same public start_point S, chosen
// independently of the garbler's secret delta, and keep the gid stream in
// lockstep. ReuseShift must also match — together these determine the hash
// keys and transcript. Ahead only sets how many bucket keys are scheduled at
// once; the outputs are Ahead-invariant, so it is a per-machine scheduling
// choice.

// The garbler's hash holds its delta (set_delta). The garbler passes each
// input's 0-label; hash_pair hashes it and its 1-label, the 0-label ^ delta,
// under the half's gid.
template <class MITC>
inline block halfgates_garble(block LA0, block LB0, block* table, MITC* mitccrh) {
	bool pa = getLSB(LA0);
	bool pb = getLSB(LB0);
	block in[2] = {LA0, LB0};
	block H0[2], H1[2];
	mitccrh->template hash_pair<2>(H0, H1, in);
	const block delta = mitccrh->delta();
	block HLA0 = H0[0], HA1 = H1[0], HLB0 = H0[1], HB1 = H1[1];

	table[0] = HLA0 ^ HA1 ^ (select_mask[pb] & delta);
	block W0 = HLA0 ^ (select_mask[pa] & table[0]);
	block tmp = HLB0 ^ HB1;
	table[1] = tmp ^ LA0;
	W0 ^= HLB0 ^ (select_mask[pb] & tmp);
	return W0;
}

template <class MITC>
inline block halfgates_eval(block A, block B, const block* table,
                            MITC* mitccrh) {
	int sa = getLSB(A);
	int sb = getLSB(B);
	block in[2] = {A, B};
	block H[2];
	mitccrh->template hash_cir<2, 1>(H, in);
	block W = H[0] ^ H[1];
	W ^= (select_mask[sa] & table[0]);
	W ^= (select_mask[sb] & table[1]);
	W ^= (select_mask[sb] & A);
	return W;
}

}  // namespace emp
#endif
