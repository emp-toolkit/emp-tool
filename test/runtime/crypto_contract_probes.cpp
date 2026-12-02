#include "emp-tool/runtime/crypto/f2k.h"
#include "emp-tool/runtime/crypto/mitccrh.h"
#include "emp-tool/runtime/crypto/rijndael256.h"

using namespace emp;

int main() {
	block blocks[8] = {};
	bool bits[1] = {};
#if CRYPTO_NEG_CASE == 1
	MITCCRH<3, 0> hash;
	(void)hash;
#elif CRYPTO_NEG_CASE == 2
	MITCCRH<> hash;
	hash.hash<0, 1>(blocks);
#elif CRYPTO_NEG_CASE == 3
	MITCCRH<> hash;
	hash.hash<1, 0>(blocks);
#elif CRYPTO_NEG_CASE == 4
	vector_inn_prdt_sum_no_red<-1>(blocks, blocks, blocks);
#elif CRYPTO_NEG_CASE == 5
	vector_inn_prdt_sum_red<-1>(blocks, blocks, blocks);
#elif CRYPTO_NEG_CASE == 6
	vector_inn_prdt_sum_red<-1>(blocks, blocks, bits);
#elif CRYPTO_NEG_CASE == 7
	vector_self_xor<-1>(blocks, blocks);
#elif CRYPTO_NEG_CASE == 8
	uni_hash_coeff_gen<0>(blocks, zero_block);
#elif CRYPTO_NEG_CASE == 9
	MITCCRH<3, -1> hash;
	(void)hash;
#elif CRYPTO_NEG_CASE == 10
	MITCCRH<> hash;
	hash.hash<-1, 1>(blocks);
#elif CRYPTO_NEG_CASE == 11
	MITCCRH<> hash;
	hash.hash<1, -1>(blocks);
#elif CRYPTO_NEG_CASE == 12
	uni_hash_coeff_gen<-1>(blocks, zero_block);
#elif CRYPTO_NEG_CASE == 13
	vector_inn_prdt_sum_red_x4<-1>(blocks, blocks, blocks);
#elif CRYPTO_NEG_CASE == 14
	MITCCRH<> hash;   // 16 lanes do not fit one 8-gid bucket
	block wide[16] = {};
	hash.hash<16, 1>(wide);
#elif CRYPTO_NEG_CASE == 15
	MITCCRHBulk<0> hash;
	(void)hash;
#elif CRYPTO_NEG_CASE == 16
	MITCCRHBulk<8> hash;
	hash.hash<3, 1>(blocks);
#elif CRYPTO_NEG_CASE == 17
	R256_KEY rk = {};
	R256_ecb_encrypt_blks<-1>(blocks, &rk);
#elif CRYPTO_NEG_CASE == 18
	R256_DEC_KEY dk = {};
	R256_ecb_decrypt_blks<-1>(blocks, &dk);
#elif CRYPTO_NEG_CASE == 19
	MITCCRH<4> hash;   // 16 gids per bucket: more than the 8 slot maps
	(void)hash;
#elif CRYPTO_NEG_CASE == 20
	MITCCRHBulk<8, 4> hash;
	(void)hash;
#elif CRYPTO_NEG_CASE == 21
	MITCCRH<> hash;   // 16 pairs do not fit one 8-gid bucket
	block x[16] = {}, h0[16], h1[16];
	hash.hash_pair<16>(h0, h1, x);
#elif CRYPTO_NEG_CASE == 22
	MITCCRHBulk<8> hash;
	block h0[3], h1[3];
	hash.hash_pair<3>(h0, h1, blocks);
#endif
	return 0;
}
