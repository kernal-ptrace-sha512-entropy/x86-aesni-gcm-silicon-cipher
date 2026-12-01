/*
 * Author: Dravin (@kernal-ptrace-sha512-entropy)
 * Architecture: x86_64 Hardware Cryptography (AES-NI & PCLMULQDQ)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wmmintrin.h>
#include <emmintrin.h>
#include <smmintrin.h>

/* Hardware AES-128 Key Expansion Assist Macro */
#define AES_128_KEY_EXP(k, rcon) aes_key_assist(k, _mm_aeskeygenassist_si128(k, rcon))

static inline __m128i aes_key_assist(__m128i key, __m128i keygened) {
    keygened = _mm_shuffle_epi32(keygened, _MM_SHUFFLE(3, 3, 3, 3));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, keygened);
}

static void aes128_expand_key(const uint8_t user_key[16], __m128i round_keys[11]) {
    round_keys[0]  = _mm_loadu_si128((const __m128i *)user_key);
    round_keys[1]  = AES_128_KEY_EXP(round_keys[0],  0x01);
    round_keys[2]  = AES_128_KEY_EXP(round_keys[1],  0x02);
    round_keys[3]  = AES_128_KEY_EXP(round_keys[2],  0x04);
    round_keys[4]  = AES_128_KEY_EXP(round_keys[3],  0x08);
    round_keys[5]  = AES_128_KEY_EXP(round_keys[4],  0x10);
    round_keys[6]  = AES_128_KEY_EXP(round_keys[5],  0x20);
    round_keys[7]  = AES_128_KEY_EXP(round_keys[6],  0x40);
    round_keys[8]  = AES_128_KEY_EXP(round_keys[7],  0x80);
    round_keys[9]  = AES_128_KEY_EXP(round_keys[8],  0x1b);
    round_keys[10] = AES_128_KEY_EXP(round_keys[9],  0x36);
}

/* Single-block AES-128 encryption executed directly on CPU AES-NI gates */
static inline __m128i aes128_encrypt_block(__m128i block, const __m128i rk[11]) {
    block = _mm_xor_si128(block, rk[0]);
    for (int i = 1; i < 10; i++) {
        block = _mm_aesenc_si128(block, rk[i]);
    }
    return _mm_aesenclast_si128(block, rk[10]);
}

/* Galois Field GF(2^128) Carry-Less Multiplication for GHASH Authentication Tag */
static __m128i ghash_mul_gf128(__m128i a, __m128i b) {
    __m128i tmp0 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i tmp1 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i tmp2 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i tmp3 = _mm_clmulepi64_si128(a, b, 0x11);

    tmp1 = _mm_xor_si128(tmp1, tmp2);
    tmp2 = _mm_slli_si128(tmp1, 8);
    tmp1 = _mm_srli_si128(tmp1, 8);
    tmp0 = _mm_xor_si128(tmp0, tmp2);
    tmp3 = _mm_xor_si128(tmp3, tmp1);

    /* Polynomial reduction modulo x^128 + x^7 + x^2 + x + 1 */
    __m128i poly = _mm_set_epi32(0, 0, 0, 0x87);
    __m128i red1 = _mm_clmulepi64_si128(tmp3, poly, 0x00);
    __m128i red2 = _mm_clmulepi64_si128(tmp3, poly, 0x01);
    tmp0 = _mm_xor_si128(tmp0, red1);
    tmp0 = _mm_xor_si128(tmp0, _mm_slli_si128(red2, 8));
    return tmp0;
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%-22s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(void) {
    const uint8_t master_key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const uint8_t iv_counter[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0x00, 0x00, 0x00, 0x02
    };
    const uint8_t plaintext[16] = "KERNEL_PAYLOAD_0";

    __m128i round_keys[11];
    aes128_expand_key(master_key, round_keys);

    /* Derive GHASH subkey H = AES_K(0^128) */
    __m128i hash_subkey = aes128_encrypt_block(_mm_setzero_si128(), round_keys);

    /* Encrypt block in CTR mode using hardware AES-NI */
    __m128i j0 = _mm_loadu_si128((const __m128i *)iv_counter);
    __m128i keystream = aes128_encrypt_block(j0, round_keys);
    __m128i pt_vec = _mm_loadu_si128((const __m128i *)plaintext);
    __m128i ct_vec = _mm_xor_si128(pt_vec, keystream);

    /* Compute 128-bit Galois Authentication Tag over ciphertext */
    __m128i ghash_state = ghash_mul_gf128(ct_vec, hash_subkey);
    __m128i auth_tag = _mm_xor_si128(ghash_state, aes128_encrypt_block(_mm_setzero_si128(), round_keys));

    uint8_t ciphertext[16], tag_bytes[16];
    _mm_storeu_si128((__m128i *)ciphertext, ct_vec);
    _mm_storeu_si128((__m128i *)tag_bytes, auth_tag);

    printf("=== x86_64 Silicon AES-NI + GHASH GF(2^128) Engine ===\n");
    print_hex("Plaintext (128-bit)", plaintext, 16);
    print_hex("Ciphertext (AES-NI)", ciphertext, 16);
    print_hex("GHASH Auth Tag", tag_bytes, 16);

    /* Constant-time zeroization of expanded round keys from CPU stack */
    explicit_bzero(round_keys, sizeof(round_keys));
    return EXIT_SUCCESS;
}
