# x86-aesni-gcm-silicon-cipher
Zero-dependency x86_64 C authenticated encryption engine utilizing raw Intel/AMD AES-NI silicon intrinsics (_mm_aesenc_si128) and carry-less Galois Field GF(2^128) multiplication (_mm_clmulepi64_si128) for hardware-accelerated AEAD.
