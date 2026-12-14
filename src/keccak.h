/* From escrowc (escrow-lang src/keccak.h); the names are changed. */
#ifndef LANG_KECCAK_H
#define LANG_KECCAK_H
#include <stddef.h>
#include <stdint.h>
typedef struct { uint64_t a[25]; unsigned n; } K384;
void k384_update(K384 *, const unsigned char *, size_t);
void k384_finish(K384 *, unsigned char [48]);
/* Keccak-256 as the EVM uses it (pad 0x01, not the SHA3-256 pad 0x06). */
void keccak256(const unsigned char *data, size_t size, unsigned char digest[32]);
/* Pure Keccak with a 104-byte rate. */
void keccak384(const unsigned char *data, size_t size, unsigned char digest[48]);
#endif
