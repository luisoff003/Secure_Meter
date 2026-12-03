#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Compact SHA-256 / HMAC-SHA256 (FIPS 180-4, RFC 2104). Phase 2 moves
 * signing to TF-M's crypto service (PSA Crypto, ECDSA P-256). */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    uint32_t used;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const void *msg, size_t msg_len, uint8_t out[32]);

/* Zeroing that the compiler is not allowed to optimise away. */
void secure_wipe(void *p, size_t n);

/* RFC 4231 test case 2; 0 on success. */
int crypto_selftest(void);

#endif
