#ifndef SINGULARITY_AUTHENTICATOR_VAULT_H
#define SINGULARITY_AUTHENTICATOR_VAULT_H

#include <stdint.h>

int32_t vault_scrypt(const uint8_t *password, uint64_t password_length, const uint8_t *salt, uint64_t salt_length,
                     uint64_t n, int32_t r, int32_t p, uint8_t *key, uint64_t key_length);
int32_t vault_seal(const uint8_t *key, uint64_t key_length, const uint8_t *nonce, uint64_t nonce_length,
                   const uint8_t *plain, uint8_t *cipher, uint64_t length, uint8_t *tag, uint64_t tag_length);
int32_t vault_open(const uint8_t *key, uint64_t key_length, const uint8_t *nonce, uint64_t nonce_length,
                   const uint8_t *cipher, uint8_t *plain, uint64_t length, const uint8_t *tag, uint64_t tag_length);
int32_t vault_random(uint8_t *buffer, uint64_t length);
void vault_wipe(uint8_t *data, uint64_t length);

#endif
