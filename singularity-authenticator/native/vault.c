#define _GNU_SOURCE

#include <gcrypt.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

#include "vault.h"

#define VAULT_KEY 32
#define VAULT_TAG 16

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int ready;

static void
prepare(void)
{
    if (!gcry_check_version("1.6.0"))
        return;
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
    ready = 1;
}

static int
is_ready(void)
{
    pthread_once(&once, prepare);
    return ready;
}

int32_t
vault_scrypt(const uint8_t *password, uint64_t password_length, const uint8_t *salt, uint64_t salt_length, uint64_t n,
             int32_t r, int32_t p, uint8_t *key, uint64_t key_length)
{
    static const uint8_t empty = 0;
    if (!is_ready() || r != 8 || p < 1 || n < 2 || (n & (n - 1)) != 0 || n > INT32_MAX)
        return 0;
    return gcry_kdf_derive(password_length ? password : &empty, password_length, GCRY_KDF_SCRYPT, (int) n,
                           salt_length ? salt : &empty, salt_length, (unsigned long) p, key_length, key) == 0;
}

static gcry_cipher_hd_t
cipher_of(const uint8_t *key, uint64_t key_length, const uint8_t *nonce, uint64_t nonce_length)
{
    gcry_cipher_hd_t handle = NULL;
    if (!is_ready() || key_length != VAULT_KEY || nonce_length == 0)
        return NULL;
    if (gcry_cipher_open(&handle, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0) != 0)
        return NULL;
    if (gcry_cipher_setkey(handle, key, key_length) != 0 || gcry_cipher_setiv(handle, nonce, nonce_length) != 0) {
        gcry_cipher_close(handle);
        return NULL;
    }
    return handle;
}

int32_t
vault_seal(const uint8_t *key, uint64_t key_length, const uint8_t *nonce, uint64_t nonce_length, const uint8_t *plain,
           uint8_t *cipher, uint64_t length, uint8_t *tag, uint64_t tag_length)
{
    if (tag_length != VAULT_TAG)
        return 0;
    gcry_cipher_hd_t handle = cipher_of(key, key_length, nonce, nonce_length);
    if (!handle)
        return 0;
    gcry_cipher_final(handle);
    int32_t sealed = gcry_cipher_encrypt(handle, cipher, length, plain, length) == 0 &&
                     gcry_cipher_gettag(handle, tag, tag_length) == 0;
    gcry_cipher_close(handle);
    return sealed;
}

int32_t
vault_open(const uint8_t *key, uint64_t key_length, const uint8_t *nonce, uint64_t nonce_length, const uint8_t *cipher,
           uint8_t *plain, uint64_t length, const uint8_t *tag, uint64_t tag_length)
{
    if (tag_length != VAULT_TAG)
        return 0;
    gcry_cipher_hd_t handle = cipher_of(key, key_length, nonce, nonce_length);
    if (!handle)
        return 0;
    gcry_cipher_final(handle);
    int32_t opened = gcry_cipher_decrypt(handle, plain, length, cipher, length) == 0 &&
                     gcry_cipher_checktag(handle, tag, tag_length) == 0;
    gcry_cipher_close(handle);
    if (!opened)
        vault_wipe(plain, length);
    return opened;
}

int32_t
vault_random(uint8_t *buffer, uint64_t length)
{
    if (!is_ready())
        return 0;
    gcry_randomize(buffer, length, GCRY_STRONG_RANDOM);
    return 1;
}

void
vault_wipe(uint8_t *data, uint64_t length)
{
    volatile uint8_t *at = data;
    while (length--)
        *at++ = 0;
}
