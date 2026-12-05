/*
 * Custom encryption routines for tac_plus-ng
 *
 * Build: cc -std=c99 -Wall -Wextra -O2 tacng_crypt.c -lcrypto -o tacng_crypt
 * Usage: tacng_crypt [ -v ( 1 | 2 | 3 | 4 ) ] ( -e | -d ) [ masterkey [ secret ] ]
 */

#define _DEFAULT_SOURCE
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tacng_crypt.h"

int derive(const char *master, const unsigned char *salt, unsigned char *key, char version)
{
    if (version < TACNG_CRYPT_VERSION_FIRST || version > TACNG_CRYPT_VERSION_LAST)
	return 0;
    version -= '0';
    int iter = 37500 << version;
    return PKCS5_PBKDF2_HMAC(master, strlen(master), salt, 16, iter, EVP_sha256(), 32, key) == 1;
}

// the keys that decrypt_tacng() derived since the last tacng_crypt_forget(), the last used first
#define DERIVED_KEYS 64
static struct derived_key {
    char *master;
    unsigned char salt[16];
    char version;
    unsigned char key[32];
} derived_keys[DERIVED_KEYS];
static int derived_keys_count = 0;

// copies of one value have the same salt: derive their key once, PBKDF2 is slow on purpose
static int derive_cached(const char *master, const unsigned char *salt, unsigned char *key, char version)
{
    struct derived_key d;
    int i = 0;
    while (i < derived_keys_count && (derived_keys[i].version != version || memcmp(derived_keys[i].salt, salt, sizeof d.salt)
				      || strcmp(derived_keys[i].master, master)))
	i++;
    if (i < derived_keys_count)
	d = derived_keys[i];
    else {
	if (!derive(master, salt, key, version))
	    return 0;
	d.master = strdup(master);
	if (!d.master)
	    return 1;
	memcpy(d.salt, salt, sizeof d.salt);
	d.version = version;
	memcpy(d.key, key, sizeof d.key);
	if (i == DERIVED_KEYS) {
	    i--;
	    OPENSSL_cleanse(derived_keys[i].master, strlen(derived_keys[i].master));
	    free(derived_keys[i].master);
	} else
	    derived_keys_count++;
    }
    memmove(derived_keys + 1, derived_keys, i * sizeof d);
    derived_keys[0] = d;
    memcpy(key, d.key, sizeof d.key);
    OPENSSL_cleanse(&d, sizeof d);
    return 1;
}

void tacng_crypt_forget(void)
{
    for (int i = 0; i < derived_keys_count; i++) {
	OPENSSL_cleanse(derived_keys[i].master, strlen(derived_keys[i].master));
	free(derived_keys[i].master);
    }
    OPENSSL_cleanse(derived_keys, sizeof derived_keys);
    derived_keys_count = 0;
}

char *decrypt_tacng(const char *encoded, const char *master)
{
    unsigned char key[32], *buf = NULL;
    char *plain = NULL, *canonical = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int a = 0, b = 0, t = 0, raw = 0, ok = 0;
    size_t n = 0, m = 0, pad = 0;
    if (!*master || strncmp(encoded, TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN))
	goto done;
    char version = encoded[TACNG_CRYPT_VERSION_OFFSET];
    // the version check stops at the NUL of "$tacng$", before the suffix is read
    if (version < TACNG_CRYPT_VERSION_FIRST || version > TACNG_CRYPT_VERSION_LAST || strncmp(encoded + TACNG_CRYPT_SUFFIX_OFFSET, TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN))
	goto done;
    encoded += TACNG_CRYPT_DATA_OFFSET;
    m = strlen(encoded);
    if (!m || m % 4 || m > 4 * ((TACNG_CRYPT_HEADER + TACNG_CRYPT_MAX_SECRET + TACNG_CRYPT_TAG + 2) / 3))
	goto done;
    buf = malloc(m / 4 * 3);
    canonical = malloc(m + 1);
    ctx = EVP_CIPHER_CTX_new();
    if (!buf || !canonical || !ctx)
	goto done;
    raw = EVP_DecodeBlock(buf, (const unsigned char *) encoded, (int) m);
    if (raw < 0)
	goto done;
    if (encoded[m - 1] == '=')
	pad++;
    if (encoded[m - 2] == '=')
	pad++;
    if ((size_t) raw < pad + TACNG_CRYPT_HEADER + TACNG_CRYPT_TAG)
	goto done;
    raw -= (int) pad;
    EVP_EncodeBlock((unsigned char *) canonical, buf, raw);
    if (strcmp(canonical, encoded))
	goto done;
    n = (size_t) raw - TACNG_CRYPT_HEADER - TACNG_CRYPT_TAG;
    if (n > TACNG_CRYPT_MAX_SECRET || !derive_cached(master, buf, key, version))
	goto done;
    plain = malloc(n + 1);
    if (!plain)
	goto done;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
	EVP_DecryptInit_ex(ctx, NULL, NULL, key, buf + 16) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) &version, 1) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN) != 1 ||
	EVP_DecryptUpdate(ctx, (unsigned char *) plain, &a, buf + TACNG_CRYPT_HEADER, (int) n) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TACNG_CRYPT_TAG, buf + TACNG_CRYPT_HEADER + n) != 1 ||
	EVP_DecryptFinal_ex(ctx, (unsigned char *) plain + a, &b) != 1 || (size_t) (a + b) != n || memchr(plain, 0, n))
	goto done;
    plain[n] = 0;
    ok = 1;
  done:
    OPENSSL_cleanse(key, sizeof key);
    free(buf);
    free(canonical);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok && plain) {
	OPENSSL_cleanse(plain, n + 1);
	free(plain);
	plain = NULL;
    }
    return plain;
}
