#ifndef __TACNG_CRYPT__
#define __TACNG_CRYPT__

#define TACNG_CRYPT_PREFIX "$tacng$"
#define TACNG_CRYPT_SUFFIX "$"
#define TACNG_CRYPT_MAX_SECRET 16384
#define TACNG_CRYPT_HEADER 28
#define TACNG_CRYPT_TAG 16

char *decrypt_secret(const char *encoded, const char *master);
int derive(const char *master, const unsigned char *salt, unsigned char *key, char version);
#endif
