/* tls_load.h: the certificate, key and CA files of a TLS server context, the PSK rules and the "tls crl-dir" check */

#ifndef __TLS_LOAD_H__
#define __TLS_LOAD_H__
#ifdef WITH_SSL
#include <sys/types.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

struct tls_files {
    const char *cert;		// "tls cert-file"
    const char *key;		// "tls key-file", the same value as cert if the certificate file has the key
    const char *cert_chain;	// "tls cert-chain"
    const char *cafile;		// "tls ca-file"
};

// for a context without a certificate and key of its own: the context to take them from, and its name for the message
struct tls_cert_from {
    SSL_CTX *ctx;
    const char *name;
    SSL_CTX *ca_ctx;		// without a CA file: the context to take the CAs from
    const char *ca_name;
};

// A value that is_uri() takes goes to the hook of its step, which puts it into the context and reports its own errors.
// Each hook returns 0, or -1 after an error.
struct tls_load_hooks {
    int (*is_uri)(const char *);
    int (*ca)(SSL_CTX *, const char *uri, void *arg);
    int (*key)(SSL_CTX *, const char *uri, const char *directive, void *arg);
    int (*cert)(SSL_CTX *, const char *uri, const char *key_directive, void *arg);
    int (*chain)(SSL_CTX *, const char *uri, void *arg);
};

int tls_ctx_load(SSL_CTX *, const struct tls_files *, const struct tls_load_hooks *, void *hook_arg,
		 const struct tls_cert_from *, void (*err)(void *, const char *), void *err_arg);

char *tls_error(void);
const char *tls_location(const char *);

#ifndef OPENSSL_NO_PSK
char *psk_length_error(size_t len);
char *tls_psk_hex_decode(const char *hex, u_char *key, size_t *len);
#endif

enum tls_crldir { TLS_CRLDIR_ABSENT, TLS_CRLDIR_REVOKED_PEER, TLS_CRLDIR_REVOKED_CA, TLS_CRLDIR_ISSUER_NOT_PRINTABLE, TLS_CRLDIR_LOOKUP_FAILED };

// lookup_error() gets the file name and the errno of an access() that failed with another error than ENOENT
enum tls_crldir tls_crldir_check(const char *dir, X509 *cert, STACK_OF(X509) *chain,
				 void (*debug)(void *, const char *label, const char *value), int debug_subject,
				 void (*lookup_error)(void *, const char *file, int err), void *arg);
#endif
#endif				/* __TLS_LOAD_H__ */
