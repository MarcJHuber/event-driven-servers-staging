/* tls_load.c: the certificate, key and CA files of a TLS server context, the PSK rules and the "tls crl-dir" check */

#include "misc/sysconf.h"
#ifdef WITH_SSL
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include "misc/tls_load.h"
#include "misc/mymd5.h"
#include "mavis/mavis.h"

#ifndef MD5_LEN
#define MD5_LEN 16
#endif

char *tls_error(void)
{
    char *e = ERR_error_string(ERR_get_error(), NULL);
    ERR_clear_error();		// the other errors of this failure must not show up in the next message
    return e;
}

// The text of a TLS value for a message, on every build.
const char *tls_location(const char *v)
{
    return text_has_pkcs11_uri(v) ? PKCS11_PREFIX "..." : v;
}

static void tls_load_error(void (*err)(void *, const char *), void *arg, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

static void tls_load_error(void (*err)(void *, const char *), void *arg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int len = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    size_t size = len > 0 ? (size_t) len + 1 : 1;
    char *msg = alloca(size);	// a long value, e.g. of a file name, must not cut off the OpenSSL reason
    va_start(ap, fmt);
    vsnprintf(msg, size, fmt, ap);
    va_end(ap);
    err(arg, msg);
}

static int add_intermediates_from_pem(SSL_CTX *ctx, const char *pem_path) {
    BIO *bio = BIO_new_file(pem_path, "r");
    if (!bio)
	return -1;

    int count = 0;
    X509 *cert = NULL;

    while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
	if (SSL_CTX_add1_chain_cert(ctx, cert) != 1) {
	    X509_free(cert);
	    BIO_free(bio);
	    return -1;
	}
	X509_free(cert);
	count++;
    }
    BIO_free(bio);
    unsigned long e = ERR_peek_last_error();
    if (count > 0 && ERR_GET_LIB(e) == ERR_LIB_PEM && ERR_GET_REASON(e) == PEM_R_NO_START_LINE) {	// the end of the file
	ERR_clear_error();
	return 0;
    }
    return -1;
}

// the certificate, the key and the chain of src, for a context without a certificate of its own
static int use_certificate_of(SSL_CTX *ctx, SSL_CTX *src)
{
    X509 *cert = SSL_CTX_get0_certificate(src);
    EVP_PKEY *key = SSL_CTX_get0_privatekey(src);
    STACK_OF(X509) *chain = NULL;
    if (!cert || !key || SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, key) != 1
	|| !SSL_CTX_get0_chain_certs(src, &chain) || (chain && !SSL_CTX_set1_chain(ctx, chain)))
	return 0;
#ifdef SSL_CTX_set1_chain_cert_store
    // without a chain, OpenSSL builds it at the handshake from the store of src, not from the CAs of this context
    return SSL_CTX_set1_chain_cert_store(ctx, SSL_CTX_get_cert_store(src));
#else
    return 1;
#endif
}

// the CAs of src, for a context without a CA file of its own
static int use_cas_of(SSL_CTX *ctx, SSL_CTX *src)
{
    X509_STORE *store = SSL_CTX_get_cert_store(src);
    STACK_OF(X509_NAME) *names = SSL_CTX_get_client_CA_list(src);
    if (!X509_STORE_up_ref(store))
	return 0;
    SSL_CTX_set_cert_store(ctx, store);
    if (!names)
	return 1;
    STACK_OF(X509_NAME) *copy = SSL_dup_CA_list(names);
    if (!copy)
	return 0;
    SSL_CTX_set_client_CA_list(ctx, copy);
    return 1;
}

// The CA, key, certificate and chain of f into ctx, in this order, then the key check. A value that hooks->is_uri()
// takes goes to the hook of its step. err() gets the message of an error. 0, or -1 after an error.
int tls_ctx_load(SSL_CTX *ctx, const struct tls_files *f, const struct tls_load_hooks *hooks, void *hook_arg,
		 const struct tls_cert_from *from, void (*err)(void *, const char *), void *err_arg)
{
#define TLS_FAIL(...) do { tls_load_error(err, err_arg, __VA_ARGS__); return -1; } while (0)
    int uri_cert = hooks && hooks->is_uri(f->cert);
    int uri_cert_chain = hooks && hooks->is_uri(f->cert_chain);
    int uri_key = hooks && hooks->is_uri(f->key);
    int uri_ca = hooks && hooks->is_uri(f->cafile);

    // CA
    if (uri_ca) {
	if (hooks->ca(ctx, f->cafile, hook_arg))
	    return -1;
    } else if (f->cafile && !SSL_CTX_load_verify_locations(ctx, f->cafile, NULL))
	TLS_FAIL("tls ca-file \"%s\": SSL_CTX_load_verify_locations: %s", tls_location(f->cafile), tls_error());
    if (f->cafile && !uri_ca)
	SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file(f->cafile)); // mTLS

    if (from && !use_certificate_of(ctx, from->ctx))
	TLS_FAIL("%s: the certificate of realm %s: %s", f->cafile ? "tls ca-file" : "tls ciphers", from->name, tls_error());
    if (from && !f->cafile && !use_cas_of(ctx, from->ca_ctx))
	TLS_FAIL("tls ciphers: the CAs of realm %s: %s", from->ca_name, tls_error());

    // Key; without "tls key-file", the parser copies the "tls cert-file" value to f->key
    const char *key_directive = !f->key || (f->cert && !strcmp(f->key, f->cert)) ? "tls cert-file" : "tls key-file";
    if (uri_key) {
	if (hooks->key(ctx, f->key, key_directive, hook_arg))
	    return -1;
    } else if ((f->key || f->cert) && !SSL_CTX_use_PrivateKey_file(ctx, f->key ? f->key : f->cert, SSL_FILETYPE_PEM))
	TLS_FAIL("%s \"%s\": SSL_CTX_use_PrivateKey_file: %s", key_directive, tls_location(f->key ? f->key : f->cert),
		 tls_error());

    // Cert
    if (uri_cert) {
	if (hooks->cert(ctx, f->cert, key_directive, hook_arg))
	    return -1;
    } else if (f->cert && !SSL_CTX_use_certificate_chain_file(ctx, f->cert))
	TLS_FAIL("tls cert-file \"%s\": SSL_CTX_use_certificate_chain_file: %s", tls_location(f->cert), tls_error());

    // Cert chain
    if (uri_cert_chain) {
	if (hooks->chain(ctx, f->cert_chain, hook_arg))
	    return -1;
    } else if (f->cert_chain && add_intermediates_from_pem(ctx, f->cert_chain))
	TLS_FAIL("tls cert-chain \"%s\": %s", tls_location(f->cert_chain), tls_error());

#if OPENSSL_VERSION_NUMBER >= 0x30000000
    if ((uri_cert || uri_cert_chain) && !SSL_CTX_build_cert_chain(ctx, SSL_BUILD_CHAIN_FLAG_UNTRUSTED | SSL_BUILD_CHAIN_FLAG_IGNORE_ERROR))
	TLS_FAIL("tls cert-file: SSL_CTX_build_cert_chain: %s", tls_error());
#endif

    if (!SSL_CTX_check_private_key(ctx)) {
	if (f->cert && f->key && strcmp(f->cert, f->key))
	    TLS_FAIL("tls cert-file \"%s\" and tls key-file \"%s\": SSL_CTX_check_private_key: %s", tls_location(f->cert),
		     tls_location(f->key), tls_error());
	TLS_FAIL("%s \"%s\": SSL_CTX_check_private_key: %s", key_directive, tls_location(f->cert ? f->cert : f->key ? f->key : ""),
		 tls_error());
    }
    return 0;
#undef TLS_FAIL
}

#ifndef OPENSSL_NO_PSK
#define PSK_MAX_TEXT_(n) #n
#define PSK_MAX_TEXT(n) PSK_MAX_TEXT_(n)
// NULL if a TLS PSK of len bytes can work; the TLS callbacks refuse a longer one
char *psk_length_error(size_t len)
{
    if (len < 16)
	return "PSK is too short, a minimum of 128 bit is required";
    if (len > PSK_MAX_PSK_LEN)
	return "PSK is too long, a maximum of " PSK_MAX_TEXT(PSK_MAX_PSK_LEN) " bytes is supported";
    return NULL;
}

static u_char hex_value(u_char c)
{
    return isdigit(c) ? c - '0' : toupper(c) - 'A' + 10;
}

// The PSK of the hex text into key (room for PSK_MAX_PSK_LEN bytes), its length into *len. NULL, or the error: an odd
// length, the PSK length, an invalid digit, in this order.
char *tls_psk_hex_decode(const char *hex, u_char *key, size_t *len)
{
    const u_char *t = (const u_char *) hex;
    size_t l = strlen(hex);
    if (l & 1)
	return "Illegal hex sequence (odd number of characters)";
    l >>= 1;
    char *error = psk_length_error(l);
    if (error)
	return error;
    for (size_t i = 0; i < l; i++, t += 2) {
	if (!isxdigit(t[0]) || !isxdigit(t[1]))
	    return "Invalid hex sequence";
	key[i] = (u_char) (hex_value(t[0]) << 4 | hex_value(t[1]));
    }
    *len = l;
    return NULL;
}
#endif

// "tls crl-dir": the files <dir>/<AKI>/<serial> of mavis_tacplus-ng_crl.pl, or <dir>/<MD5 of the issuer>/<serial> for a
// certificate without an AKI key identifier, for the peer certificate cert and then for the certificates of its chain.
// debug() gets the lines of each check, with debug_subject also the subject of the certificate.
enum tls_crldir tls_crldir_check(const char *dir, X509 *cert, STACK_OF(X509) *chain,
				 void (*debug)(void *, const char *label, const char *value), int debug_subject,
				 void (*lookup_error)(void *, const char *file, int err), void *arg)
{
    char *hex = "0123456789abcdef";
    size_t dir_len = strlen(dir);
    X509 *cer = cert;
    int i = -1;
    int i_max = sk_X509_num(chain);

    do {
	AUTHORITY_KEYID *aki = (AUTHORITY_KEYID *) X509_get_ext_d2i(cer, NID_authority_key_identifier, NULL, NULL);
	size_t aki_len = 0;
	if (aki && aki->keyid)
#if OPENSSL_VERSION_NUMBER < 0x40100000
	    aki_len = aki->keyid->length * 2;
#else
	    aki_len = ASN1_STRING_get_length(aki->keyid) * 2;
#endif
	char aki_txt[aki_len + 1];

	if (aki) {
	    if (aki->keyid) {
		char *p = aki_txt;
#if OPENSSL_VERSION_NUMBER < 0x40100000
		u_char *data = aki->keyid->data;
		int data_len = aki->keyid->length;
#else
		const u_char *data = ASN1_STRING_get0_data(aki->keyid);
		int data_len = ASN1_STRING_get_length(aki->keyid);
#endif
		for (int i = 0; i < data_len; i++) {
		    *p++ = hex[data[i] >> 4];
		    *p++ = hex[data[i] & 0xf];
		}
	    }
	    AUTHORITY_KEYID_free(aki);
	}
	aki_txt[aki_len] = 0;

	ASN1_INTEGER *serial_asn1 = X509_get_serialNumber(cer);
#if OPENSSL_VERSION_NUMBER < 0x40100000
	size_t serial_len = serial_asn1->length * 2;
#else
	size_t serial_len = ASN1_STRING_get_length(serial_asn1) * 2;
#endif
	size_t crlfile_len = dir_len + 1 + (aki_len ? aki_len : (2 * MD5_LEN)) + 1 + serial_len + 1;

	char crlfile[crlfile_len];
	char *p = crlfile;
	memcpy(p, dir, dir_len);
	p += dir_len;
	*p++ = '/';

	const X509_NAME *x;
	char buf[512];	// a full DN: without an AKI, its MD5 names the CRL directory
	if (debug_subject) {
	    x = X509_get_subject_name(cer);
	    if (x) {
		BIO *bio = BIO_new(BIO_s_mem());

		// X509_NAME_print_ex() returns the number of bytes it printed (0 for an empty name), or -1
		if (bio && X509_NAME_print_ex(bio, x, 0, XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_SPC_EQ | ASN1_STRFLGS_ESC_QUOTE) > 0) {
		    int buf_len = BIO_read(bio, buf, sizeof(buf) - 1);
		    if (buf_len > 0) {
			buf[buf_len] = 0;
			debug(arg, "cert subject", buf);
		    }
		}

		BIO_free(bio);
	    }
	}

	if (aki_len) {
	    debug(arg, "cert issuer AKI", aki_txt);
	    memcpy(p, aki_txt, aki_len);
	    p += aki_len;
	}

	x = X509_get_issuer_name(cer);
	int cert_issuer_len = 0;
	char *cert_issuer = NULL;
	if (x) {
	    BIO *bio = BIO_new(BIO_s_mem());

	    if (bio && X509_NAME_print_ex(bio, x, 0, XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_SPC_EQ | ASN1_STRFLGS_ESC_QUOTE) > 0) {
		cert_issuer_len = BIO_read(bio, buf, sizeof(buf) - 1);
		if (cert_issuer_len > 0) {
		    cert_issuer = buf;
		    buf[cert_issuer_len] = 0;
		}
	    }

	    BIO_free(bio);

	    if (cert_issuer) {
		debug(arg, "cert issuer", cert_issuer);
		if (!aki_len) {
		    u_char issuer_md5[MD5_LEN];
		    struct iovec iov[1] = { {.iov_base = cert_issuer,.iov_len = cert_issuer_len } };
		    md5v(issuer_md5, MD5_LEN, iov, 1);
		    for (int i = 0; i < MD5_LEN; i++) {
			*p++ = hex[issuer_md5[i] >> 4];
			*p++ = hex[issuer_md5[i] & 0xf];
		    }
		}
	    }
	}
	if (!cert_issuer && !aki_len)	// an empty or unprintable issuer name: no CRL directory to check
	    return TLS_CRLDIR_ISSUER_NOT_PRINTABLE;
	*p++ = '/';

#if OPENSSL_VERSION_NUMBER < 0x40100000
	u_char *data = serial_asn1->data;
	int data_len = serial_asn1->length;
#else
	const u_char *data = ASN1_STRING_get0_data(serial_asn1);
	int data_len = ASN1_STRING_get_length(serial_asn1);
#endif
	if (serial_asn1) {
	    for (int i = 0; i < data_len; i++) {
		*p++ = hex[data[i] >> 4];
		*p++ = hex[data[i] & 0xf];
	    }
	}
	*p = 0;

	debug(arg, "revocation check", crlfile);
	if (!access(crlfile, F_OK))
	    return i < 0 ? TLS_CRLDIR_REVOKED_PEER : TLS_CRLDIR_REVOKED_CA;
	if (errno != ENOENT) {	// only a missing file means "not listed"
	    lookup_error(arg, crlfile, errno);
	    return TLS_CRLDIR_LOOKUP_FAILED;
	}
	i++;
	cer = sk_X509_value(chain, i);
    } while (i < i_max);
    return TLS_CRLDIR_ABSENT;
}
#endif
