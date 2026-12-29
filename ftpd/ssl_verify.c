/*
 * ssl_verify.c
 * (C)2002-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#ifdef WITH_SSL

#include "misc/sysconf.h"
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

#include "headers.h"
#if OPENSSL_VERSION_NUMBER >= 0x00907000L && !defined(OPENSSL_NO_X509_VERIFY)
#include "misc/strops.h"

/* return value: != 0: the handshake goes on; without "tls required" a failed check only gives no subject */
static int app_verify_cb(X509_STORE_CTX * ctx, void *arg __attribute__((unused)))
{
    if (X509_verify_cert(ctx) == 1)
	return 1;
    return ssl_auth_req ? 0 : 1;
}

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#define SSL_get1_peer_certificate SSL_get_peer_certificate
#endif

/* the subject of a checked client certificate of the control connection, also for a resumed TLS session */
void ssl_set_certsubj(struct context *ctx)
{
    Xfree(&ctx->certsubj);
    X509 *cert = SSL_get1_peer_certificate(ctx->ssl_c);
    if (cert) {
	char buf[256];
	char *s;
	if (SSL_get_verify_result(ctx->ssl_c) == X509_V_OK && (s = X509_NAME_oneline(X509_get_subject_name(cert), buf, (int) sizeof(buf))))
	    strset(&ctx->certsubj, s);
	X509_free(cert);
    }
}

static int verify_cb(int ok, X509_STORE_CTX * ctx)
{
    if (!ok) {
	X509 *xs = X509_STORE_CTX_get_current_cert(ctx);
	char buf[256];
	char *s = X509_NAME_oneline(X509_get_subject_name(xs), buf,
				    (int) sizeof(buf));

	if (s)
#if OPENSSL_VERSION_NUMBER < 0x10100000
	    logmsg("peer cert subj: %s depth: %d error: %d", s, ctx->error_depth, ctx->error);
#else
	    logmsg("peer cert subj: %s depth: %d error: %d", s, X509_STORE_CTX_get_error_depth(ctx), X509_STORE_CTX_get_error(ctx));
#endif

    }
    return ok;
}

SSL_CTX *ssl_init_verify(SSL_CTX * ctx, int depth, char *cafile, char *capath)
{
    if (SSLeay() < 0x00907000L) {
	logmsg("Fatal: SSL library older than " OPENSSL_VERSION_TEXT);
	exit(EX_SOFTWARE);
    }

    int dirs = 0;
    if (capath) {		// OpenSSL reads the directories (a list with ":") only at a check
	char *list = Xstrdup(capath);
	for (char *dir = strtok(list, ":"); dir; dir = strtok(NULL, ":"), dirs++) {
	    struct stat st;
	    if (stat(dir, &st) || !S_ISDIR(st.st_mode)) {
		logmsg("tls ca-path: %s is not a directory", dir);
		exit(EX_UNAVAILABLE);
	    }
	}
	free(list);
    }
    if (!cafile && !dirs) {
	logmsg("tls auth: no \"tls ca-file\" or \"tls ca-path\".");
	exit(EX_UNAVAILABLE);
    }
    if (!SSL_CTX_load_verify_locations(ctx, cafile, capath)) {
	logmsg("SSL_CTX_load_verify_locations (%s, %s): %s",
	       cafile ? cafile : "<NULL>", capath ? capath : "<NULL>", ERR_error_string(ERR_get_error(), NULL));
	exit(EX_UNAVAILABLE);
    }
    if (cafile) {
	STACK_OF(X509_NAME) * names = SSL_load_client_CA_file(cafile);
	if (!names) {
	    logmsg("SSL_load_client_CA_file (%s): %s", cafile, ERR_error_string(ERR_get_error(), NULL));
	    exit(EX_UNAVAILABLE);
	}
	SSL_CTX_set_client_CA_list(ctx, names);
    }

    SSL_CTX_set_verify_depth(ctx, depth);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE | (ssl_auth_req ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), verify_cb);
    SSL_CTX_set_cert_verify_callback(ctx, app_verify_cb, NULL);
    // OpenSSL refuses to resume a session with a peer check without it, so the data connections could not reuse it
    SSL_CTX_set_session_id_context(ctx, (const unsigned char *) "ftpd", 4);
    return ctx;
}

#else
SSL_CTX *ssl_init_verify(SSL_CTX * ctx, int depth __attribute__((unused)), char *cafile __attribute__((unused)), char *capath __attribute__((unused)))
{
    return ctx;
}

void ssl_set_certsubj(struct context *ctx __attribute__((unused)))
{
}
#endif

#endif				/* WITH_SSL */
