/* dtls.h: the DTLS ClientHello parser, the stateless cookie, the HelloVerifyRequest and the write gate of a DTLS server */

#ifndef __DTLS_H__
#define __DTLS_H__
#ifdef WITH_SSL
#include <sys/types.h>
#include <stdint.h>
#include <time.h>
#include <openssl/ssl.h>
#include "misc/net.h"

#define DTLS_PENDING_SECONDS 5	// one HelloRetryRequest round trip, and two resends of the ClientHello (1 s, 2 s)
#if defined(DTLS1_3_VERSION) && !defined(OPENSSL_IS_BORINGSSL)
#define DTLS_PENDING		// a DTLS 1.3 handshake, or one of a ClientHello in fragments, waits for the ClientHello with the cookie in its worker
#define DTLS_PENDING_MAX 256	// as the DTLS listener of OpenSSL, and at most a quarter of the descriptors
#define DTLS_PENDING_MESSAGE_MAX 16384	// SSL_set_max_cert_list() before the cookie: OpenSSL keeps no handshake message above its smallest limit (about 17 KB)
#endif

u_int dtls_default_versions(void);

// While closed(arg), the gate sends no more bytes (out) to the peer than came from it (in): a datagram above that is
// lost, and dropped(arg, len) tells it.
struct dtls_gate {
    uint64_t in;
    uint64_t out;
    int (*closed)(void *arg);
    void (*dropped)(void *arg, size_t len);
    void *arg;
};

struct dtls_hello {
    const u_char *cookie;
    size_t cookie_len;
    int dtls13;			// supported_versions has DTLS 1.3
    int dtls12;			// DTLS 1.2: in supported_versions, or no supported_versions
    int cookie13;		// the cookie extension (RFC 8446 4.2.2): a ClientHello after a HelloRetryRequest
    size_t msg_seq;
};

int dtls_hello_body(const u_char *p, size_t frag_len, size_t msg_len, struct dtls_hello *hello);

#ifndef OPENSSL_IS_BORINGSSL
#define DTLS_COOKIE_LEN 32	// HMAC-SHA256
#define DTLS_HVR_LEN (DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH + 3 + DTLS_COOKIE_LEN)

// the HMAC of the cookie takes the peer and the local address and port, its key comes from the secret
struct dtls_cookie_input {
    sockaddr_union peer;
    sockaddr_union local;
    const u_char *secret;
    size_t secret_len;
};

time_t dtls_cookie_now(void);
int dtls_cookie_make(const struct dtls_cookie_input *in, time_t at, int age, u_char *cookie);
int dtls_cookie_check(const struct dtls_cookie_input *in, time_t at, const u_char *cookie, size_t len);
int dtls_make_hvr(const struct dtls_cookie_input *in, time_t at, const u_char *hello, size_t len, u_char *hvr);
int dtls_hello_only(const u_char *data, size_t len);

// The decision for the first datagram of a new client (dtls_hello_classify())
enum dtls_hello_next {
    DTLS_HELLO_NONE,		// no ClientHello that can start a handshake
    DTLS_HELLO_COOKIE,		// a ClientHello with a valid cookie
    DTLS_HELLO_PENDING,		// the handshake waits for the ClientHello with the cookie (DTLS_PENDING)
    DTLS_HELLO_HVR,		// a first ClientHello that gets a HelloVerifyRequest
    DTLS_HELLO_NO_HVR		// a first ClientHello that gets no HelloVerifyRequest
};

int dtls12_listener(u_int versions);
enum dtls_hello_next dtls_hello_classify(const u_char *data, size_t len, u_int versions,
					 int (*cookie_valid)(void *arg, const u_char *cookie, size_t len),
					 int (*can_wait)(void *arg, int hvr_alternative), void *arg, struct dtls_hello *hello, int *parsed);
#endif

#ifdef DTLS_PENDING
int dtls_gate_push(SSL *ssl, struct dtls_gate *gate);
#endif
#endif
#endif				/* __DTLS_H__ */
