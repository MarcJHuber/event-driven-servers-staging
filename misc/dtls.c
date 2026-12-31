/* dtls.c: the DTLS ClientHello parser, the stateless cookie, the HelloVerifyRequest and the write gate of a DTLS server */

#include "misc/sysconf.h"
#ifdef WITH_SSL
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "misc/dtls.h"

// the shortest ClientHello: version, random, session id and cookie lengths, one cipher suite, one compression method
#define DTLS_HELLO_MIN (2 + SSL3_RANDOM_SIZE + 1 + 1 + 2 + 2 + 1 + 1)

// p stays in the fragment: it moves only over the bytes that the fragment holds
static void dtls_hello_skip(const u_char **p, size_t *left, size_t *seen, size_t k)
{
    size_t in = k < *seen ? k : *seen;
    *p += in;
    *left -= k;
    *seen -= in;
}

// The body of a ClientHello of msg_len bytes, of which the fragment holds frag_len bytes from offset 0. 1: the whole
// ClientHello; 2: a first fragment, valid up to its end (supported_versions only in a whole ClientHello). 0: none.
int dtls_hello_body(const u_char *p, size_t frag_len, size_t msg_len, struct dtls_hello *hello)
{
    // each length is compared with the bytes of the message that are left; "seen" are those of the fragment
    size_t left = msg_len, seen = frag_len, n;
    int first = frag_len < msg_len ? 2 : 1;
    if (msg_len < DTLS_HELLO_MIN || frag_len > msg_len || seen < 2 || p[0] != 0xfe)	// version
	return 0;
    hello->cookie_len = 0;
    hello->dtls13 = 0;
    hello->cookie13 = 0;
    hello->dtls12 = p[1] <= (DTLS1_2_VERSION & 0xff);	// without supported_versions: a lower byte is a newer version
    dtls_hello_skip(&p, &left, &seen, 2 + SSL3_RANDOM_SIZE);
    if (!seen)
	return first;
    n = *p;			// session id; then the cookie length, one cipher suite and one compression method: 7 bytes
    if (n > SSL3_SESSION_ID_SIZE || left < 1 + n + 7)
	return 0;
    dtls_hello_skip(&p, &left, &seen, 1 + n);
    if (!seen)
	return first;
    n = *p;			// DTLSv1_listen() reads the cookie only from the first fragment
    if (left < 1 + n + 6 || seen < 1 + n)
	return 0;
    hello->cookie = p + 1;
    hello->cookie_len = n;
    dtls_hello_skip(&p, &left, &seen, 1 + n);
    if (seen < 2)
	return first;
    n = ((size_t) p[0] << 8) | p[1];
    if (n < 2 || (n & 1) || left < 2 + n + 2)	// cipher suites
	return 0;
    dtls_hello_skip(&p, &left, &seen, 2 + n);
    if (!seen)
	return first;
    n = *p;
    if (!n || left < 1 + n)	// compression methods
	return 0;
    dtls_hello_skip(&p, &left, &seen, 1 + n);
    if (!left)			// no extensions
	return first;
    if (left < 2 || (left > 2 && left < 2 + 4))	// the length of the extensions, and the header of one extension
	return 0;
    if (seen < 2)
	return first;
    if (left - 2 != (((size_t) p[0] << 8) | p[1]))
	return 0;
    dtls_hello_skip(&p, &left, &seen, 2);
    while (left) {
	if (left < 4)
	    return 0;
	if (seen < 4)
	    return first;
	n = ((size_t) p[2] << 8) | p[3];
	if (left - 4 < n)
	    return 0;
	if (first == 1 && p[0] == 0 && p[1] == 43) {	// supported_versions: a vector of 2-byte versions that fills the extension
	    if (!n || p[4] != n - 1 || p[4] < 2 || (p[4] & 1))
		return 0;
	    hello->dtls12 = 0;
	    for (size_t i = 5; i + 1 < 5 + (size_t) p[4]; i += 2) {
		hello->dtls13 |= p[i] == 0xfe && p[i + 1] == 0xfc;
		hello->dtls12 |= p[i] == 0xfe && p[i + 1] == 0xfd;
	    }
	}
	hello->cookie13 |= first == 1 && p[0] == 0 && p[1] == 44;
	dtls_hello_skip(&p, &left, &seen, 4 + n);
    }
    return first;
}

// the DTLS versions of auto-detection on a listener that names none
u_int dtls_default_versions(void)
{
    u_int versions = DTLS1_2_VERSION & 0xff;
#ifdef DTLS1_3_VERSION
    versions <<= 8;
    versions |= DTLS1_3_VERSION & 0xff;
#endif
    return versions;
}

#ifndef OPENSSL_IS_BORINGSSL
#define DTLS_COOKIE_PERIOD 60	// seconds: the cookie key changes, and the key before stays valid for one more period

static size_t dtls_cookie_address(const sockaddr_union *su, u_char *p)
{
    switch (su->sa.sa_family) {
    case AF_INET:
	memcpy(p, &su->sin.sin_addr, 4);
	memcpy(p + 4, &su->sin.sin_port, 2);
	return 6;
    case AF_INET6:
	memcpy(p, &su->sin6.sin6_addr, 16);
	memcpy(p + 16, &su->sin6.sin6_port, 2);
	memcpy(p + 18, &su->sin6.sin6_scope_id, 4);
	return 22;
    }
    return 0;
}

// The CLOCK_MONOTONIC second of a cookie check: a step of the wall clock does not change the key. -1: no clock
time_t dtls_cookie_now(void)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) ? -1 : now.tv_sec;
}

// The cookie of in: HMAC of the peer and local address and port. Its key comes from the secret and the period of the
// time at (age 0) or the period before (age 1).
int dtls_cookie_make(const struct dtls_cookie_input *in, time_t at, int age, u_char *cookie)
{
    if (at < 0)
	return 0;
    uint64_t period = (uint64_t) at / DTLS_COOKIE_PERIOD - (uint64_t) age;
    u_char p[8];
    for (int i = 0; i < 8; i++)
	p[i] = (u_char) (period >> (56 - 8 * i));
    u_char key[EVP_MAX_MD_SIZE];
    unsigned int key_len = 0;
    if (!HMAC(EVP_sha256(), in->secret, (int) in->secret_len, p, sizeof(p), key, &key_len))
	return 0;

    u_char data[44];
    size_t len = dtls_cookie_address(&in->peer, data);
    len += dtls_cookie_address(&in->local, data + len);
    unsigned int cookie_len = 0;
    return HMAC(EVP_sha256(), key, (int) key_len, data, len, cookie, &cookie_len) && cookie_len == DTLS_COOKIE_LEN;
}

int dtls_cookie_check(const struct dtls_cookie_input *in, time_t at, const u_char *cookie, size_t len)
{
    u_char c[DTLS_COOKIE_LEN];
    for (int age = 0; age < 2; age++)
	if (len == DTLS_COOKIE_LEN && dtls_cookie_make(in, at, age, c) && !CRYPTO_memcmp(c, cookie, DTLS_COOKIE_LEN))
	    return 1;
    return 0;
}

// the header of a DTLS handshake fragment (RFC 6347 4.2.2)
struct dtls_fragment {
    size_t msg_len;
    size_t msg_seq;
    size_t frag_off;
    size_t frag_len;
};

static void dtls_fragment_header(const u_char *h, struct dtls_fragment *f)
{
    f->msg_len = ((size_t) h[1] << 16) | ((size_t) h[2] << 8) | h[3];
    f->msg_seq = ((size_t) h[4] << 8) | h[5];
    f->frag_off = ((size_t) h[6] << 16) | ((size_t) h[7] << 8) | h[8];
    f->frag_len = ((size_t) h[9] << 16) | ((size_t) h[10] << 8) | h[11];
}

// the header of a DTLS 1.2 record of epoch 0 with handshake messages (a ClientHello is never in a DTLS 1.3 header)
static int dtls_hello_record(const u_char *data, size_t len)
{
    return len >= DTLS1_RT_HEADER_LENGTH && data[0] == SSL3_RT_HANDSHAKE && data[1] == 0xfe && !data[3] && !data[4];
}

// A ClientHello in one record of epoch 0 (1), or its first fragment (2, only msg_seq, and the cookie if it is in it). 0: none
static int dtls_hello_parse(const u_char *data, size_t len, struct dtls_hello *hello)
{
    if (len < DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH || !dtls_hello_record(data, len))
	return 0;
    const u_char *h = data + DTLS1_RT_HEADER_LENGTH;
    if (h[0] != SSL3_MT_CLIENT_HELLO)
	return 0;
    size_t record_len = ((size_t) data[11] << 8) | data[12];
    struct dtls_fragment f;
    dtls_fragment_header(h, &f);
    // a message from offset 0 that fills its record, with message sequence 0 or 1, as DTLSv1_listen() wants it
    if (record_len > len - DTLS1_RT_HEADER_LENGTH || f.frag_off || record_len != DTLS1_HM_HEADER_LENGTH + f.frag_len || f.msg_seq > 1)
	return 0;
    hello->msg_seq = f.msg_seq;
    return dtls_hello_body(h + DTLS1_HM_HEADER_LENGTH, f.frag_len, f.msg_len, hello);
}

// 1: each record of the datagram has only fragments of a ClientHello of message sequence 0 or 1 in epoch 0. Before its
// cookie, a handshake can take no other record (RFC 6347 4.2.1, RFC 9147 5.1). A first fragment must parse.
int dtls_hello_only(const u_char *data, size_t len)
{
    if (!len)
	return 0;
    while (len) {
	if (!dtls_hello_record(data, len))
	    return 0;
	size_t record_len = ((size_t) data[11] << 8) | data[12];
	if (!record_len || record_len > len - DTLS1_RT_HEADER_LENGTH)
	    return 0;
	const u_char *h = data + DTLS1_RT_HEADER_LENGTH;
	data = h + record_len;
	len -= DTLS1_RT_HEADER_LENGTH + record_len;
	while (record_len) {
	    if (record_len < DTLS1_HM_HEADER_LENGTH || h[0] != SSL3_MT_CLIENT_HELLO)
		return 0;
	    struct dtls_fragment f;
	    dtls_fragment_header(h, &f);
	    if (f.msg_seq > 1 || !f.frag_len || f.frag_len > record_len - DTLS1_HM_HEADER_LENGTH || f.frag_off > f.msg_len
		|| f.frag_len > f.msg_len - f.frag_off)
		return 0;
	    struct dtls_hello hello;
	    if (!f.frag_off && !dtls_hello_body(h + DTLS1_HM_HEADER_LENGTH, f.frag_len, f.msg_len, &hello))
		return 0;
	    h += DTLS1_HM_HEADER_LENGTH + f.frag_len;
	    record_len -= DTLS1_HM_HEADER_LENGTH + f.frag_len;
	}
    }
    return 1;
}

// RFC 6347 4.2.1: the HelloVerifyRequest for the ClientHello data of len bytes, with the cookie of in at the time at.
int dtls_make_hvr(const struct dtls_cookie_input *in, time_t at, const u_char *data, size_t len, u_char *hvr)
{
    u_char cookie[DTLS_COOKIE_LEN];
    if (len < DTLS1_RT_HEADER_LENGTH + DTLS1_HM_HEADER_LENGTH || !dtls_cookie_make(in, at, 0, cookie))
	return 0;
    memset(hvr, 0, DTLS_HVR_LEN);
    const u_char *h = data + DTLS1_RT_HEADER_LENGTH;
    // DTLS 1.0 in the record and the message; the epoch, record sequence and message sequence of the ClientHello
    hvr[0] = SSL3_RT_HANDSHAKE;
    hvr[1] = DTLS1_VERSION >> 8;
    hvr[2] = DTLS1_VERSION & 0xff;
    memcpy(hvr + 3, data + 3, 8);
    hvr[12] = DTLS1_HM_HEADER_LENGTH + 3 + DTLS_COOKIE_LEN;
    u_char *m = hvr + DTLS1_RT_HEADER_LENGTH;
    m[0] = DTLS1_MT_HELLO_VERIFY_REQUEST;
    m[3] = m[11] = 3 + DTLS_COOKIE_LEN;	// length and fragment length
    m[4] = h[4];
    m[5] = h[5];
    m[12] = DTLS1_VERSION >> 8;
    m[13] = DTLS1_VERSION & 0xff;
    m[14] = DTLS_COOKIE_LEN;
    memcpy(m + 15, cookie, DTLS_COOKIE_LEN);
    return 1;
}

// DTLSv1_listen() takes the ClientHello for the listener versions (one byte each): a list with DTLS 1.2 or 1.0, or 0.
int dtls12_listener(u_int versions)
{
    int listener12 = !versions;
    for (u_int v = versions; v; v >>= 8)
	listener12 |= (v & 0xff) == (DTLS1_2_VERSION & 0xff) || (v & 0xff) == (DTLS1_VERSION & 0xff);
    return listener12;
}

// The first datagram of a DTLS client for a listener of versions: a ClientHello with a valid cookie (cookie_valid())
// goes on. A ClientHello that offers DTLS 1.3 to a listener with DTLS 1.3 waits for its cookie if can_wait() lets it:
// only the SSL object that sent the HelloRetryRequest can go on (RFC 9147 5.1). Else a first ClientHello of DTLS 1.2
// gets a HelloVerifyRequest (RFC 6347 4.2.1). The first fragment of the first ClientHello (no cookie) can offer
// DTLS 1.3 after its end: it also waits for its cookie, and OpenSSL puts the fragments together. A listener without
// DTLS 1.3 sends the HelloVerifyRequest for it. A datagram that waits has only ClientHello records (dtls_hello_only()).
// hello and parsed are the result of dtls_hello_parse().
enum dtls_hello_next dtls_hello_classify(const u_char *data, size_t len, u_int versions,
					 int (*cookie_valid)(void *arg, const u_char *cookie, size_t len),
					 int (*can_wait)(void *arg, int hvr_alternative) __attribute__((unused)), void *arg,
					 struct dtls_hello *hello, int *parsed)
{
    *parsed = dtls_hello_parse(data, len, hello);
    if (!*parsed)
	return DTLS_HELLO_NONE;
    int listener12 = dtls12_listener(versions);
    // DTLSv1_listen() would refuse the version after the cookie: no context, no user
    if (hello->cookie_len && hello->dtls12 && listener12 && cookie_valid(arg, hello->cookie, hello->cookie_len))
	return DTLS_HELLO_COOKIE;
    if (*parsed == 2 && (hello->msg_seq || hello->cookie_len))	// only the first ClientHello can come without a cookie
	return DTLS_HELLO_NONE;
#ifdef DTLS_PENDING
    int dtls12 = hello->dtls12 && *parsed != 2;	// supported_versions can be in a later fragment
    int listener13 = 0;
    for (u_int v = versions; v; v >>= 8)
	listener13 |= (v & 0xff) == (DTLS1_3_VERSION & 0xff);
    if (listener13 && (hello->dtls13 || *parsed == 2) && !hello->msg_seq) {	// a second ClientHello needs the SSL object of its HelloRetryRequest
	if (!dtls_hello_only(data, len))	// the SSL object would read each record of the datagram
	    return DTLS_HELLO_NONE;
	if (can_wait(arg, dtls12 && listener12))
	    return DTLS_HELLO_PENDING;
	if (*parsed == 2)
	    return DTLS_HELLO_NONE;
    }
#endif
    if (!hello->dtls12 || !listener12)	// DTLSv1_listen() would refuse the version after the cookie
	return DTLS_HELLO_NO_HVR;
    if (hello->cookie13)	// its HelloRetryRequest is gone: no HelloVerifyRequest in DTLS 1.3 (RFC 9147 5.1)
	return DTLS_HELLO_NO_HVR;
    if (len < DTLS_HVR_LEN)	// a short first fragment: no reply larger than the datagram
	return DTLS_HELLO_NO_HVR;
    return DTLS_HELLO_HVR;
}
#endif

#ifdef DTLS_PENDING
static int dtls_gate_write(BIO *b, const char *data, size_t len, size_t *written)
{
    struct dtls_gate *gate = (struct dtls_gate *) BIO_get_data(b);
    if (gate->closed(gate->arg) && gate->out + (uint64_t) len > gate->in) {
	gate->dropped(gate->arg, len);
	*written = len;
	return 1;
    }
    BIO_clear_retry_flags(b);
    int r = BIO_write_ex(BIO_next(b), data, len, written);
    BIO_copy_next_retry(b);
    if (r)			// a write that must wait comes again
	gate->out += *written;
    return r;
}

static long dtls_gate_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    return BIO_ctrl(BIO_next(b), cmd, num, ptr);
}

static int dtls_gate_create(BIO *b)
{
    BIO_set_init(b, 1);
    return 1;
}

// A filter in front of the write BIO of ssl: see struct dtls_gate.
int dtls_gate_push(SSL *ssl, struct dtls_gate *gate)
{
    static BIO_METHOD *m = NULL;
    if (!m) {
	m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER, "DTLS gate");
	if (!m || !BIO_meth_set_write_ex(m, dtls_gate_write) || !BIO_meth_set_ctrl(m, dtls_gate_ctrl) || !BIO_meth_set_create(m, dtls_gate_create)) {
	    BIO_meth_free(m);
	    m = NULL;
	    return 0;
	}
    }
    BIO *wbio = SSL_get_wbio(ssl), *b = BIO_new(m);
    if (!wbio || !b || !BIO_up_ref(wbio)) {
	BIO_free(b);
	return 0;
    }
    BIO_set_data(b, gate);
    SSL_set0_wbio(ssl, BIO_push(b, wbio));
    return 1;
}
#endif
#endif
