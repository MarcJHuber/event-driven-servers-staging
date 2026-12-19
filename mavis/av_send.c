/*
 * av_send.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "misc/sysconf.h"
#include "av_send.h"
#include "mavis.h"
#include "debug.h"
#include "blowfish.h"
#include "misc/io.h"
#include <sys/types.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

int av_send(av_ctx * ac, int sock, sockaddr_union * sa, struct blowfish_ctx *blowfish)
{
    DebugIn(DEBUG_MAVIS);

    a_char av_buffer[BUFSIZE_MAVIS / sizeof(a_char) + 1];

    // the text can hold a password: erase the buffer before the return
    ssize_t buflen = av_array_to_char(ac, av_buffer->s, BUFSIZE_MAVIS - 1, NULL);
    if (buflen < 0) {
	memwipe(av_buffer, sizeof(av_buffer));
	return MAVIS_IGNORE;
    }
    av_buffer->s[buflen] = 0;

    if (blowfish) {
	// the padded datagram of the text and its NUL must fit av_buffer
	size_t len = blowfish_len((size_t) buflen + 1);
	if (len > sizeof(av_buffer)) {
	    memwipe(av_buffer, (size_t) buflen);
	    return MAVIS_IGNORE;
	}
	// the padding goes into the datagram: zero bytes, not old stack contents
	memset(av_buffer->s + buflen + 1, 0, len - (size_t) buflen - 1);
	buflen = blowfish_enc(blowfish, av_buffer, buflen + 1);
    }

    ssize_t result = Sendto(sock, av_buffer->s, buflen, 0, &sa->sa, su_len(sa));
    memwipe(av_buffer, (size_t) buflen);

    Debug((DEBUG_MAVIS, "- %s = %ld\n", __func__, (long) result));
    return (result == buflen) ? MAVIS_DEFERRED : MAVIS_IGNORE;
}
