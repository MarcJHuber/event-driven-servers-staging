/*
 * utf16.c
 * (C) 2023 Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "misc/sysconf.h"
#include "misc/utf.h"
#include "misc/memops.h"

// the code point of the RFC 3629 UTF-8 sequence at in[*i], or -1 for an invalid or cut sequence
static long utf8_next(const u_char *in, size_t len, size_t *i)
{
    u_char c = in[*i];
    size_t n;
    long cp, min;

    if (c < 0x80) {
	(*i)++;
	return c;
    }
    if (c >= 0xC2 && c <= 0xDF)
	n = 1, cp = c & 0x1F, min = 0x80;
    else if (c >= 0xE0 && c <= 0xEF)
	n = 2, cp = c & 0x0F, min = 0x800;
    else if (c >= 0xF0 && c <= 0xF4)
	n = 3, cp = c & 0x07, min = 0x10000;
    else
	return -1;
    if (len - *i <= n)
	return -1;
    for (size_t k = 1; k <= n; k++) {
	if ((in[*i + k] & 0xC0) != 0x80)
	    return -1;
	cp = (cp << 6) | (in[*i + k] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
	return -1;
    *i += n + 1;
    return cp;
}

int utf8_to_utf16le(char *in, size_t inlen, char **out, size_t *outlen)
{
    // each input byte gives two output bytes at most
    if (inlen > (SIZE_MAX - 2) / 2)
	return -1;
    u_char *a = calloc(1, 2 * inlen + 2);
    if (!a)
	return -1;

    u_char *o = a;
    for (size_t i = 0; i < inlen;) {
	long cp = utf8_next((u_char *) in, inlen, &i);
	if (cp < 0) {
	    // the converted start can be a password
	    memwipe(a, (size_t) (o - a));
	    free(a);
	    return -1;
	}
	if (cp > 0xFFFF) {
	    cp -= 0x10000;
	    long hi = 0xD800 | (cp >> 10);
	    *o++ = hi & 0xFF;
	    *o++ = hi >> 8;
	    cp = 0xDC00 | (cp & 0x3FF);
	}
	*o++ = cp & 0xFF;
	*o++ = cp >> 8;
    }
    *outlen = o - a;
    *out = (char *) a;
    return 0;
}
