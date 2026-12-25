/*
 * reply.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"
#include <stdarg.h>
#include <arpa/telnet.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

/*
 * For data written to the command channel we need to follow
 * Telnet NVT conventions.
 */

struct buffer *buffer_reply(struct buffer *b, char *s, size_t len)
{
    char *a = Xcalloc(1, 2 * len + 1);
    char *t = a, *se = s + len;
    DebugIn(DEBUG_PROC);

    for (; s < se; s++) {
	*t++ = *s;
	if (*s == '\r')
	    /* <CR> => <CR><NUL> */
	    *t++ = 0, len++;
	else if ((u_char) * s == IAC)
	    *t++ = 0xff /* IAC */ , len++;
    }
    b = buffer_write(b, a, len);
    free(a);
    DebugOut(DEBUG_PROC);
    return b;
}

void replyf(struct context *ctx, char *format, ...)
{
    DebugIn(DEBUG_PROC);

    if (ctx && ctx->cfn > -1) {
	va_list ap, aq;
	va_start(ap, format);
	va_copy(aq, ap);
	int len = vsnprintf(NULL, 0, format, aq);
	va_end(aq);
	if (len > -1) {
	    size_t size = (size_t) len + 1;
	    char *s = Xcalloc(1, size);
	    vsnprintf(s, size, format, ap);
	    size_t f = strlen(format);
	    /* <CR><LF> at the end of the format string is ok */
	    if (len > 1 && f > 1 && format[f - 2] == '\r' && format[f - 1] == '\n') {
		ctx->cbufo = buffer_reply(ctx->cbufo, s, (size_t) len - 2);
		ctx->cbufo = buffer_write(ctx->cbufo, "\r\n", 2);
	    } else
		ctx->cbufo = buffer_reply(ctx->cbufo, s, (size_t) len);
	    free(s);
	    io_set_o(ctx->io, ctx->cfn);
	}
	va_end(ap);
    }
    DebugOut(DEBUG_PROC);
}

void reply(struct context *ctx, char *s)
{
    DebugIn(DEBUG_PROC);

    if (ctx && ctx->cfn > -1) {
	size_t len = strlen(s);
	if (len > 1 && s[len - 2] == '\r' && s[len - 1] == '\n') {
	    /* Don't escape <CR><LF> at end of string */
	    ctx->cbufo = buffer_reply(ctx->cbufo, s, len - 2);
	    ctx->cbufo = buffer_write(ctx->cbufo, "\r\n", 2);
	} else
	    ctx->cbufo = buffer_reply(ctx->cbufo, s, len);

	io_set_o(ctx->io, ctx->cfn);
    }
    DebugOut(DEBUG_PROC);
}
