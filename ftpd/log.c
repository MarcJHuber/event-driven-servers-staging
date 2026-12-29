/*
 * log.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"
#include "misc/version.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

static char *subst_delim(char *text, int sub)
{
    if (sub) {
	static char b[4 * PATH_MAX];
	char *t;

	strncpy(b, text, sizeof(b));
	b[sizeof(b) - 1] = 0;

	for (t = b; *t; t++)
	    if (*t == logformat_delimiter)
		*t = logformat_substitute;
	return b;
    }
    return text;
}

/* append at t, cut at tmax (the place of the terminating NUL); return the new end */
static char *cook_add(char *t, char *tmax, const char *format, ...) __attribute__((format(printf, 3, 4)));
static char *cook_add(char *t, char *tmax, const char *format, ...)
{
    va_list ap;
    int n;

    va_start(ap, format);
    n = vsnprintf(t, (size_t) (tmax - t + 1), format, ap);
    va_end(ap);
    if (n < 0) {
	*t = 0;
	return t;
    }
    return t + MIN((size_t) n, (size_t) (tmax - t));
}

/* magic cookie substitution */
char *cook(struct context *ctx, char *format, char *direction, char *command, int sub)
{
    char buf[INET6_ADDRSTRLEN];
    static char b[2 * PATH_MAX], *tmax = b + sizeof(b) - 1;
    char *t = b;

    b[0] = 0;

    while (*format && t < tmax) {
	if (*format == '%')
	    switch (*++format) {
	    case 'A':
		t = cook_add(t, tmax, "%d", ctx->count_total);
		break;
	    case 'B':
		t = cook_add(t, tmax, "%s", subst_delim(__DATE__ " " __TIME__, sub));
		break;
	    case 'C':
		t = cook_add(t, tmax, "%s", (ctx->cwdlen == ctx->rootlen)
			     ? "/" : ctx->cwd + ctx->rootlen);
		break;
	    case 'D':
		t = cook_add(t, tmax, "%lu", (u_long) (io_now.tv_sec - ctx->transferstart));
		break;
	    case 'E':
		if (ctx->maintainer)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->maintainer, sub));
		break;
	    case 'F':
		t = cook_add(t, tmax, "%d", ctx->count_files);
		break;
	    case 'H':
		if (ctx->uservhost || ctx->vhost) {
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->uservhost ? ctx->uservhost : ctx->vhost, sub));
		    break;
		}
	    case 'L':
		if (ctx->hostname)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->hostname, sub));
		break;
	    case 'I':
		t = cook_add(t, tmax, "%s", ctx->anonymous ? (ctx->email ? ctx->email : "")
			     : (ctx->user ? ctx->user : ""));
		break;
	    case 'P':
		if (ctx->anonymous && ctx->email)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->email, sub));
		break;
	    case 'R':
#ifdef WITH_DNS
		if (ctx->reverse)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->reverse, sub));
		else
#endif				/* WITH_DNS */
		    t = cook_add(t, tmax, "[%s]", subst_delim(su_ntoa(&ctx->sa_c_remote, buf, (socklen_t) sizeof(buf)), sub));
		break;
	    case 'T':
		{
		    time_t tt = (time_t) (io_now.tv_sec);
		    /* strftime() returns 0 if the text does not fit */
		    t += strftime(t, (size_t) (tmax - t + 1), "%a %b %d %T %Z %Y", localtime(&tt));
		}
		break;
	    case 'U':
		if (ctx->user)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->user, sub));
		break;
	    case 'V':
		t = cook_add(t, tmax, "%s", subst_delim(VERSION, sub));
		break;
	    case 'a':
		t = cook_add(t, tmax, "%llu", (unsigned long long) ctx->traffic_total);
		break;
	    case 'b':
		t = cook_add(t, tmax, "%llu", (unsigned long long) ctx->bytecount);
		break;
	    case 'c':
		if (command)
		    t = cook_add(t, tmax, "%s", subst_delim(command, sub));
		break;
	    case 'd':
	    case 'e':
		if (direction)
		    t = cook_add(t, tmax, "%s", direction);
		break;
	    case 'f':
		t = cook_add(t, tmax, "%lld", ctx->traffic_files);
		break;
	    case 'i':
		t = cook_add(t, tmax, "%.8lx", ctx->id);
		break;
	    case 'l':
		t = cook_add(t, tmax, "%s", subst_delim(su_ntoa(&ctx->sa_c_local, buf, (socklen_t) sizeof(buf)), sub));
		break;
	    case 'm':
		if (t < tmax) {
		    if (ctx->use_ascii)
			*t++ = 'a';
		    else
			*t++ = 'b';
		}
		break;
	    case 'r':
		t = cook_add(t, tmax, "%s", subst_delim((char *) su_ntoa(&ctx->sa_c_remote, buf, (socklen_t) sizeof(buf)), sub));
		break;
	    case 's':
		t = cook_add(t, tmax, "%llu", (unsigned long long) ctx->filesize);
		break;
	    case 't':
		if (t < tmax) {
		    if (ctx->real)
			*t++ = 'r';
		    else if (ctx->anonymous)
			*t++ = 'a';
		    else
			*t++ = 'u';
		}
		break;
	    case 'u':
		if (ctx->ident_user)
		    t = cook_add(t, tmax, "%s", subst_delim(ctx->ident_user, sub));
		break;
	    case '%':
		if (t < tmax)
		    *t++ = '%';
		break;
	} else if (t < tmax)
	    *t++ = *format;
	if (*format)
	    format++;
    }
    *t = 0;
    return b;
}

void ftp_log(struct context *ctx, u_int loglevel, char *arg)
{
    if ((!(loglevel & LOG_OVERRIDE) && !(ctx->loglevel & loglevel))
	|| !arg)
	return;

    loglevel &= ~LOG_OVERRIDE;

    if (loglevel == LOG_TRANSFER && (!ctx->filename[0] || ctx->conversion))
	return;

    switch (loglevel) {
    case LOG_TRANSFER:
	logmsg("%s", cook(ctx, logformat_transfer, arg, ctx->filename, 1));
	break;
    case LOG_COMMAND:
	logmsg("%s", cook(ctx, logformat_command, ":", arg, 1));
	break;
    case LOG_EVENT:
	logmsg("%s", cook(ctx, logformat_event, arg, "", 1));
	break;
    }
    ctx->bytecount = 0;
}
