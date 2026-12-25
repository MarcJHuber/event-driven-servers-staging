/*
 * h_mfmt.c
 *
 * (C)2002-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_mfmt(struct context *ctx, char *arg)
{
    char *t, *name;
    struct stat st;
    int fd = -1;
    struct tm tm = { 0 };

    DebugIn(DEBUG_COMMAND);

    t = arg;

    while (*arg && !isspace((int) *arg))
	arg++;

    if (!isspace((int) *arg)) {
	reply(ctx, MSG_500_arguments_required);
	DebugOut(DEBUG_COMMAND);
	return;
    }

    *arg++ = 0;

    if (*arg && 6 == sscanf(t, "%4d%2d%2d%2d%2d%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec)) {
	struct timespec ts[2] = { {.tv_nsec = UTIME_OMIT } };
	tm.tm_year -= 1900;
	tm.tm_mon--;
	ts[1].tv_sec = mktime(&tm);

	if ((t = buildpath(ctx, arg)) && (fd = pickyat(ctx, t, PICKY_FOLLOW, &st, &name)) > -1
	    && st.st_uid == ctx->uid) {
	    if (utimensat(fd, name, ts, AT_SYMLINK_NOFOLLOW))
		reply(ctx, MSG_550_Permission_denied);
	    else {
		struct stat sst;
		char u[40];
		if (fstatat(fd, name, &sst, AT_SYMLINK_NOFOLLOW))
		    sst.st_mtime = ts[1].tv_sec;
		strftime(u, sizeof(u), "213 Modify=%Y%m%d%H%M%S; ", gmtime(&sst.st_mtime));
		replyf(ctx, "%s%s\r\n", u, arg);
	    }
	} else
	    reply(ctx, MSG_550_Permission_denied);
	if (fd > -1)
	    close(fd);
    } else
	reply(ctx, MSG_500_missing_filename);

    DebugOut(DEBUG_COMMAND);
}
