/*
 * h_rnto.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_rnto(struct context *ctx, char *arg)
{
    char *t, *from, *to;
    struct stat st;
    int fromfd = -1, tofd = -1;

    DebugIn(DEBUG_COMMAND);

    if (!ctx->last_command_was_rnfr)
	reply(ctx, MSG_503_Use_RNFR_first);
    else if ((t = buildpath(ctx, arg)) && (fromfd = pickyat(ctx, ctx->filename, PICKY_NOFOLLOW, &st, &from)) > -1
	     && (tofd = pickyat(ctx, t, PICKY_PARENT, &st, &to)) > -1
	     && (st.st_mode = 0, fstatat(tofd, to, &st, 0), !renameat(fromfd, from, tofd, to))) {
	close(fromfd), close(tofd), fromfd = tofd = -1;
	if (S_ISREG(st.st_mode))
	    quota_add(ctx, -st.st_size);

	reply(ctx, MSG_250_File_renamed);
	ctx->filename[0] = 0;
    } else
	reply(ctx, MSG_550_Permission_denied);
    if (fromfd > -1)
	close(fromfd);
    if (tofd > -1)
	close(tofd);

    ctx->last_command_was_rnfr = 0;

    DebugOut(DEBUG_COMMAND);
}
