/*
 * h_mkd.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_mkd(struct context *ctx, char *arg)
{
    char *t, *name;
    struct stat st;
    int fd = -1;

    DebugIn(DEBUG_COMMAND);

    if ((t = buildpath(ctx, arg)) && (fd = pickyat(ctx, t, PICKY_PARENT, &st, &name)) > -1 &&
	!acl_set_umask(ctx, arg, t) && (!ctx->anonymous || check_incoming(ctx, t, &st, 0))
	&& !mkdirat(fd, name, ctx->chmod_dirmask | (0755 & ~ctx->umask)))
	reply(ctx, MSG_250_Directory_created);
    else
	reply(ctx, MSG_550_Permission_denied);
    if (fd > -1)
	close(fd);

    DebugOut(DEBUG_COMMAND);
}
