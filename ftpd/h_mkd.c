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
    int fd = -1, r = -1;

    DebugIn(DEBUG_COMMAND);

    if ((t = buildpath(ctx, arg)) && (fd = pickyat(ctx, t, PICKY_PARENT, &st, &name)) > -1 && !acl_set_umask(ctx, arg, t)) {
	if (!ctx->anonymous)
	    r = mkdirat(fd, name, ctx->chmod_dirmask | (0755 & ~ctx->umask));
	else if (check_incoming(ctx, t, &st, 0) && !ids_owner(ctx, &st)) {
	    // only the create runs as the owner of the upload directory
	    r = mkdirat(fd, name, ctx->chmod_dirmask | (0755 & ~ctx->umask));
	    ids_session(ctx);
	}
    }
    reply(ctx, r ? MSG_550_Permission_denied : MSG_250_Directory_created);
    if (fd > -1)
	close(fd);

    DebugOut(DEBUG_COMMAND);
}
