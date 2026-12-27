/*
 * h_rmd.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_rmd(struct context *ctx, char *arg)
{
    char *t, *name;
    struct stat st;
    int fd = -1;

    DebugIn(DEBUG_COMMAND);

    if ((t = buildpath(ctx, arg)) && (strlen(t) > ctx->rootlen) && (fd = pickyat(ctx, t, PICKY_NOFOLLOW, &st, &name)) > -1
	&& S_ISDIR(st.st_mode) && !unlinkat(fd, name, AT_REMOVEDIR))
	reply(ctx, MSG_250_Directory_removed);
    else
	reply(ctx, MSG_550_Permission_denied);
    if (fd > -1)
	close(fd);

    DebugOut(DEBUG_COMMAND);
}
