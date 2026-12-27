/*
 * h_dele.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_dele(struct context *ctx, char *arg)
{
    char *t, *name;
    struct stat st;
    int fd = -1;

    DebugIn(DEBUG_COMMAND);

    if ((t = buildpath(ctx, arg)) && (fd = pickyat(ctx, t, PICKY_NOFOLLOW, &st, &name)) > -1 && S_ISREG(st.st_mode)
	&& !unlinkat(fd, name, 0)) {
	close(fd), fd = -1;
	quota_add(ctx, -st.st_size);
	reply(ctx, MSG_250_File_removed);
    } else
	reply(ctx, MSG_550_Permission_denied);
    if (fd > -1)
	close(fd);

    DebugOut(DEBUG_COMMAND);
}
