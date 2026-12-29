/*
 * h_rest.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_rest(struct context *ctx, char *arg)
{
    unsigned long long off;

    DebugIn(DEBUG_COMMAND);

    if (ctx->transfer_in_progress)
	reply(ctx, MSG_501_Transfer_in_progress);
    else if (!strchr(arg, '-') && 1 == sscanf(arg, "%llu", &off) && off < LLONG_MAX) {	// sscanf negates "-5"; off_t holds the rest
	ctx->io_offset = off;
	ctx->io_offset_start = 0;	// REST clears an earlier RANG range, as "RANG 1 0" does
	ctx->io_offset_end = -1;
	replyf(ctx, MSG_350_Restarting, (unsigned long long) ctx->io_offset);
    } else
	replyf(ctx, MSG_501_Syntax, MSG_REST);
    DebugOut(DEBUG_COMMAND);
}
