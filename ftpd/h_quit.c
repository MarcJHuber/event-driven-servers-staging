/*
 * h_quit.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_quit(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    io_clr_cb_i(ctx->io, ctx->cfn);
    // the control connection closes after 221: pending work replies first
    int listing = list_end(ctx);	// a listing that sent no data yet
    if (listing & LIST_END_STAT)
	reply(ctx, ctx->stat_reply);
    if (listing & LIST_END_DATA) {
	reply(ctx, MSG_451_Command_ended);
	cleanup_data(ctx, ctx->dfn);	// no listing reuses the data connection
    }
    if (!ctx->transfer_in_progress && ctx->ffn > -1)
	cleanup_file(ctx, ctx->ffn);	// 451 for HASH or SIZE
    auth_cancel(ctx);		// 451 for a pending PASS
    // a PASV listener, or a data connection without a transfer (ESTA, ESTP), ends now
    if (ctx->dfn > -1 && (!ctx->transfer_in_progress || io_get_cb_i(ctx->io, ctx->dfn) == (void *) accept_data)) {
	transfer_abort(ctx);
	cleanup_data(ctx, ctx->dfn);
    }
    if (ctx->dfn > -1)
	reply(ctx, MSG_221_Control);
    file2control(ctx, "221", ctx->goodbye);
    reply(ctx, MSG_221_Goodbye);
    DebugOut(DEBUG_COMMAND);
}
