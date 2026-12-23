/*
 * h_abor.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_abor(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);

    // a pending listing has no data connection yet with PORT
    int listing = list_end(ctx);
    if (listing == 2)
	reply(ctx, ctx->stat_reply);

    if (ctx->dfn > -1 || listing == 1) {
	// without a transfer, the file name and the byte count are of an earlier transfer
	if (ctx->transfer_in_progress) {
	    ftp_log(ctx, LOG_TRANSFER, "X");
	    reply(ctx, MSG_426_Transfer_aborted);
	}
	reply(ctx, MSG_226_ABOR_successful);
    } else
	reply(ctx, MSG_225_ABOR_successful);
    /* close the file first: cleanup_data() ends an upload with 226 Transfer complete */
    cleanup_file(ctx, ctx->ffn);
    cleanup_data(ctx, ctx->dfn);
    ctx->dbuf = buffer_free_all(ctx->dbuf);
    DebugOut(DEBUG_COMMAND);
}
