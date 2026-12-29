/*
 * h_list.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

/* the target comes from checkcmd() (list_target_set()) */
static void xlist(struct context *ctx, enum list_mode mode)
{
    struct list_target *lt;

    DebugIn(DEBUG_COMMAND);

    // a pending STAT listing, HASH or SIZE holds the directory or file state of the context
    if (FILE_STATE_BUSY(ctx) || ctx->listing)
	reply(ctx, MSG_501_Transfer_in_progress);
    else if (!(lt = list_target_take()))
	reply(ctx, MSG_551_Internal_error);
    else {
	ctx->transfer_in_progress = 1;
	ctx->conversion = CONV_NONE;
	ctx->filename[0] = 0;
	ctx->io_offset = 0;
	ctx->io_offset_start = 0;
	ctx->io_offset_end = -1;
	ctx->bytecount = 0;
	ctx->filesize = 0;
	ctx->outgoing_data = 1;
	ctx->ascii_in_buffer = 1;

	ctx->listing = 1;
	io_sched_add(ctx->io, ctx, (void *) xlist_done, (time_t) 0, (suseconds_t) 0);
	list(ctx, lt, mode);
    }
    DebugOut(DEBUG_COMMAND);
}

void xlist_done(struct context *ctx, int cur __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);

    io_sched_pop(ctx->io, ctx);
    ctx->listing = 0;

    if (!ctx->dbufi && ctx->list_mode == List_mlsd) {
	reply(ctx, MSG_501_No_such_dir);
	cleanup_data_reuse(ctx, ctx->dfn);
	DebugOut(DEBUG_COMMAND);
	return;
    }
#ifdef WITH_ZLIB
    /* MODE Z sends a zlib stream also for a listing without entries */
    if (ctx->mode == 'z' && !ctx->dbufi)
	ctx->dbufi = buffer_get();
#endif

    if (ctx->dfn < 0) {
	connect_port(ctx);
	if (ctx->dfn < 0) {
	    reply(ctx, MSG_431_Opening_datacon_failed);
	    ctx->dbuf = buffer_free_all(ctx->dbuf);
	    ctx->dbufi = buffer_free_all(ctx->dbufi);
	    cleanup_data_reuse(ctx, ctx->dfn);
	    DebugOut(DEBUG_COMMAND);
	    return;
	}
    }

    if (io_get_cb_i(ctx->io, ctx->dfn) == (void *) accept_data) {
	io_set_i(ctx->io, ctx->dfn);
	io_clr_o(ctx->io, ctx->dfn);
	io_set_cb_e(ctx->io, ctx->dfn, (void *) data_open_failed);
	io_set_cb_h(ctx->io, ctx->dfn, (void *) data_open_failed);
    }

    if (io_get_cb_o(ctx->io, ctx->dfn) == (void *) buffer2socket) {
	/* already connected */
	io_clr_cb_i(ctx->io, ctx->dfn);
	io_clr_i(ctx->io, ctx->dfn);
	io_set_o(ctx->io, ctx->dfn);
    }

    if (io_get_cb_o(ctx->io, ctx->dfn) == (void *) buffer2socket || is_connected(ctx->dfn))
	replyf(ctx, MSG_125_Starting_dc, "ASCII", open_data_tls(ctx));
    else
	replyf(ctx, MSG_150_Opening_dc, "ASCII", ctx->use_tls_d ? "TLS " : "");

    DebugOut(DEBUG_COMMAND);
}

void h_list(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    xlist(ctx, List_list);
    DebugOut(DEBUG_COMMAND);
}

void h_nlst(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    xlist(ctx, List_nlst);
    DebugOut(DEBUG_COMMAND);
}

void h_mlsd(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    xlist(ctx, List_mlsd);
    DebugOut(DEBUG_COMMAND);
}
