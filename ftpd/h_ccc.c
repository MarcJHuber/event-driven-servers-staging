/*
 * h_ccc.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

static void do_shutdown(struct context *ctx, int cur)
{
    Debug((DEBUG_PROC, "do_shutdown\n"));

    if (io_SSL_shutdown(ctx->ssl_c, ctx->io, cur, (void *) do_shutdown)
	< 0 && errno == EAGAIN)
	return;

    io_clr_i(ctx->io, cur);
    io_clr_o(ctx->io, cur);

    SSL_free(ctx->ssl_c);
    ctx->ssl_c = NULL;
    Xfree(&ctx->certsubj);	// the certificate belongs to the TLS session that ended

    io_set_cb_e(ctx->io, cur, (void *) cleanup_control);
    io_set_cb_h(ctx->io, cur, (void *) cleanup_control);

    /* plain text from now on; commands again unless a logout cleared the input function */
    io_set_cb_o(ctx->io, cur, (void *) control2socket);
    if (io_get_cb_i(ctx->io, cur) == (void *) readcmd)
	io_set_i(ctx->io, cur);
    if (ctx->cbufo && ctx->cbufo->length - ctx->cbufo->offset)
	io_set_o(ctx->io, cur);
    // the commands of a rule with "protected" no longer apply
    if (acl_calc_requests(ctx))
	logout_421(ctx);
}

/* all queued replies go out with TLS, then the shutdown starts; no input until then */
static void desslify(struct context *ctx, int cur)
{
    struct io_context *io = ctx->io;
    drop_input(ctx);
    io_clr_i(io, cur);
    if (ctx->cbufo && ctx->cbufo->length - ctx->cbufo->offset) {
	control2socket(ctx, cur);
	/* the session ended (a write error, or the replies of a logout went out) */
	if (io_get_ctx(io, cur) != ctx || cleanup_control_pending(ctx))
	    return;
    }
    if (ctx->cbufo && ctx->cbufo->length - ctx->cbufo->offset) {
	io_set_cb_o(io, cur, (void *) desslify);
	io_set_o(io, cur);
    } else {
	io_clr_o(io, cur);
	do_shutdown(ctx, cur);
    }
}

void h_ccc(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);

    if (!ctx->ssl_c || ctx->use_tls_c)	/* no TLS or implicit TLS via port */
	reply(ctx, ctx->use_tls_c ? MSG_534_Denied : MSG_533_Denied);
    else if (ctx->auth_in_progress)	/* the answer to PASS goes out with TLS */
	reply(ctx, MSG_503_Login_in_progress);
    else {
	reply(ctx, MSG_200_Done);
	desslify(ctx, ctx->cfn);
    }

    DebugOut(DEBUG_COMMAND);
}
