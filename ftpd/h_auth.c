/*
 * h_auth.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */


#include "headers.h"
#ifdef WITH_SSL
#include "misc/ssl_init.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

void do_accept_c(struct context *ctx, int cur)
{
    int r, res;

    DebugIn(DEBUG_NET);

    io_sched_renew_proc(ctx->io, ctx, (void *) cleanup);

    io_clr_i(ctx->io, ctx->cfn);
    io_clr_o(ctx->io, ctx->cfn);

    ids_worker();		// the handshake reads "tls ca-path" (server chain, client certificate check): worker work
    switch ((res = SSL_accept(ctx->ssl_c))) {
    default:			/* not completed */
	r = 0;
	io_set_cb_i(ctx->io, ctx->cfn, (void *) do_accept_c);
	io_set_cb_o(ctx->io, ctx->cfn, (void *) do_accept_c);

	/* SSL_want_read() stays set after the end of the connection: ask SSL_get_error() */
	switch (SSL_get_error(ctx->ssl_c, res)) {
	case SSL_ERROR_WANT_READ:
	    io_set_i(ctx->io, cur), r++;
	    break;
	case SSL_ERROR_WANT_WRITE:
	    io_set_o(ctx->io, cur), r++;
	    break;
	default:
	    ;
	}

	if (!r) {
	    logmsg("SSL_accept(%s:%d): %s", __FILE__, __LINE__, ERR_error_string(ERR_get_error(), NULL));
	    cleanup(ctx, cur);
	}
	break;
    case 0:			/* failure, controlled shut down */
	cleanup(ctx, cur);
	break;
    case 1:			/* completed */
	ssl_set_certsubj(ctx);
	// the commands of a rule with "protected" now apply; a match error ends the session
	if (acl_calc_requests(ctx) && !ctx->use_tls_c)
	    logout_421(ctx);
	else if (ctx->use_tls_c) {
	    if (ctx->regex_error)
		ctx->banner_bye = 1;
	    print_banner(ctx);
	} else {
	    io_set_cb_i(ctx->io, ctx->cfn, (void *) readcmd);
	    io_set_cb_o(ctx->io, ctx->cfn, (void *) control2socket);
	    io_set_i(ctx->io, ctx->cfn);
	}
	break;
    }
    DebugOut(DEBUG_NET);
}

static void do_accept_d(struct context *ctx, int cur)
{
    int r, res, err;
    DebugIn(DEBUG_NET);

    io_sched_renew_proc(ctx->io, ctx, (void *) cleanup);

    io_clr_i(ctx->io, cur);
    io_clr_o(ctx->io, cur);

    ids_worker();		// as in do_accept_c(); the next work of the session sets its own ids again
    switch ((res = SSL_accept(ctx->ssl_d))) {
    default:			/* not completed */
	err = SSL_get_error(ctx->ssl_d, res);
	Debug((DEBUG_NET, "SSL_get_error: %s\n", ERR_error_string(ERR_get_error(), NULL)));
	r = 0;

	io_set_cb_i(ctx->io, cur, (void *) do_accept_d);
	io_set_cb_o(ctx->io, cur, (void *) do_accept_d);

	switch (err) {
	case SSL_ERROR_WANT_READ:
	    io_set_i(ctx->io, cur), r++;
	    break;
	case SSL_ERROR_WANT_WRITE:
	    io_set_o(ctx->io, cur), r++;
	    break;
	default:
	    ;
	}

	if (!r) {
	    logmsg("SSL_accept(%s:%d): %s", __FILE__, __LINE__, ERR_error_string(ERR_get_error(), NULL));
	    cleanup(ctx, cur);
	}
	Debug((DEBUG_NET, "SSL handshake in progress.\n"));
	break;
    case 0:			/* failure, controlled shut down */
	Debug((DEBUG_NET, "SSL handshake failed.\n"));
	cleanup(ctx, cur);
	break;
    case 1:			/* completed */
	Debug((DEBUG_NET, "SSL connection established.\n"));
	do_connect_d(ctx, cur);
	break;
    }

    DebugOut(DEBUG_NET);
}

void sslify_c(struct context *ctx, int cur)
{
    Debug((DEBUG_NET, "%s.\n", __func__));
    if (!ctx->ssl_c) {
	struct io_context *io = ctx->io;
	/* the input is for the TLS handshake now; the handshake can end before parsecmd() returns */
	io_clr_i(io, cur);
	io_set_cb_i(io, cur, (void *) do_accept_c);
	drop_input(ctx);
	if (ctx->cbufo && ctx->cbufo->length - ctx->cbufo->offset) {
	    control2socket(ctx, cur);
	    /* a write error ends the session, and ctx can be gone */
	    if (io_get_ctx(io, cur) != ctx)
		return;
	}
	if (ctx->cbufo && ctx->cbufo->length - ctx->cbufo->offset)
	    io_set_cb_o(ctx->io, cur, (void *) sslify_c);
	else {
	    io_set_cb_e(ctx->io, cur, (void *) cleanup_control_ssl_error);
	    io_set_cb_h(ctx->io, cur, (void *) cleanup_control_ssl_error);
	    ctx->ssl_c = SSL_new(ssl_ctx);
	    SSL_set_fd(ctx->ssl_c, ctx->cfn);
	    do_accept_c(ctx, cur);
	}
    }
}

void sslify_d(struct context *ctx, int cur)
{
    Debug((DEBUG_NET, "%s.\n", __func__));
    if (!ctx->ssl_d) {
	io_set_cb_e(ctx->io, cur, (void *) data_failed);
	io_set_cb_h(ctx->io, cur, (void *) data_failed);
	ctx->ssl_d = SSL_new(ssl_ctx);
#if 0
	/* doesn't work as expected */
	if (ctx->ssl_c)
	    SSL_copy_session_id(ctx->ssl_d, ctx->ssl_c);
#endif
	SSL_set_fd(ctx->ssl_d, ctx->dfn);
	/* the event loop calls do_accept_d(): a failure frees ctx, and the callers of sslify_d() use it */
	io_set_cb_i(ctx->io, cur, (void *) do_accept_d);
	io_set_cb_o(ctx->io, cur, (void *) do_accept_d);
	io_clr_i(ctx->io, cur);
	io_set_o(ctx->io, cur);
    }
}

void h_auth(struct context *ctx, char *arg)
{
    DebugIn(DEBUG_COMMAND);
    if (!ssl_ctx)
	reply(ctx, MSG_500_AUTH_not_supported);
    else if (ctx->ssl_c)
	reply(ctx, MSG_501_AUTH_SSL_already_active);
    else if (ctx->auth_in_progress)	/* the answer to PASS goes out without TLS */
	reply(ctx, MSG_503_Login_in_progress);
    else if (ctx->transfer_in_progress)	/* AUTH sets the data protection: the transfer keeps the one of its 150 reply */
	reply(ctx, MSG_501_Transfer_in_progress);
    else if (!strcasecmp(arg, "ssl")) {
	ctx->protected_buffer_size = 0;	/* PBSZ 0 */
	data_protection_set(ctx, 1);	/* PROT P */
	reply(ctx, ssl_old_draft ? MSG_334_AUTH_SSL_OK : MSG_234_AUTH_SSL_OK);
	sslify_c(ctx, ctx->cfn);
    } else if (!strcasecmp(arg, "tls-p")) {
	data_protection_set(ctx, 1);	/* PROT P */
	reply(ctx, ssl_old_draft ? MSG_334_AUTH_SSL_OK : MSG_234_AUTH_SSL_OK);
	sslify_c(ctx, ctx->cfn);
    } else if (!strcasecmp(arg, "tls") || !strcasecmp(arg, "tls-c")) {
	data_protection_set(ctx, 0);	/* PROT C */
	reply(ctx, ssl_old_draft ? MSG_334_AUTH_SSL_OK : MSG_234_AUTH_SSL_OK);
	sslify_c(ctx, ctx->cfn);
    } else
	reply(ctx, MSG_504_AUTH_type_not_supported);

    DebugOut(DEBUG_COMMAND);
}
#endif
