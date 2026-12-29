/*
 * cleanup.c
 * (C)1997-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

static void cleanup_context(struct context *, int);

static void cleanup_control_finish(struct context *ctx, int cur)
{
    Debug((DEBUG_PROC, "cleanup_control_finish\n"));
    io_close(ctx->io, cur);
    ctx->cfn = -1;

    if (ctx->sctp_fn > -1) {
	close(ctx->sctp_fn);
	ctx->sctp_fn = -1;
    }

    cleanup_context(ctx, -1);
}

void cleanup_control_ssl_error(struct context *ctx, int cur)
{
#ifdef WITH_SSL
    // an error or hangup during the waiting TLS shutdown of the session end: cleanup_control() would keep it
    int pending = cleanup_control_pending(ctx);
    if (ctx->ssl_c) {
	SSL_free(ctx->ssl_c);
	ctx->ssl_c = NULL;
    }
    if (pending) {
	cleanup_control_finish(ctx, ctx->cfn);	// it frees ctx
	return;
    }
#endif
    cleanup_control(ctx, cur);
}

#ifdef WITH_SSL
/* an upload whose data connection ends before the TLS handshake got no data: it is not complete */
static void ssl_upload_unfinished(struct context *ctx)
{
    if (ctx->ssl_d && !SSL_is_init_finished(ctx->ssl_d) && ctx->transfer_in_progress && ctx->ffn > -1 && !ctx->outgoing_data) {
	cleanup_file(ctx, ctx->ffn);
	ftp_log(ctx, LOG_TRANSFER, "i");
	reply(ctx, MSG_451_Transfer_incomplete);
    }
}
#endif

/* an error or hangup of an open data connection, or a failed read of an upload: a running transfer is not complete */
void data_failed(struct context *ctx, int cur)
{
#ifdef WITH_SSL
    // an error or hangup during a waiting TLS shutdown: cleanup_data() would keep the connection and its events
    if (cleanup_data_pending(ctx)) {
	cleanup_data_pending_end(ctx);	// last: it can free ctx
	return;
    }
    ssl_upload_unfinished(ctx);
#endif
    // else cleanup_data() ends an upload with 226, and a download without a final reply
    if (ctx->transfer_in_progress && (ctx->ffn > -1 || ctx->outgoing_data)) {
	if (ctx->filename[0])
	    ftp_log(ctx, LOG_TRANSFER, ctx->outgoing_data ? "o" : "i");
	reply(ctx, MSG_451_Transfer_incomplete);
	if (!ctx->list_to_cc)
	    list_end(ctx);	// the 451 is the final reply of a LIST, NLST or MLSD
	cleanup_file(ctx, ctx->ffn);
    }
#ifdef WITH_SSL
    if (ctx->ssl_d) {		// no TLS shutdown on a failed connection
	SSL_free(ctx->ssl_d);
	ctx->ssl_d = NULL;
    }
#endif
    cleanup_data(ctx, cur);
}

static void cleanup_data_finish(struct context *ctx, int cur __attribute__((unused)))
{
    DebugIn(DEBUG_PROC | DEBUG_NET);
    if (ctx->dfn > -1) {
	io_close(ctx->io, ctx->dfn);
	ctx->dfn = -1;
	ctx->buffer_filled = 0;
	ctx->ascii_in_buffer = 0;
	ctx->conversion = CONV_NONE;
	cleanup_context(ctx, -1);
    }
    DebugOut(DEBUG_PROC | DEBUG_NET);
}

#ifdef WITH_SSL
static void ssl_cleanup_control(struct context *ctx, int cur __attribute__((unused)))
{
    Debug((DEBUG_PROC, "ssl_cleanup_control\n"));

    /* no shutdown for a handshake that did not complete */
    if (SSL_is_init_finished(ctx->ssl_c)
	&& io_SSL_shutdown(ctx->ssl_c, ctx->io, ctx->cfn, (void *) ssl_cleanup_control) < 0 && errno == EAGAIN)
	return;

    SSL_free(ctx->ssl_c);
    ctx->ssl_c = NULL;
    cleanup_control_finish(ctx, ctx->cfn);
}

static void ssl_cleanup_data(struct context *ctx, int cur __attribute__((unused)))
{
    Debug((DEBUG_PROC, "ssl_cleanup_data\n"));

    if (SSL_is_init_finished(ctx->ssl_d)
	&& io_SSL_shutdown(ctx->ssl_d, ctx->io, ctx->dfn, (void *) ssl_cleanup_data) < 0 && errno == EAGAIN)
	return;

    SSL_free(ctx->ssl_d);
    ctx->ssl_d = NULL;
    cleanup_data_finish(ctx, ctx->dfn);
}
#endif				/* WITH_SSL */

void cleanup_ident(struct context *ctx, int cur __attribute__((unused)))
{
    DebugIn(DEBUG_PROC);

    if (ctx->ifn > -1) {
	io_clr_i(ctx->io, ctx->ifn);
	io_clr_o(ctx->io, ctx->ifn);

	io_close(ctx->io, ctx->ifn);
	Xfree(&ctx->ident_buf);
	ctx->ifn = -1;
    }

    DebugOut(DEBUG_PROC);
}

/* the TLS shutdown of the data connection waits for the socket */
int cleanup_data_pending(struct context *ctx __attribute__((unused)))
{
#ifdef WITH_SSL
    return ctx->dfn > -1 && io_get_cb_i(ctx->io, ctx->dfn) == (void *) ssl_cleanup_data;
#else
    return 0;
#endif
}

/* ends a TLS shutdown of the data connection that still waits: free its SSL object and close it */
void cleanup_data_pending_end(struct context *ctx __attribute__((unused)))
{
#ifdef WITH_SSL
    if (cleanup_data_pending(ctx)) {
	SSL_free(ctx->ssl_d);
	ctx->ssl_d = NULL;
	cleanup_data_finish(ctx, ctx->dfn);
    }
#endif
}

/* the TLS shutdown of the session end waits for the socket */
int cleanup_control_pending(struct context *ctx __attribute__((unused)))
{
#ifdef WITH_SSL
    return ctx->cfn > -1 && io_get_cb_i(ctx->io, ctx->cfn) == (void *) ssl_cleanup_control;
#else
    return 0;
#endif
}

void cleanup_control(struct context *ctx, int cur __attribute__((unused)))
{
    DebugIn(DEBUG_PROC);

    if (ctx->cfn > -1) {
#ifdef WITH_SSL
	if (cleanup_control_pending(ctx)) {
	    Debug((DEBUG_PROC, "- %s #C\n", __func__));
	    return;
	}
#endif

	ftp_log(ctx, LOG_EVENT, ctx->login_logged ? "logout" : "reject");

	if (ctx->ffn < 0 && ctx->dbuf)
	    cleanup_data(ctx, ctx->dfn);

	// HASH, SITE CHECKSUM or ASCII SIZE: no transfer whose end closes the file
	if (!ctx->transfer_in_progress && ctx->ffn > -1)
	    cleanup_file(ctx, ctx->ffn);	// it ends only the file work: the idle and data timers stay
	// a pending listing sent no data yet; it, a PASV listener and a data connection without a transfer end with the session
	if ((list_end(ctx) & LIST_END_DATA) || (!ctx->transfer_in_progress && ctx->dfn > -1))
	    cleanup_data(ctx, ctx->dfn);

#ifdef WITH_SSL
	if (ctx->ssl_c) {
	    io_clr_i(ctx->io, ctx->cfn);
	    io_clr_o(ctx->io, ctx->cfn);
	    ssl_cleanup_control(ctx, ctx->cfn);
	} else
#endif				/* WITH_SSL */
	    cleanup_control_finish(ctx, ctx->cfn);
    }
    DebugOut(DEBUG_PROC);
}

void cleanup_data_reuse(struct context *ctx, int cur __attribute__((unused)))
{
    if (ctx->dfn > -1) {
	ctx->outgoing_data = 0;
	io_clr_o(ctx->io, ctx->dfn);
	io_clr_i(ctx->io, ctx->dfn);

	if (io_get_cb_o(ctx->io, ctx->dfn) == (void *) buffer2socket)
	    io_set_cb_i(ctx->io, ctx->dfn, (void *) socket2buffer);
	else if (io_get_cb_i(ctx->io, ctx->dfn) == (void *) socket2buffer)
	    io_set_cb_o(ctx->io, ctx->dfn, (void *) buffer2socket);
    }
    ctx->estp = 0;
    ctx->estp_valid = 0;
    ctx->passive_transfer = 0;
    ctx->transfer_in_progress = 0;
    ctx->ascii_in_buffer = 0;
    ctx->buffer_filled = 0;
}

#ifdef WITH_ZLIB
static void cleanup_zstream(struct context *ctx)
{
    if (ctx->zstream) {
	if (ctx->zstream_inflate)
	    inflateEnd(ctx->zstream);
	else
	    deflateEnd(ctx->zstream);
	Xfree(&ctx->zstream);
    }
}
#endif

void cleanup_data(struct context *ctx, int cur __attribute__((unused)))
{
#ifdef WITH_SSL
    ssl_upload_unfinished(ctx);
#endif
    // HASH or SIZE uses the file and buffer state that the data cleanup resets: it ends here with its 451
    if (!ctx->transfer_in_progress && ctx->ffn > -1)
	cleanup_file(ctx, ctx->ffn);
    int ffn = ctx->ffn;
    int outgoing_data = ctx->outgoing_data;

    DebugIn(DEBUG_PROC | DEBUG_NET);

#ifdef WITH_ZLIB
    /* the stream of an aborted transfer must not continue in the next one */
    cleanup_zstream(ctx);
#endif
    /* the shaping delay of this transfer must not start the output of the next one */
    io_sched_del(ctx->io, ctx, (void *) set_out_d);
    ctx->estp = 0;
    ctx->estp_valid = 0;
    ctx->passive_transfer = 0;
    ctx->transfer_in_progress = 0;
    // the TYPE A line end state of this transfer must not apply to the next one
    ctx->lastchar = 0;

    // a LIST, NLST or MLSD whose data connection (PASV) or address (PORT) ends before xlist_done() sent the listing
    if (!ctx->list_to_cc && (list_end(ctx) & LIST_END_DATA))
	reply(ctx, MSG_426_Transfer_aborted);

    if (ctx->dfn > -1) {
	ctx->iomode = IOMODE_dunno, ctx->iomode_fixed = 0;
	if (cleanup_data_pending(ctx)) {
	    Debug((DEBUG_PROC, "- %s #C\n", __func__));
	    return;
	}

	// the accept or connect timer of a data connection that did not open
	if (io_sched_del(ctx->io, ctx, (void *) data_open_failed)) {
	    ctx->dbufi = buffer_free_all(ctx->dbufi);
	    if (ctx->ffn < 0 || io_get_cb_i(ctx->io, ctx->dfn) != (void *) socket2buffer) {
		ctx->dbuf = buffer_free_all(ctx->dbuf);
		if (ctx->ffn > -1)
		    cleanup_file(ctx, ctx->ffn);
		ffn = -1;	// no transfer to complete below
	    }
	}

	Debug((DEBUG_PROC | DEBUG_NET, "  ctx->dfn: %d\n", ctx->dfn));

	io_clr_cb_i(ctx->io, ctx->dfn);
	io_clr_cb_o(ctx->io, ctx->dfn);

	if (ctx->ffn < 0 || outgoing_data) {
	    ctx->dbuf = buffer_free_all(ctx->dbuf);
	    ctx->dbufi = buffer_free_all(ctx->dbufi);
	}

	/* reset remote data CEP to defaults */
	ctx->sa_d_remote = ctx->sa_c_remote;

#ifdef WITH_SSL
	if (ctx->ssl_d) {
	    io_clr_i(ctx->io, ctx->dfn);
	    io_clr_o(ctx->io, ctx->dfn);
	    ssl_cleanup_data(ctx, ctx->dfn);
	} else
#endif				/* WITH_SSL */
	    cleanup_data_finish(ctx, ctx->dfn);
    }
    if (ffn > -1) {
	if (outgoing_data)
	    cleanup_file(ctx, ffn);
	else
	    buffer2file(ctx, ffn);
    }

    DebugOut(DEBUG_PROC | DEBUG_NET);
}

/* ends the scheduled file work of the session; -1: HASH, SITE CHECKSUM or ASCII SIZE ended before its reply */
int file_work_end(struct context *ctx)
{
    int result = 0, ended = 0;

    // io_sched_del() removes only the top event when it matches
    while (io_sched_del(ctx->io, ctx, (void *) getchecksum))
	result = -1;
    while (io_sched_del(ctx->io, ctx, (void *) getasciisize))
	result = -1, ctx->lastchar = 0, ctx->bytecount = 0;	// the next ASCII transfer starts without them
    while (io_sched_del(ctx->io, ctx, (void *) file2buffer))
	ended = 1;
    while (io_sched_del(ctx->io, ctx, (void *) skipbytes))
	ended = 1;
    if (result)
	checksum_free(ctx);
    if (ended)
	ctx->rest_scan = 0;
    if (result || ended) {
	ctx->dbufi = buffer_free_all(ctx->dbufi);
	ctx->remaining = 0, ctx->offset = 0;
    }
    return result;
}

/* a transfer or LIST that waits for the data connection, or uses it, gets 426 before cleanup_data() */
void transfer_abort(struct context *ctx)
{
    if (!ctx->transfer_in_progress)
	return;
    ftp_log(ctx, LOG_TRANSFER, "X");	// as in h_abor()
    if (!ctx->list_to_cc)
	list_end(ctx);
    reply(ctx, MSG_426_Transfer_aborted);
    cleanup_file(ctx, ctx->ffn);	// first, as in h_abor(): cleanup_data() ends an upload with 226
}

/* a plain data connection that is open does not get TLS later: it ends when PROT P or AUTH sets TLS for data */
void data_protection_set(struct context *ctx, int use_tls)
{
    ctx->use_tls_d = use_tls;
#ifdef WITH_SSL
    if (use_tls && ctx->dfn > -1 && !ctx->ssl_d && io_get_cb_i(ctx->io, ctx->dfn) != (void *) accept_data
	&& io_get_cb_o(ctx->io, ctx->dfn) != (void *) connect_data)
	cleanup_data(ctx, ctx->dfn);
#endif
}

/* "TLS " in a 125 reply: a set-up data connection keeps the TLS state of its start, a new one gets PROT */
const char *open_data_tls(struct context *ctx __attribute__((unused)))
{
#ifdef WITH_SSL
    if (ctx->ssl_d || (ctx->use_tls_d && io_get_cb_o(ctx->io, ctx->dfn) == (void *) connect_data))
	return "TLS ";
    return "";
#else
    return "";
#endif
}

int cleanup_file(struct context *ctx, int cur __attribute__((unused)))
{
    int result = 0;

    DebugIn(DEBUG_PROC);

    // no chunk callback may outlive its file; a pending HASH or SIZE gets its final reply here
    if (ctx->ffn > -1 && file_work_end(ctx))
	reply(ctx, MSG_451_Command_ended);

    if (ctx->ffn > -1) {
	Debug((DEBUG_PROC, "  ctx->ffn: %d\n", ctx->ffn));

	ctx->io_offset = 0;
	ctx->io_offset_start = 0;
	ctx->io_offset_end = -1;

	if (ctx->quota_path && ctx->quota_update_on_close) {
	    struct stat st;
	    fstat(ctx->ffn, &st);
	    quota_add(ctx, st.st_size - ctx->quota_filesize_before_stor);
	}

	result = close(ctx->ffn);

	ctx->ffn = -1;
	cleanup_context(ctx, -1);
    }

    DebugOut(DEBUG_PROC);

    return result;
}

static void cleanup_context(struct context *ctx, int cur __attribute__((unused)))
{
    DebugIn(DEBUG_PROC);

    if (ctx->ffn > -1 || ctx->dfn > -1 || ctx->cfn > -1) {
	Debug((DEBUG_PROC, "- %s (not yet)\n", __func__));
	return;
    }

    if (ctx->is_client) {
	if (scm_send_done(0))
	    die_when_idle = -1;

	common_data.users_cur--;
	if (common_data.users_cur == 0 && die_when_idle) {
	    Debug((DEBUG_PROC, "exiting -- process out of use\n"));
	    mavis_drop(mcx);
	    logmsg("Terminating, no longer needed.");
	    exit(EX_OK);
	}
    }

    if (ctx->ifn > -1)
	cleanup_ident(ctx, ctx->ifn);

#ifdef WITH_DNS
    if (ctx->reverse)
	Xfree(&ctx->reverse);
    else
	io_dns_cancel(idc, ctx);
#endif				/* WITH_DNS */

#ifdef WITH_SSL
    Xfree(&ctx->certsubj);
#endif

    ctx->pst_valid = 0;

    Xfree(&ctx->ident_buf);
    Xfree(&ctx->ident_user);
    Xfree(&ctx->user);
    Xfree(&ctx->email);
    Xfree(&ctx->vhost);
    Xfree(&ctx->uservhost);
    Xfree(&ctx->visited_dirs);
    if (ctx->auth_in_progress)
	mavis_cancel(mcx, ctx);

#ifdef WITH_ZLIB
    cleanup_zstream(ctx);
#endif

    RB_tree_delete(ctx->filelist);
    Xfree(&ctx->list_path);

    while (io_sched_pop(ctx->io, ctx));

    if (ctx->dirfn > -1)
	close(ctx->dirfn);

    if (ctx->incoming) {
	regfree(ctx->incoming);
	free(ctx->incoming);
    }

    Xfree(&ctx->quota_path);

    buffer_free_all(ctx->cbufi);
    buffer_free_all(ctx->cbufo);
    buffer_free_all(ctx->dbuf);
    buffer_free_all(ctx->dbufi);
    checksum_free(ctx);
    free(ctx);

    set_proctitle(die_when_idle ? ACCEPT_NEVER : ACCEPT_YES);

    DebugOut(DEBUG_PROC);
}

void cleanup(struct context *ctx, int cur __attribute__((unused)))
{
    struct io_context *io = ctx->io;
    int cfn = ctx->cfn;
    int dfn = ctx->dfn;

    Debug((DEBUG_PROC, "+ %s(%d)\n", __func__, cur));

    if (ctx == ctx_spawnd)	// it closes descriptor 0
	scm_spawnd_closed();

    while (io_sched_pop(ctx->io, ctx));

    if (dfn > -1 && io_get_ctx(io, dfn))
	cleanup_data(ctx, dfn);
    if (dfn > -1 && io_get_ctx(io, dfn))	// ctx still has its data connection: a TLS shutdown waits
	cleanup_data_pending_end(ctx);
    if (cfn > -1 && io_get_ctx(io, cfn))
	cleanup_control(ctx, cfn);

    DebugOut(DEBUG_PROC);
}

void cleanup_spawnd(struct context *ctx __attribute__((unused)), int cur __attribute__((unused)))
{
    if (common_data.users_cur == 0) {
	Debug((DEBUG_PROC, "exiting -- process out of use\n"));
	mavis_drop(mcx);
	logmsg("Terminating, no longer needed.");
	exit(EX_OK);
    }
    die_when_idle = -1;
    set_proctitle(ACCEPT_NEVER);
}
