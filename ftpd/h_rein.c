/*
 * h_rein.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#ifdef WITH_SSL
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

    ctx->use_tls_d = 0;
    ctx->protected_buffer_size = -1;

    io_set_cb_e(ctx->io, cur, (void *) cleanup_control);
    io_set_cb_h(ctx->io, cur, (void *) cleanup_control);

    // h_rein() computed the rules with TLS: compute them again without it, and keep a logout of that computation
    u_int bye = ctx->banner_bye;
    acl_calc(ctx);
    if (bye)
	ctx->banner_bye = 1;
    print_banner(ctx);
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

/* the failed login delay of auth_cancel(): no output before it ends */
static void desslify_delayed(struct context *ctx, int cur __attribute__((unused)))
{
    io_sched_pop(ctx->io, ctx);
    desslify(ctx, ctx->cfn);
}
#endif				/* WITH_SSL */

void h_rein(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    // a pending command gets its final reply now: no callback may run for it after REIN
    int listing = list_end(ctx);
    if (listing & LIST_END_STAT)
	reply(ctx, ctx->stat_reply);	// the last line of the multiline STAT reply
    int file_work = file_work_end(ctx);
    if (file_work || (listing & LIST_END_DATA) || ctx->transfer_in_progress)
	reply(ctx, MSG_451_Command_ended);
    int auth_ended = auth_cancel(ctx);
    cleanup_file(ctx, ctx->ffn);
#ifdef WITH_SSL
    if (ctx->ssl_d) {
	SSL_free(ctx->ssl_d);
	ctx->ssl_d = NULL;
    }
#endif				/* WITH_SSL */
    cleanup_data(ctx, ctx->dfn);
    Xfree(&ctx->user);
    Xfree(&ctx->email);
    Xfree(&ctx->vhost);
    Xfree(&ctx->uservhost);
    Xfree(&ctx->visited_dirs);
    Xfree(&ctx->quota_path);	// the quota of the next user comes from its own MAVIS answer
    ctx->quota_limit = 0;
    ctx->quota_ondisk = 0;
    ctx->dbuf = buffer_free_all(ctx->dbuf);
    if (ctx->incoming) {
	regfree(ctx->incoming);
	free(ctx->incoming);
	ctx->incoming = NULL;
    }

    ctx->multiline_banners = 1;
    ctx->real = ctx->anonymous = 0;
    ctx->outgoing_data = ctx->use_ascii = 1;
    ctx->io_offset = 0;
    ctx->io_offset_start = 0;
    ctx->io_offset_end = -1;
    ctx->state = ST_conn;
    ctx->uid = -1;
    ctx->gid = -1;
    ctx->mlst_facts = MLST_fact_size | MLST_fact_modify | MLST_fact_type | MLST_fact_unique | MLST_fact_perm;

    ctx->pst_valid = 0;
    ctx->mode = 's';
    // the data connection settings of a new connection: no EPSV ALL, and the default data port
    ctx->epsv_all = 0;
    ctx->sa_d_remote = ctx->sa_c_remote;

    ctx->md_method_hash = ctx->md_method_checksum = md_method_find(md_methods, "SHA-1");
    if (!ctx->md_method_hash)
	ctx->md_method_hash = ctx->md_method_checksum = md_method_find(md_methods, "MD5");

    acl_calc(ctx);

#ifdef WITH_SSL
    if (!ctx->ssl_c || ctx->use_tls_c) {	/* no TLS or implicit TLS via port */
	if (!ctx->ssl_c) {	// after CCC: no data protection, as after desslify()
	    data_protection_set(ctx, 0);
	    ctx->protected_buffer_size = -1;
	} else {		// implicit TLS: the data protection of the connection start
	    data_protection_set(ctx, 1);
	    ctx->protected_buffer_size = -1;
	}
	print_banner(ctx);
    } else if (auth_ended) {
	// desslify() writes at once, so it waits for the end of the delay; no command runs before the TLS end
	drop_input(ctx);
	io_clr_i(ctx->io, ctx->cfn);
	io_clr_o(ctx->io, ctx->cfn);
	io_sched_add(ctx->io, ctx, (void *) desslify_delayed, ctx->authfailures, 0);
	auth_ended = 0;
    } else
	desslify(ctx, ctx->cfn);
#else				/* WITH_SSL */
    print_banner(ctx);
#endif				/* WITH_SSL */
    if (auth_ended)
	auth_failure_delay(ctx);

    DebugOut(DEBUG_COMMAND);
}
