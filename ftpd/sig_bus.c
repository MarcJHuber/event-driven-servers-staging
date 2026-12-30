/*
 * sig_bus.c
 * (C)2001-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "misc/sysconf.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#include "headers.h"

/* the end of the file work after a SIGBUS in its mapped file (SIGBUS_GUARD()) */
void sigbus_end(struct context *ctx)
{
    logmsg("caught SIGBUS (%s)", ctx->filename);
    ctx->dbuf = buffer_free_all(ctx->dbuf);
    ctx->dbufi = buffer_free_all(ctx->dbufi);
    ctx->chunk_start = NULL;
    ctx->chunk_length = 0;
    ctx->remaining = 0;
    if (ctx->dfn > -1 && ctx->transfer_in_progress)
	data_failed(ctx, ctx->dfn);	// 451; no TLS shutdown after the interrupted write
    else
	cleanup_file(ctx, ctx->ffn);	// HASH or SIZE gets its 451 here
}

/* the fault address is in a mapped file buffer of the session */
static int in_mapped_file(struct context *ctx, char *addr)
{
    struct buffer *chains[] = { ctx->dbufi, ctx->dbuf };
    for (int i = 0; i < 2; i++)
	for (struct buffer *b = chains[i]; b; b = b->next)
	    if (b->mmapped && addr >= b->buf && addr < b->buf + b->size)
		return -1;
    return 0;
}

static void catchbus(int sig __attribute__((unused)), siginfo_t *si, void *uc __attribute__((unused)))
{
    struct context *ctx = sigbus_ctx;
    // not a fault in a mapped file of the running read (for example kill): the default action ends the process
    if (!ctx || si->si_code <= 0 || !in_mapped_file(ctx, si->si_addr)) {
	signal(SIGBUS, SIG_DFL);
	raise(SIGBUS);
	return;
    }
    siglongjmp(sigbus_jmpbuf, 1);
}

void setup_sig_bus()
{
    struct sigaction sa = {.sa_sigaction = catchbus,.sa_flags = SA_SIGINFO };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS, &sa, NULL);
}
