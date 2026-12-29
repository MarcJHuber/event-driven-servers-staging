/*
 * h_stor.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

static void skipbytes_mapped(struct context *ctx, int cur __attribute__((unused)))
{
    off_t ro = ctx->io_offset, off = 0, pos = ctx->offset;

    DebugIn(DEBUG_BUFFER);


    ctx->rest_scan = 0;	// each exit below ends the scan; the renewal sets it again
    if (chunk_get(ctx, NULL)) {
	io_sched_pop(ctx->io, ctx);
	ctx->dbufi = buffer_free_all(ctx->dbufi);
	ctx->remaining = 0, ctx->offset = 0;
	reply(ctx, MSG_451_Internal_error);
	cleanup_file(ctx, ctx->ffn);
	cleanup_data(ctx, ctx->dfn);	// last: it can free ctx
    } else {
	if (chunk_remaining(ctx)) {
	    char *u = ctx->chunk_start;
	    char lastchar = ctx->lastchar;
	    size_t len = MIN(ctx->chunk_length, (size_t) bufsize);
	    char *ul = u + len;

	    for (off = 0; ro && u < ul; ro--, off++, lastchar = *u++)
		if (*u == '\n' && lastchar != '\r') {
		    // the restart point is between the CR and the LF of the line end: the upload starts with the LF
		    if (ro == 1) {
			ro = 0;
			break;
		    }
		    ro--;
		}

	    ctx->lastchar = lastchar;
	    // ctx->offset is the file offset after the data that was read
	    pos = ctx->offset - (off_t) buffer_getlen(ctx->dbufi) + off;
	    chunk_release(ctx, len);
	}

	if (!chunk_remaining(ctx))
	    ro = 0;

	if (!ro) {
	    ctx->dbufi = buffer_free_all(ctx->dbufi);
	    lseek(ctx->ffn, pos, SEEK_SET);
	    // the upload decoder has read no byte yet: a CR in the file is no CR of the upload
	    ctx->lastchar = 0;
	    ctx->remaining = 0, ctx->offset = 0;

	    if (ctx->dfn > -1 && io_get_cb_i(ctx->io, ctx->dfn) == (void *) socket2buffer) {
		/* already connected */
		io_clr_o(ctx->io, ctx->dfn);
		io_set_i(ctx->io, ctx->dfn);
	    }
	    io_sched_pop(ctx->io, ctx);
	} else {
	    ctx->rest_scan = 1;
	    io_sched_renew_proc(ctx->io, ctx, (void *) skipbytes);
	}

	ctx->io_offset = ro;
    }

    DebugOut(DEBUG_BUFFER);
}

SIGBUS_GUARD(skipbytes, skipbytes_mapped)

static void strrandom(char *s, int len)
{
    static const char c[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    int i;

    for (i = 0; i < len - 1; i++)
	s[i] = c[arc4random_uniform(sizeof(c) - 1)];
    s[len - 1] = 0;
}

static int myopen(int dirfd, char *pathname, int flags, mode_t mode, int stou)
{
    if (stou) {
	int fn, tries = 0;
	char *p = pathname;
	for (; *p; p++);
	if (p - pathname > 5) {
	    p -= 6;
	    do {
		strrandom(p, 7);	// the six X of "stou.XXXXXX"
		fn = openat(dirfd, pathname, flags, mode);
		if (fn > -1)
		    return fn;
	    }
	    while (++tries < 100 && fn < 0 && errno == EEXIST);
	}
	return -1;
    }
    return openat(dirfd, pathname, flags, mode);
}

/* the open of an upload; an anonymous upload creates as the owner of the upload directory, and only the create */
static int open_upload(struct context *ctx, char *path, int dirfd, char *name, struct stat *st, int flags, int stou)
{
    int f, e;

    if (!ctx->anonymous)
	return myopen(dirfd, name, flags, ctx->chmod_filemask | (0644 & ~ctx->umask), stou);
    if (!check_incoming(ctx, path, st, 077) || ids_owner(ctx, st)) {
	errno = EACCES;
	return -1;
    }
    f = myopen(dirfd, name, flags, ctx->chmod_filemask | (0644 & ~ctx->umask), stou);
    e = errno;
    ids_session(ctx);
    errno = e;
    return f;
}

static void h_xstor(struct context *ctx, char *arg, int flags)
{
    char *t, *name;
    int f = -1, dirfd = -1;
    struct stat st;
    int stou = 0;
    char tbuf[] = "stou.XXXXXX";

    DebugIn(DEBUG_COMMAND);

    if (FILE_STATE_BUSY(ctx)) {
	reply(ctx, MSG_501_Transfer_in_progress);
	DebugOut(DEBUG_COMMAND);
	return;
    }

    ctx->outgoing_data = 0;
    if (ctx->dfn > -1 && io_get_cb_i(ctx->io, ctx->dfn) == (void *) accept_data) {
	io_set_i(ctx->io, ctx->dfn);
	io_clr_o(ctx->io, ctx->dfn);
	io_set_cb_e(ctx->io, ctx->dfn, (void *) data_open_failed);
	io_set_cb_h(ctx->io, ctx->dfn, (void *) data_open_failed);
    }

    quota_add(ctx, 0);

    if (ctx->quota_path && (ctx->quota_ondisk >= ctx->quota_limit)) {
	reply(ctx, MSG_451_quota_exceeded);
	logmsg("%s: quota limit reached", ctx->user);
	DebugOut(DEBUG_COMMAND);
	return;
    }

    if (!arg) {
	stou = -1;
	arg = tbuf;
    }

    if (acl_binary_only(ctx, arg, (t = buildpath(ctx, arg)))) {
	reply(ctx, MSG_504_no_ascii);
	cleanup_data_reuse(ctx, ctx->dfn);
	DebugOut(DEBUG_COMMAND);
	return;
    }

    st.st_size = 0;

    if (t && acl_set_umask(ctx, arg, t))
	t = NULL, errno = EACCES;

    if (ctx->anonymous || stou)
	flags |= O_EXCL;

    if (t && (dirfd = pickyat(ctx, t, PICKY_PARENT, &st, &name)) > -1 &&
	(f = open_upload(ctx, t, dirfd, name, &st, O_RDWR | O_CREAT | O_LARGEFILE | O_NOFOLLOW | (flags & ~O_TRUNC), stou)) > -1) {

	close(dirfd);
	fcntl(f, F_SETFD, FD_CLOEXEC);

	/* the size of the opened file before O_TRUNC */
	if (fstat(f, &st) || ((flags & O_TRUNC) && ftruncate(f, 0))) {
	    reply(ctx, MSG_550_Permission_denied);
	    close(f);
	    cleanup_data_reuse(ctx, ctx->dfn);
	    DebugOut(DEBUG_COMMAND);
	    return;
	}
	ctx->quota_filesize_before_stor = st.st_size;
	ctx->quota_update_on_close = 1;

	if (ctx->dfn < 0)
	    connect_port(ctx);

	if (ctx->dfn < 0) {
	    reply(ctx, MSG_431_Opening_datacon_failed);
	    close(f);
	    ctx->dbuf = buffer_free_all(ctx->dbuf);
	    DebugOut(DEBUG_COMMAND);
	    return;
	}

	ctx->ffn = f;
	if (strlen(t) >= sizeof(ctx->filename)) {
	    logerr("buffer too small in %s:%d (%s/%s)", __FILE__, __LINE__, ctx->user, t);
	    reply(ctx, MSG_551_Internal_error);
	    close(f);
	    cleanup(ctx, ctx->dfn);
	    ctx->dbuf = buffer_free_all(ctx->dbuf);
	    DebugOut(DEBUG_COMMAND);
	    return;
	}
	strcpy(ctx->filename, t);
	ctx->filesize = 0;
	ctx->bytecount = 0;

	if (io_get_cb_i(ctx->io, ctx->dfn) == (void *) socket2buffer || is_connected(ctx->dfn)) {
	    if (stou)
		replyf(ctx, "125 FILE: %s\r\n", ctx->filename + ctx->rootlen);
	    else
		replyf(ctx, MSG_125_Starting_dc, ctx->use_ascii ? "ASCII" : "BINARY", open_data_tls(ctx));
	} else {
	    if (stou)
		replyf(ctx, "150 FILE: %s\r\n", ctx->filename + ctx->rootlen);
	    else
		replyf(ctx, MSG_150_Opening_dc, ctx->use_ascii ? "ASCII" : "BINARY", ctx->use_tls_d ? "TLS " : "");
	}

	ctx->transfer_in_progress = 1;

	if (ctx->io_offset) {
	    if (ctx->use_ascii) {
		ctx->offset = 0;
		ctx->remaining = st.st_size;
		ctx->rest_scan = 1;
		io_sched_add(ctx->io, ctx, (void *) skipbytes, 0, 0);
#ifdef WITH_MMAP
		if (use_mmap)
		    ctx->iomode = IOMODE_mmap;
		else
#endif
		    ctx->iomode = IOMODE_read, ctx->iomode_fixed = 1;
	    } else {
		lseek(f, ctx->io_offset, SEEK_SET);
		ctx->io_offset = 0;
	    }
	}

	if (io_get_cb_i(ctx->io, ctx->dfn) == (void *) socket2buffer) {
	    /* already connected; skipbytes() enables the input after the restart point */
	    io_clr_o(ctx->io, ctx->dfn);
	    if (ctx->rest_scan)
		io_clr_i(ctx->io, ctx->dfn);
	    else
		io_set_i(ctx->io, ctx->dfn);
	}

	ctx->transferstart = io_now.tv_sec;
	ctx->count_files++;
    } else {
	if (stou && errno == EEXIST)
	    reply(ctx, MSG_451_unique_file_failure);
	else
	    reply(ctx, MSG_550_Permission_denied);
	if (dirfd > -1)
	    close(dirfd);
	cleanup_data_reuse(ctx, ctx->dfn);
    }

    DebugOut(DEBUG_COMMAND);
}

void h_stor(struct context *ctx, char *arg)
{
    DebugIn(DEBUG_COMMAND);
    h_xstor(ctx, arg, (ctx->io_offset ? 0 : O_TRUNC));
    DebugOut(DEBUG_COMMAND);
}

void h_stou(struct context *ctx, char *arg __attribute__((unused)))
{
    DebugIn(DEBUG_COMMAND);
    if (!FILE_STATE_BUSY(ctx))
	ctx->io_offset = 0;
    h_xstor(ctx, NULL, O_TRUNC);
    DebugOut(DEBUG_COMMAND);
}

void h_appe(struct context *ctx, char *arg)
{
    DebugIn(DEBUG_COMMAND);
    if (!FILE_STATE_BUSY(ctx))
	ctx->io_offset = 0;
    h_xstor(ctx, arg, O_APPEND);
    DebugOut(DEBUG_COMMAND);
}
