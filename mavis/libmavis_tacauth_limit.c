/*
 * libmavis_tacauth_limit.c
 * Limits MAVIS-TACACS+ failed authentications.
 * (C)2002-2024 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 * 
 * $Id$
 *
 */

#define MAVIS_name "tacauth_limit"

#include "misc/sysconf.h"

#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

#include "misc/io.h"
#include "debug.h"
#include "log.h"
#include "ids.h"
#include "misc/strops.h"
#include "misc/tohex.h"
#include "misc/mymd5.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define MAVIS_CTX_PRIVATE		\
		char *hashdir;		\
		char *hashfile;		\
		char *hashfile_tmp;	\
		int dir;		\
		char *refusal_serial;	\
		u_int blacklist_count;	\
		time_t blacklist_period; \
		uid_t uid;		\
		gid_t gid;		\
		int ids_failed;		\
		uint64_t hashbits;

#include "mavis.h"

#define HAVE_mavis_new
static void mavis_new(mavis_ctx *mcx)
{
    mcx->dir = -1;
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx *mcx)
{
    DebugIn(DEBUG_MAVIS);

    if (!mcx->hashdir)
	logmsg("Warning: %s module lacks directory definition", MAVIS_name);
    else {
	int fn;
	pid_t pid;
	struct mavis_ids ids;
	char *msg = NULL;
	size_t dirlen = strlen(mcx->hashdir);
	while (dirlen > 1 && mcx->hashdir[dirlen - 1] == '/')
	    dirlen--;
	mcx->hashdir[dirlen] = 0;

	// the name of the probe file before the id change: Xcalloc() can log
	mcx->hashfile_tmp = Xcalloc(1, 39 + 1 + 2 * sizeof(pid) + 10 /* safety margin in case I've messed up counting characters */ );
	pid = getpid();
	mcx->hashfile_tmp[35] = '-';
	tohex((u_char *) & pid, sizeof(pid), mcx->hashfile_tmp + 36);
	memcpy(mcx->hashfile_tmp, mcx->hashfile_tmp + 36, 8);

	if (mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	    logmsg("Warning: %s module uses no directory and refuses each AUTH request", MAVIS_name);
	    mcx->ids_failed = 1;
	    Xfree(&mcx->hashdir);
	    Xfree(&mcx->hashfile_tmp);
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_INIT_ERR;
	}

	// the module uses the directory of this check: the file names are relative to mcx->dir
	mcx->dir = mavis_private_dir(MAVIS_name, mcx->hashdir, &msg);

	fn = mcx->dir > -1 ? openat(mcx->dir, mcx->hashfile_tmp, O_CREAT | O_WRONLY | O_NOFOLLOW | O_NONBLOCK, 0600) : -1;
	int err_write = errno;
	if (fn > -1) {
	    close(fn);
	    // without O_EXCL a file that is there opens also in a directory that the module cannot write to
	    if (unlinkat(mcx->dir, mcx->hashfile_tmp, 0) && errno != ENOENT) {
		err_write = errno;
		fn = -1;
	    }
	}
	// log after the restore: syslog() can block
	mavis_ids_restore(&ids);
	if (msg) {
	    logmsg("%s", msg);
	    free(msg);
	}
	if (fn < 0 && mcx->dir > -1) {
	    errno = err_write;
	    logerr("module %s: can't write to directory %s", MAVIS_name, mcx->hashdir);
	}

	if (fn < 0) {
	    if (mcx->dir > -1)
		close(mcx->dir);
	    mcx->dir = -1;
	    Xfree(&mcx->hashdir);
	    Xfree(&mcx->hashfile_tmp);
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_INIT_ERR;
	}
	mcx->hashfile_tmp[2] = '/';
	mcx->hashfile = calloc(1, 39 + 10 /* safety margin, see above */ );
	memcpy(mcx->hashfile, mcx->hashfile_tmp, 3);
    }

    DebugOut(DEBUG_MAVIS);
    return MAVIS_INIT_OK;
}

#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx *mcx, struct sym *sym)
{
    DebugIn(DEBUG_MAVIS);
    mcx->blacklist_period = (time_t) 15 *60;
    mcx->blacklist_count = (u_int) 5;
    mcx->hashbits = (1ULL << AV_A_USER) | (1ULL << AV_A_IPADDR) | (1ULL << AV_A_REALM);

    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_userid:
	    parse_userid(sym, &mcx->uid, &mcx->gid);
	    continue;
	case S_groupid:
	    parse_groupid(sym, &mcx->gid);
	    continue;
	case S_directory:
	    sym_get(sym);
	    parse(sym, S_equal);
	    strset(&mcx->hashdir, sym->buf);
	    sym_get(sym);
	    continue;
	case S_blacklist:
	    sym_get(sym);
	    switch (sym->code) {
	    case S_time:
		sym_get(sym);
		parse(sym, S_equal);
		mcx->blacklist_period = (time_t) parse_int(sym);;
		break;
	    case S_count:
		sym_get(sym);
		parse(sym, S_equal);
		mcx->blacklist_count = (u_int) parse_int(sym);;
		break;
	    default:
		parse_error_expect(sym, S_time, S_count, S_unknown);
	    }
	    continue;
	case S_hash:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->hashbits = 0;
	    do {
		int i = av_attr_token_to_i(sym);
		if (i < 0)
		    parse_error(sym, "%s is not a recognized MAVIS attribute", sym->buf);
		sym_get(sym);
		mcx->hashbits |= (1ULL << i);
	    } while (parse_comma(sym));
	    continue;
	case S_eof:
	case S_closebra:
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_CONF_OK;
	case S_action:
	    mavis_module_parse_action(mcx, sym);
	    continue;
	default:
	    parse_error_expect(sym, S_script, S_userid, S_groupid, S_directory, S_hash, S_action, S_closebra, S_blacklist, S_unknown);
	}
    }
    DebugOut(DEBUG_MAVIS);
}

#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx *mcx)
{
    Xfree(&mcx->hashdir);
    Xfree(&mcx->hashfile);
    Xfree(&mcx->hashfile_tmp);
    if (mcx->dir > -1)
	close(mcx->dir);
    mcx->dir = -1;
    Xfree(&mcx->refusal_serial);
}

static void get_hash(mavis_ctx *mcx, av_ctx *ac, char *buf)
{
    u_char u[16];
    myMD5_CTX m;
    DebugIn(DEBUG_MAVIS);
    myMD5Init(&m);
    uint64_t hashbits = mcx->hashbits;
    for (int i = 0; i < AV_A_ARRAYSIZE; i++) {
	if (hashbits & 1) {
	    // a tag, and a value with its NUL: a missing attribute or a space in a value gives another input
	    char *t = av_get(ac, i);
	    myMD5Update(&m, (u_char *) (t ? "+" : "-"), 1);
	    if (t)
		myMD5Update(&m, (u_char *) t, strlen(t) + 1);
	}
	hashbits >>= 1;
    }
    myMD5Final(u, &m);
    tohex(u, 16, buf);
    DebugOut(DEBUG_MAVIS);
}

// The count is on the first line; the attribute lines after it can make the file longer than buf.
static uint32_t read_count(int fn)
{
    uint32_t i = 0;
    char buf[80];
    ssize_t len = Read(fn, buf, sizeof(buf) - 1);
    if (len > 0) {
	buf[len] = 0;
	sscanf(buf, "count = %u", &i);
    }
    return i;
}

// the module cannot read the count: the limit cannot apply, so the login fails, and mavis_recv_out() does not count it
static int refuse(mavis_ctx *mcx, av_ctx *ac, char *id)
{
    if (id)
	av_setf(ac, AV_A_USER_RESPONSE, "Authentication failure (try again later) [id: %s]", id);
    else
	av_set(ac, AV_A_USER_RESPONSE, "Authentication failure (try again later)");
    av_set(ac, AV_A_RESULT, AV_V_RESULT_FAIL);
    strset(&mcx->refusal_serial, av_get(ac, AV_A_SERIAL));
    DebugOut(DEBUG_MAVIS);
    return MAVIS_FINAL;
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx *mcx, av_ctx **ac)
{
    int fn;

    DebugIn(DEBUG_MAVIS);
    // a refusal that "script interim" kept away from mavis_recv_out() ends with the next request
    Xfree(&mcx->refusal_serial);
    if (!mcx->hashfile && !mcx->ids_failed)
	return MAVIS_DOWN;
    char *t = av_get(*ac, AV_A_TYPE);
    if (!t || strcmp(t, AV_V_TYPE_TACPLUS))
	return MAVIS_DOWN;
    t = av_get(*ac, AV_A_TACTYPE);
    if (!t || strcmp(t, AV_V_TACTYPE_AUTH))
	return MAVIS_DOWN;
    // the init could not change to the ids of the module user
    if (mcx->ids_failed)
	return refuse(mcx, *ac, NULL);

    get_hash(mcx, *ac, mcx->hashfile + 3);
    mcx->hashfile[0] = mcx->hashfile[3];
    mcx->hashfile[1] = mcx->hashfile[4];
    struct mavis_ids ids;
    char *msg = NULL;
    if (mavis_ids_switch(mcx->uid, mcx->gid, &ids))
	return refuse(mcx, *ac, mcx->hashfile + 3);
    fn = mavis_private_file(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, &msg);
    int res = MAVIS_DOWN;
    int banned = 0;
    long remaining = 0;
    if (fn > -1) {
	struct stat st = { 0 };
	if (!fstat(fn, &st) && (st.st_mtime + mcx->blacklist_period < io_now.tv_sec)) {
	    unlinkat(mcx->dir, mcx->hashfile, 0);	// blacklist period expired
	} else if (read_count(fn) >= mcx->blacklist_count) {
	    banned = 1;
	    remaining = (long) (st.st_mtime + mcx->blacklist_period - io_now.tv_sec);
	}
	close(fn);
    }
    mavis_ids_restore(&ids);
    if (msg) {
	logmsg("%s", msg);
	free(msg);
    }
    // the av_*() calls after the restore: they can write debug output
    if (banned) {
	av_setf(*ac, AV_A_USER_RESPONSE, "Authentication failure (banned for another %ld seconds) [id: %s]", remaining, mcx->hashfile + 3);
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_FAIL);
	// the serial, not a flag: "skip" in "script interim" can keep the refusal away from mavis_recv_out()
	strset(&mcx->refusal_serial, av_get(*ac, AV_A_SERIAL));
	res = MAVIS_FINAL;
    }

    DebugOut(DEBUG_MAVIS);
    return res;
}

#define HAVE_mavis_recv_out
static int mavis_recv_out(mavis_ctx *mcx, av_ctx **ac)
{
    char *serial = av_get(*ac, AV_A_SERIAL);
    if (mcx->refusal_serial && serial && !strcmp(mcx->refusal_serial, serial)) {
	Xfree(&mcx->refusal_serial);
	return MAVIS_DOWN;
    }

    if (!mcx->hashdir)
	return MAVIS_DOWN;

    DebugIn(DEBUG_MAVIS);

    char *t = av_get(*ac, AV_A_TYPE);
    if (!t || strcmp(t, AV_V_TYPE_TACPLUS))
	return MAVIS_DOWN;
    t = av_get(*ac, AV_A_TACTYPE);
    if (!t || strcmp(t, AV_V_TACTYPE_AUTH))
	return MAVIS_DOWN;

    get_hash(mcx, *ac, mcx->hashfile + 3);
    mcx->hashfile[0] = mcx->hashfile[3];
    mcx->hashfile[1] = mcx->hashfile[4];

    t = av_get(*ac, AV_A_RESULT);
    if (!t)
	return MAVIS_DOWN;

    if (!strcmp(t, AV_V_RESULT_OK)) {
	struct mavis_ids ids;
	char *msg = NULL;
	// the checks compare with the effective uid; without the ids of the module user, the count stays
	if (!mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	    if (!mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, 0, &msg))
		unlinkat(mcx->dir, mcx->hashfile, 0);
	    mavis_ids_restore(&ids);
	    if (msg) {
		logmsg("%s", msg);
		free(msg);
	    }
	}
	return MAVIS_DOWN;
    }

    if (strcmp(t, AV_V_RESULT_FAIL))
	return MAVIS_DOWN;

    mcx->hashfile_tmp[0] = mcx->hashfile[3];
    mcx->hashfile_tmp[1] = mcx->hashfile[4];
    memcpy(mcx->hashfile_tmp + 3, mcx->hashfile + 3, 32);

    // the values before the switch: av_get() can write debug output
    char *val[AV_A_ARRAYSIZE];
    uint64_t hashbits = mcx->hashbits;
    for (int j = 0; j < AV_A_ARRAYSIZE; j++, hashbits >>= 1)
	val[j] = (hashbits & 1) ? av_get(*ac, j) : NULL;

    struct mavis_ids ids;
    char *msg = NULL;
    // without the ids of the module user, the count does not change
    if (mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	DebugOut(DEBUG_MAVIS);
	return MAVIS_DOWN;
    }

    int private = !mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, 1, &msg);
    int fn = private ? mavis_private_file(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, &msg) : -1;
    uint32_t i = 0;
    if (fn > -1) {
	i = read_count(fn);
	close(fn);
    }
    // a file that is already there keeps its owner and mode
    if (private)
	unlinkat(mcx->dir, mcx->hashfile_tmp, 0);
    fn = private ? openat(mcx->dir, mcx->hashfile_tmp, O_CREAT | O_EXCL | O_WRONLY, 0600) : -1;
    if (fn > -1) {
	i++;
	char buf[80];
	int len = snprintf(buf, sizeof(buf), "count = %u\n", i);
	UNUSED_RESULT(Write(fn, buf, len));
	for (int j = 0; j < AV_A_ARRAYSIZE; j++)
	    if (val[j]) {
		struct iovec iov[4] = {
		    {.iov_base = av_char[j].name,.iov_len = strlen(av_char[j].name) },
		    {.iov_base = " = ",.iov_len = 3 },
		    {.iov_base = val[j],.iov_len = strlen(val[j]) },
		    {.iov_base = "\n",.iov_len = 1 }
		};
		UNUSED_RESULT(Writev(fn, iov, 4));
	    }
	close(fn);
	renameat(mcx->dir, mcx->hashfile_tmp, mcx->dir, mcx->hashfile);
    }

    mavis_ids_restore(&ids);
    if (msg) {
	logmsg("%s", msg);
	free(msg);
    }

    DebugOut(DEBUG_MAVIS);
    return MAVIS_DOWN;
}

#include "mavis_glue.c"
