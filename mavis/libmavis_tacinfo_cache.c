/*
 * libmavis_tacinfo_cache.c
 * Caches MAVIS-TACACS+ authentication results to disk for later authorizations.
 * (C)2002-2024 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 * 
 * $Id$
 *
 */

#define MAVIS_name "tacinfo_cache"

#include "misc/sysconf.h"

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdint.h>
#include <sysexits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>

#include "misc/io.h"
#include "debug.h"
#include "log.h"
#include "ids.h"
#include "misc/strops.h"
#include "misc/tohex.h"
#include "misc/mymd5.h"
#include "misc/rb.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define MAVIS_CTX_PRIVATE		\
		char *hashdir;		\
		char *hashfile;		\
		char *hashfile_tmp;	\
		int dir;		\
		dev_t dir_dev;		\
		ino_t dir_ino;		\
		rb_tree_t *pending;	\
		struct pending *pending_first;	\
		struct pending *pending_last;	\
		u_int pending_count;	\
		int user_cache_timeout;	\
		int device_cache_timeout;	\
		int dacl_cache_timeout;	\
		int mab_cache_timeout;	\
		uid_t uid;		\
		gid_t gid;		\
		uint64_t hashbits;

#include "mavis.h"

// the request of an app_ctx that went down the chain, with its file name; an app_ctx has one request at a time
// the attributes that make an answer the answer of this request; tac_plus-ng refuses an answer that differs in them
static const int identity[] = { AV_A_TYPE, AV_A_USER, AV_A_TACTYPE, AV_A_TIMESTAMP, AV_A_SERIAL };
#define IDENTITY_COUNT (sizeof(identity) / sizeof(identity[0]))

// "xx/<32 hex digits>.t" and its NUL
#define TAINT_NAME_SIZE 38
// the content of a taint file: a random generation in hex digits
#define TAINT_GEN_LEN 32

struct pending {
    uintptr_t app_ctx;		// an integer: the app_ctx can be gone
    char *identity[IDENTITY_COUNT];
    char hash[33];
    int user_expired;		// an INFO request with a user file older than "user cache timeout"
    char taint[TAINT_NAME_SIZE];
    int no_write;		// the module could not read the taint file
    struct pending *prev;
    struct pending *next;
};

// answers that never reach mavis_recv_out() (NOTFOUND, a timeout, "skip" in "script interim") leave entries
#define PENDING_MAX 16384

static int pending_cmp(const void *a, const void *b)
{
    uintptr_t x = ((struct pending *) a)->app_ctx, y = ((struct pending *) b)->app_ctx;
    return (x > y) - (x < y);
}

static void pending_free(void *payload)
{
    struct pending *p = payload;
    for (size_t i = 0; i < IDENTITY_COUNT; i++)
	free(p->identity[i]);
    free(p);
}

static void pending_remove(mavis_ctx *mcx, struct pending *p)
{
    if (p->prev)
	p->prev->next = p->next;
    else
	mcx->pending_first = p->next;
    if (p->next)
	p->next->prev = p->prev;
    else
	mcx->pending_last = p->prev;
    mcx->pending_count--;
    RB_search_and_delete(mcx->pending, p);
}

static struct pending *pending_lookup(mavis_ctx *mcx, void *app_ctx)
{
    struct pending key = {.app_ctx = (uintptr_t) app_ctx };
    return RB_lookup(mcx->pending, &key);
}

static struct pending *pending_add(mavis_ctx *mcx, av_ctx *ac, char *hash, char *taint, int no_write)
{
    if (mcx->pending_count >= PENDING_MAX)
	pending_remove(mcx, mcx->pending_first);
    struct pending *p = Xcalloc(1, sizeof(struct pending));
    p->app_ctx = (uintptr_t) ac->app_ctx;
    for (size_t i = 0; i < IDENTITY_COUNT; i++)
	if (av_get(ac, identity[i]))
	    p->identity[i] = Xstrdup(av_get(ac, identity[i]));
    memcpy(p->hash, hash, 32);
    memcpy(p->taint, taint, TAINT_NAME_SIZE);
    p->no_write = no_write;
    p->prev = mcx->pending_last;
    if (mcx->pending_last)
	mcx->pending_last->next = p;
    else
	mcx->pending_first = p;
    mcx->pending_last = p;
    mcx->pending_count++;
    RB_insert(mcx->pending, p);
    return p;
}

enum pending_match { PENDING_NONE, PENDING_OTHER, PENDING_SAME };

static enum pending_match pending_match(struct pending *p, av_ctx *ac)
{
    if (!p)
	return PENDING_NONE;
    for (size_t i = 0; i < IDENTITY_COUNT; i++) {
	char *a = av_get(ac, identity[i]);
	if ((a || p->identity[i]) && (!a || !p->identity[i] || strcmp(a, p->identity[i])))
	    return PENDING_OTHER;
    }
    return PENDING_SAME;
}

// the file name and the taint file name of the request of this app_ctx; PENDING_OTHER if the answer differs in its identity
static enum pending_match pending_take(mavis_ctx *mcx, av_ctx *ac, char *hash, char *taint, int *no_write)
{
    struct pending *p = pending_lookup(mcx, ac->app_ctx);
    enum pending_match match = pending_match(p, ac);
    if (match == PENDING_NONE)
	return match;
    memcpy(hash, p->hash, 32);
    memcpy(taint, p->taint, TAINT_NAME_SIZE);
    *no_write = p->no_write;
    pending_remove(mcx, p);
    return match;
}

// the taint files that this process could not write, for all instances of the module (realms can share a directory)
static rb_tree_t *taint_failed = NULL;
static int taint_failed_full = 0;

struct taint_key {
    dev_t dev;			// of the cache directory
    ino_t ino;
    char taint[TAINT_NAME_SIZE];
};

static int taint_failed_cmp(const void *a, const void *b)
{
    const struct taint_key *x = a, *y = b;
    if (x->dev != y->dev)
	return (x->dev > y->dev) - (x->dev < y->dev);
    if (x->ino != y->ino)
	return (x->ino > y->ino) - (x->ino < y->ino);
    return strcmp(x->taint, y->taint);
}

static struct taint_key *taint_key(mavis_ctx *mcx, char *taint, struct taint_key *key)
{
    memset(key, 0, sizeof(struct taint_key));
    key->dev = mcx->dir_dev;
    key->ino = mcx->dir_ino;
    memcpy(key->taint, taint, TAINT_NAME_SIZE);
    return key;
}

static int taint_failed_has(mavis_ctx *mcx, char *taint)
{
    struct taint_key key;
    return taint_failed_full || RB_lookup(taint_failed, taint_key(mcx, taint, &key));
}

#define HAVE_mavis_cancel_in
static int mavis_cancel_in(mavis_ctx *mcx, void *app_ctx)
{
    struct pending *p = pending_lookup(mcx, app_ctx);
    if (p)
	pending_remove(mcx, p);
    return MAVIS_DOWN;
}

#define HAVE_mavis_new
static void mavis_new(mavis_ctx *mcx)
{
    mcx->dir = -1;
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx *mcx)
{
    DebugIn(DEBUG_MAVIS);

    if (!mcx->pending)
	mcx->pending = RB_tree_new(pending_cmp, pending_free);
    if (!taint_failed)
	taint_failed = RB_tree_new(taint_failed_cmp, free);
    if (!mcx->pending || !taint_failed) {
	logerr("module %s: RB_tree_new", MAVIS_name);
	exit(EX_OSERR);
    }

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
	    logmsg("Warning: %s module uses no directory", MAVIS_name);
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
	struct stat st;
	if (fn > -1 && fstat(mcx->dir, &st)) {
	    logerr("module %s: can't use directory %s", MAVIS_name, mcx->hashdir);
	    fn = -1;
	} else if (fn > -1) {
	    mcx->dir_dev = st.st_dev;
	    mcx->dir_ino = st.st_ino;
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
    mcx->user_cache_timeout = 120;
    mcx->device_cache_timeout = 60;
    mcx->dacl_cache_timeout = 60;
    mcx->mab_cache_timeout = 60;
    mcx->hashbits =
	(1ULL << AV_A_USER) | (1ULL << AV_A_IPADDR) | (1ULL << AV_A_REALM) | (1ULL << AV_A_SERVERIP) | (1ULL << AV_A_CERTSUBJ) | (1ULL << AV_A_CERTDATA);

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
	case S_user:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    if (sym->code == S_none) {
		// -1: no limit
		mcx->user_cache_timeout = -1;
		sym_get(sym);
		continue;
	    }
	    if (*sym->buf == '-')
		parse_error(sym, "user cache timeout must be 0 or more seconds, or none");
	    mcx->user_cache_timeout = parse_int(sym);
	    continue;
	case S_device:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->device_cache_timeout = parse_int(sym);
	    continue;
	case S_dacl:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->dacl_cache_timeout = parse_int(sym);
	    continue;
	case S_endpoint:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->mab_cache_timeout = parse_int(sym);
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
	    parse_error_expect(sym, S_script, S_userid, S_groupid, S_directory, S_action, S_closebra, S_user, S_device, S_dacl, S_endpoint,
			       S_hash, S_unknown);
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
    if (mcx->pending)
	RB_tree_delete(mcx->pending);
    mcx->pending = NULL;
    mcx->pending_first = mcx->pending_last = NULL;
    mcx->pending_count = 0;
}

// gen: the generation of the user from the taint file, empty without one
static void get_hash(mavis_ctx *mcx, av_ctx *ac, char *gen, char *buf)
{
    u_char u[16];
    myMD5_CTX m;
    DebugIn(DEBUG_MAVIS);
    myMD5Init(&m);
    // the NUL is part of the salt; no C string key field of an older version gives this MD5 input
    static const char salt[] = "tacinfo_cache 3";
    myMD5Update(&m, (u_char *) salt, sizeof(salt));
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
    char *tactype = av_get(ac, AV_A_TACTYPE);
    if (tactype && !strcmp(tactype, AV_V_TACTYPE_MAB))
	myMD5Update(&m, AV_V_TACTYPE_MAB, sizeof(AV_V_TACTYPE_MAB) - 1);
    // a new generation gives each file of the user a new name: the old files are not read again
    if (*gen) {
	myMD5Update(&m, (u_char *) "\n", 1);
	myMD5Update(&m, (u_char *) gen, TAINT_GEN_LEN);
    }
    myMD5Final(u, &m);
    tohex(u, 16, buf);
    DebugOut(DEBUG_MAVIS);
}

// the taint file "xx/<hash>.t" of the user of a request; its own salt keeps it apart from the cache file names
static void taint_name(av_ctx *ac, char *buf)
{
    u_char u[16];
    myMD5_CTX m;
    myMD5Init(&m);
    static const char salt[] = "tacinfo_cache taint";
    myMD5Update(&m, (u_char *) salt, sizeof(salt));
    char *user = av_get(ac, AV_A_USER);
    if (user)
	myMD5Update(&m, (u_char *) user, strlen(user));
    myMD5Final(u, &m);
    tohex(u, 16, buf + 3);
    buf[0] = buf[3];
    buf[1] = buf[4];
    buf[2] = '/';
    memcpy(buf + 35, ".t", 3);
}

// with the ids of the module user, no log call (see msg of mavis_private_file()); the generation of the user into gen (empty
// without a taint file), -1 if not known
static int taint_get(mavis_ctx *mcx, char *taint, char *gen, char **msg)
{
    *gen = 0;
    if (taint_failed_has(mcx, taint))
	return -1;
    int fn = mavis_private_file(MAVIS_name, mcx->hashdir, mcx->dir, taint, msg);
    if (fn < 0) {
	// missing: no subdirectory, or no file in a subdirectory that passes the checks
	struct stat st;
	char subdir[3] = { taint[0], taint[1], 0 };
	if (fstatat(mcx->dir, subdir, &st, AT_SYMLINK_NOFOLLOW))
	    return errno == ENOENT ? 0 : -1;
	if (mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, taint, 0, msg))
	    return -1;
	return (fstatat(mcx->dir, taint, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT) ? 0 : -1;
    }
    ssize_t len = Read(fn, gen, TAINT_GEN_LEN + 1);
    close(fn);
    if (len != TAINT_GEN_LEN || memchr(gen, 0, TAINT_GEN_LEN)) {
	*gen = 0;
	return -1;
    }
    gen[TAINT_GEN_LEN] = 0;
    return 0;
}

// with the ids of the module user, no log call (see msg of mavis_private_subdir()); gen as the new generation of the user
static int taint_write(mavis_ctx *mcx, char *taint, char *gen, char **msg)
{
    if (mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, taint, 1, msg))
	return -1;
    // "xx/<hash>-<generation>": a new name for each write, so a write of another process does not use it
    char tmp[TAINT_NAME_SIZE + TAINT_GEN_LEN];
    snprintf(tmp, sizeof(tmp), "%.35s-%s", taint, gen);
    int res = -1;
    int fn = openat(mcx->dir, tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
    if (fn > -1) {
	res = (Write(fn, gen, TAINT_GEN_LEN) != TAINT_GEN_LEN);
	if (close(fn))
	    res = -1;
	if (!res)
	    res = renameat(mcx->dir, tmp, mcx->dir, taint);
	if (res) {
	    int e = errno;
	    unlinkat(mcx->dir, tmp, 0);
	    errno = e;
	}
    }
    return res ? -1 : 0;
}

// a taint that is not in the file stays in this process: no cache for the user until a later write of the file
static void taint_set(mavis_ctx *mcx, char *taint)
{
    struct taint_key key;
    void *failed = RB_lookup(taint_failed, taint_key(mcx, taint, &key));
    u_char r[TAINT_GEN_LEN / 2];
    char gen[TAINT_GEN_LEN + 1];
    int res = -1;
    if (random_bytes(r, sizeof(r)))
	logerr("module %s: no random bytes for %s/%s", MAVIS_name, mcx->hashdir, taint);
    else {
	tohex(r, sizeof(r), gen);
	struct mavis_ids ids;
	char *msg = NULL;
	int e;
	// without the ids of the module user, the write fails: the taint stays in this process
	if (mavis_ids_switch(mcx->uid, mcx->gid, &ids))
	    e = errno;
	else {
	    res = taint_write(mcx, taint, gen, &msg);
	    e = errno;
	    // log after the restore: syslog() can block
	    mavis_ids_restore(&ids);
	}
	if (msg) {
	    logmsg("%s", msg);
	    free(msg);
	}
	errno = e;
    }
    if (!res) {
	if (failed)
	    RB_search_and_delete(taint_failed, &key);
	return;
    }
    logerr("module %s: can't write %s/%s, no cache for its user in this process", MAVIS_name, mcx->hashdir, taint);
    if (failed || taint_failed_full)
	return;
    if (RB_count(taint_failed) < PENDING_MAX)
	RB_insert(taint_failed, memcpy(Xcalloc(1, sizeof(key)), &key, sizeof(key)));
    else {
	taint_failed_full = 1;
	logmsg("module %s: too many taint files that this process could not write, no cache until the process ends", MAVIS_name);
    }
}

static int keep[] = { AV_A_TACPROFILE, AV_A_TACCLIENT, AV_A_TACMEMBER, AV_A_UID, AV_A_GID, AV_A_GIDS,
    AV_A_HOME, AV_A_ROOT, AV_A_SHELL, AV_A_PATH, AV_A_DN, AV_A_MEMBEROF, AV_A_IDENTITY_SOURCE,
    AV_A_SSHKEYHASH, AV_A_SSHKEY, AV_A_SSHKEYID, -1
};

// the attributes of a cache file
static void keep_set(fd_set *set)
{
    FD_ZERO(set);
    for (int i = 0; keep[i] > -1; i++)
	FD_SET(keep[i], set);
}

// the last line of a complete cache file
#define CACHE_END "end\n"

// a cache file is "<attribute> <value>" lines of keep_set() attributes and CACHE_END; anything else is a miss
static av_ctx *read_entry(int fn, off_t size)
{
    size_t end_len = sizeof(CACHE_END) - 1;
    if (size < (off_t) end_len)
	return NULL;
    char *c = Xcalloc(1, (size_t) size + 1);
    if (Read(fn, c, (size_t) size) != size || memchr(c, 0, (size_t) size)
	|| memcmp(c + size - end_len, CACHE_END, end_len) || (size > (off_t) end_len && c[size - end_len - 1] != '\n')) {
	free(c);
	return NULL;
    }
    c[size - end_len] = 0;
    fd_set set;
    keep_set(&set);
    for (char *l = c; *l; l = strchr(l, '\n') + 1) {
	char *v = l;
	long attr = isdigit((u_char) * l) ? strtol(l, &v, 10) : -1;
	if (attr < 0 || attr >= AV_A_ARRAYSIZE || !FD_ISSET(attr, &set) || *v != ' ') {
	    free(c);
	    return NULL;
	}
    }
    av_ctx *a = av_new(NULL, NULL);
    av_char_to_array(a, c, NULL);
    free(c);
    return a;
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx *mcx, av_ctx **ac)
{
    int fn;

    DebugIn(DEBUG_MAVIS);
    // the earlier request of this app_ctx has ended
    struct pending *p = pending_lookup(mcx, (*ac)->app_ctx);
    if (p)
	pending_remove(mcx, p);
    if (!mcx->hashfile)
	return MAVIS_DOWN;
    char *t = av_get(*ac, AV_A_TYPE);
    if (!t || strcmp(t, AV_V_TYPE_TACPLUS))
	return MAVIS_DOWN;
    t = av_get(*ac, AV_A_TACTYPE);
    if (!t || (strcmp(t, AV_V_TACTYPE_AUTH) && strcmp(t, AV_V_TACTYPE_INFO) && strcmp(t, AV_V_TACTYPE_HOST) && strcmp(t, AV_V_TACTYPE_DACL) && strcmp(t, AV_V_TACTYPE_MAB)))
	return MAVIS_DOWN;

    char taint[TAINT_NAME_SIZE], gen[TAINT_GEN_LEN + 1];
    taint_name(*ac, taint);
    // only a user in the tree: with a full tree, a write for each user would make the answers of other processes old
    struct taint_key key;
    if (RB_lookup(taint_failed, taint_key(mcx, taint, &key)))
	taint_set(mcx, taint);
    struct mavis_ids ids;
    char *msg = NULL;
    // without the ids of the module user, the generation is not known: no cache for this request
    int no_cache = -1;
    *gen = 0;
    if (!mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	no_cache = taint_get(mcx, taint, gen, &msg);
	// log after the restore: syslog() can block
	mavis_ids_restore(&ids);
	if (msg) {
	    logmsg("%s", msg);
	    Xfree(&msg);
	}
    }
    get_hash(mcx, *ac, gen, mcx->hashfile + 3);
    // AUTH reads no file, but mavis_recv_out() writes its answer
    if (!strcmp(t, AV_V_TACTYPE_AUTH) || no_cache) {
	pending_add(mcx, *ac, mcx->hashfile + 3, taint, no_cache);
	DebugOut(DEBUG_MAVIS);
	return MAVIS_DOWN;
    }
    mcx->hashfile[0] = mcx->hashfile[3];
    mcx->hashfile[1] = mcx->hashfile[4];
    // without the ids of the module user, the request goes to the back-end
    fn = -1;
    if (!mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	fn = mavis_private_file(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, &msg);
	mavis_ids_restore(&ids);
	if (msg) {
	    logmsg("%s", msg);
	    free(msg);
	}
    }
    if (fn > -1) {
	struct stat st = { 0 };
	av_ctx *a = NULL;
	int user_expired = 0;
	if (!fstat(fn, &st)) {
	    user_expired = !strcmp(t, AV_V_TACTYPE_INFO) && mcx->user_cache_timeout > -1 && (io_now.tv_sec - st.st_mtime > mcx->user_cache_timeout);
	    if (!user_expired
		&& !(!strcmp(t, AV_V_TACTYPE_HOST) && (st.st_mtime + mcx->device_cache_timeout < io_now.tv_sec))
		&& !(!strcmp(t, AV_V_TACTYPE_DACL) && (st.st_mtime + mcx->dacl_cache_timeout < io_now.tv_sec))
		&& !(!strcmp(t, AV_V_TACTYPE_MAB) && (st.st_mtime + mcx->mab_cache_timeout < io_now.tv_sec)))
		a = read_entry(fn, st.st_size);
	}
	close(fn);
	if (!a) {
	    pending_add(mcx, *ac, mcx->hashfile + 3, taint, 0)->user_expired = user_expired;
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_DOWN;
	}
	for (int i = 0; keep[i] > -1; i++)
	    av_set(*ac, keep[i], av_get(a, keep[i]));
	av_free(a);
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_OK);
	// a hit has no entry: mavis_recv_out() does not write it again
	DebugOut(DEBUG_MAVIS);
	return MAVIS_FINAL;
    }

    pending_add(mcx, *ac, mcx->hashfile + 3, taint, 0);
    DebugOut(DEBUG_MAVIS);
    return MAVIS_DOWN;
}

// no module answered an INFO request that the user cache timeout sent down the chain; once an hour per process
static void warn_no_info_answer(mavis_ctx *mcx, av_ctx *ac)
{
    static int warned;		// all instances of the module: they log the same text
    static time_t warned_at;
    struct pending *p = pending_lookup(mcx, ac->app_ctx);
    // io_now is the wall clock: after it goes back, warn again
    if (pending_match(p, ac) == PENDING_SAME && p->user_expired
	&& (!warned || io_now.tv_sec - warned_at >= 3600 || io_now.tv_sec < warned_at)) {
	warned = 1;
	warned_at = io_now.tv_sec;
	logmsg("Warning: %s: no INFO answer after the user cache timeout. "
	       "A backend that cannot answer INFO requests (for example RADIUS) needs \"user cache timeout = none\".", MAVIS_name);
    }
}

#define HAVE_mavis_recv_out
static int mavis_recv_out(mavis_ctx *mcx, av_ctx **ac)
{
    if (!mcx->hashdir)
	return MAVIS_DOWN;

    DebugIn(DEBUG_MAVIS);

    // the file name comes from the request: the answer can lack or change a hash attribute, but not its app_ctx
    // after NOTFOUND or ERROR the request can go on to the next module: keep its entry for that answer
    char *t = av_get(*ac, AV_A_RESULT);
    if (!t)
	warn_no_info_answer(mcx, *ac);
    if (!t || strcmp(t, AV_V_RESULT_OK))
	return MAVIS_DOWN;
    // the entry stands for a TACPLUS request of a type that the module caches
    char taint[TAINT_NAME_SIZE];
    int no_write;
    enum pending_match match = pending_take(mcx, *ac, mcx->hashfile + 3, taint, &no_write);
    if (match == PENDING_NONE)
	return MAVIS_DOWN;

    mcx->hashfile[0] = mcx->hashfile[3];
    mcx->hashfile[1] = mcx->hashfile[4];
    mcx->hashfile_tmp[0] = mcx->hashfile[3];
    mcx->hashfile_tmp[1] = mcx->hashfile[4];
    memcpy(mcx->hashfile_tmp + 3, mcx->hashfile + 3, 32);

    // a cache file has no VERDICT, so the next MAB for a MAC that the backend authorized asks the backend again
    char *tactype = av_get(*ac, AV_A_TACTYPE);
    int mab_verdict = tactype && !strcmp(tactype, AV_V_TACTYPE_MAB) && av_get(*ac, AV_A_VERDICT);
    // a removal only costs a backend request, so it does not need the identity of the request
    int removal = av_get(*ac, AV_A_PASSWORD_MUSTCHANGE) || match == PENDING_OTHER || mab_verdict;
    // an answer to a request before a removal for the user gets the name of the old generation
    int store = !removal && match == PENDING_SAME && !no_write && !taint_failed_has(mcx, taint);
    // the file content before the switch: the av_*() calls can write debug output
    char *buf = NULL;
    int l = -1;
    if (store) {
	// av_array_to_char() writes a LF of a value as CR, av_char_to_array() reads it back as LF
	fd_set set;
	keep_set(&set);
	size_t len = av_array_to_char_len(*ac) + sizeof(CACHE_END);
	buf = Xcalloc(1, len);
	l = av_array_to_char(*ac, buf, len, &set);
	if (l > -1) {
	    memcpy(buf + l, CACHE_END, sizeof(CACHE_END) - 1);
	    l += sizeof(CACHE_END) - 1;
	}
    }
    // the next INFO for the user asks the backend, also in other processes, also for the other files of the user
    if (removal)
	taint_set(mcx, taint);

    struct mavis_ids ids;
    char *msg = NULL;
    int err_unlink = 0;
    // without the ids of the module user, the module writes and removes no file
    if (mavis_ids_switch(mcx->uid, mcx->gid, &ids)) {
	free(buf);
	DebugOut(DEBUG_MAVIS);
	return MAVIS_DOWN;
    }

    if (removal) {
	if (!mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, 0, &msg) && unlinkat(mcx->dir, mcx->hashfile, 0)
	    && errno != ENOENT)
	    err_unlink = errno;
    } else if (store && !mavis_private_subdir(MAVIS_name, mcx->hashdir, mcx->dir, mcx->hashfile, 1, &msg)) {
	// a file that is already there keeps its owner and mode
	unlinkat(mcx->dir, mcx->hashfile_tmp, 0);
	int fn = openat(mcx->dir, mcx->hashfile_tmp, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fn > -1) {
	    int res = (l < 0);
	    if (!res)
		res = (l != Write(fn, buf, (size_t) l));
	    res |= (-1 == close(fn));
	    if (res)
		unlinkat(mcx->dir, mcx->hashfile_tmp, 0);
	    else
		renameat(mcx->dir, mcx->hashfile_tmp, mcx->dir, mcx->hashfile);
	}
    }

    // log after the restore: syslog() can block
    mavis_ids_restore(&ids);
    free(buf);
    if (msg) {
	logmsg("%s", msg);
	free(msg);
    }
    if (err_unlink) {
	errno = err_unlink;
	logerr("module %s: can't remove %s/%s", MAVIS_name, mcx->hashdir, mcx->hashfile);
    }

    DebugOut(DEBUG_MAVIS);
    return MAVIS_DOWN;
}

#include "mavis_glue.c"
