/*
 * ids.c
 *
 * The effective user id, group id and supplementary groups of the worker:
 * the only code in ftpd that changes them.
 */

#include "headers.h"
#include <grp.h>

static int root_worker;		// euid 0, and setgroups() works
static uid_t worker_uid;
static gid_t worker_gid;
static gid_t *worker_groups;	// non-root worker: its groups, with its gid
static int worker_groups_size;

static void ids_fatal(const char *call, unsigned long id)
{
    logerr("%s(%lu) failed, the worker ends", call, id);
    _exit(EX_OSERR);
}

void ids_init(void)
{
    worker_uid = geteuid();
    worker_gid = getegid();
    if (worker_uid == 0 && !setgroups(0, NULL)) {
	root_worker = 1;
	return;
    }
    if (worker_uid == 0 && errno != EPERM) {
	logerr("setgroups(0, NULL) failed");
	exit(EX_OSERR);
    }
    int n = getgroups(0, NULL);
    size_t count = (size_t) (n > 0 ? n : 0) + 1;
    worker_groups = Xcalloc(count, sizeof(gid_t));
    if (n < 0 || getgroups(n, worker_groups) != n) {
	logerr("getgroups() failed");
	exit(EX_OSERR);
    }
    worker_groups[n] = worker_gid;
    worker_groups_size = n + 1;
    if (worker_uid == 0)
	logmsg("setgroups() is not permitted: this worker cannot change its ids and refuses every login");
    else
	logmsg("This worker cannot change its ids: it accepts only logins with uid %lu, gid %lu and its groups", (u_long) worker_uid,
	       (u_long) worker_gid);
}

static int member(gid_t g, gid_t *list, int n)
{
    for (int i = 0; i < n; i++)
	if (list[i] == g)
	    return 1;
    return 0;
}

// the groups of the session (gids and gid) are the groups of this non-root worker
static int worker_groups_equal(struct context *ctx)
{
    for (int i = 0; i < ctx->gids_size; i++)
	if (!member(ctx->gids[i], worker_groups, worker_groups_size))
	    return 0;
    if (!member(ctx->gid, worker_groups, worker_groups_size))
	return 0;
    for (int i = 0; i < worker_groups_size; i++)
	if (worker_groups[i] != ctx->gid && !member(worker_groups[i], ctx->gids, ctx->gids_size))
	    return 0;
    return 1;
}

// a decimal id below max: digits, with optional blanks before and after them
static int parse_id(const char *s, unsigned long long max, unsigned long long *v)
{
    char *e;
    if (!s)
	return -1;
    while (isblank((int) *s))
	s++;
    if (!isdigit((int) *s))
	return -1;
    errno = 0;
    *v = strtoull(s, &e, 10);
    while (isblank((int) *e))
	e++;
    return (errno || *e || *v >= max) ? -1 : 0;
}

int ids_parse(struct context *ctx, av_ctx * avc)
{
    unsigned long long u, g;
    char *t, *uid = av_get(avc, AV_A_UID), *gid = av_get(avc, AV_A_GID);

    // uid and gid 0 are never session ids; (id_t) -1 means "no change" to the kernel
    if (parse_id(uid, (uid_t) - 1, &u) || !u || parse_id(gid, (gid_t) - 1, &g) || !g) {
	logmsg("%s: refused: UID \"%s\" or GID \"%s\" is missing, 0 or not valid", ctx->user, uid ? uid : "", gid ? gid : "");
	return -1;
    }
    ctx->uid = (uid_t) u;
    ctx->gid = (gid_t) g;
    ctx->gids_size = 0;

    // an empty GIDS (or only blanks) is no supplementary groups
    if ((t = av_get(avc, AV_A_GIDS)) && t[strspn(t, " \t")]) {
	long max = sysconf(_SC_NGROUPS_MAX);
	char *copy = Xstrdup(t), *next;
	if (max < 1 || max > NGROUPS_MAX)
	    max = NGROUPS_MAX;
	for (t = copy; t; t = next) {
	    if ((next = strchr(t, ',')))
		*next++ = 0;
	    // group 0 is a valid supplementary group (wheel)
	    if (ctx->gids_size == max || parse_id(t, (gid_t) - 1, &g)) {
		logmsg("%s: refused: GIDS has more than %ld groups or a group that is not valid", ctx->user, max);
		free(copy);
		ids_clear(ctx);
		return -1;
	    }
	    ctx->gids[ctx->gids_size++] = (gid_t) g;
	}
	free(copy);
    }
    return 0;
}

// root worker: the full checked sequence; a failed seteuid(0) ends the worker, else 0 or -1
static int install(uid_t uid, gid_t gid, int n, gid_t *list)
{
    if (seteuid(0))
	ids_fatal("seteuid", 0);
    if (setgroups((size_t) n, list)) {
	logerr("setgroups(%d groups) failed", n);
	return -1;
    }
    if (setegid(gid)) {
	logerr("setegid(%lu) failed", (u_long) gid);
	return -1;
    }
    if (seteuid(uid)) {
	logerr("seteuid(%lu) failed", (u_long) uid);
	return -1;
    }
    return 0;
}

int ids_login(struct context *ctx)
{
    if (!root_worker) {
	if (ctx->uid == worker_uid && ctx->gid == worker_gid && worker_groups_equal(ctx))
	    return 0;
	logmsg("%s: refused: uid %lu, gid %lu or the groups differ from those of this worker (uid %lu, gid %lu)", ctx->user,
	       (u_long) ctx->uid, (u_long) ctx->gid, (u_long) worker_uid, (u_long) worker_gid);
	return -1;
    }
    if (!install(ctx->uid, ctx->gid, ctx->gids_size, ctx->gids))
	return 0;
    logmsg("%s: refused: the worker cannot change to uid %lu, gid %lu and %d groups", ctx->user, (u_long) ctx->uid, (u_long) ctx->gid,
	   ctx->gids_size);
    ids_worker();
    return -1;
}

void ids_session(struct context *ctx)
{
    if (ctx->uid == (uid_t) - 1) {
	logmsg("ids_session: the session has no ids, the worker ends");
	_exit(EX_OSERR);
    }
    if (root_worker && install(ctx->uid, ctx->gid, ctx->gids_size, ctx->gids))
	ids_fatal("ids_session: uid", (u_long) ctx->uid);
}

int ids_group(struct context *ctx, gid_t gid)
{
    if (!gid || (!root_worker && gid != worker_gid))
	return -1;
    if (!root_worker || !install(ctx->uid, gid, ctx->gids_size, ctx->gids))
	return 0;
    ids_session(ctx);
    return -1;
}

void ids_worker(void)
{
    if (!root_worker)
	return;
    if (seteuid(0))
	ids_fatal("seteuid", 0);
    if (setgroups(0, NULL))
	ids_fatal("setgroups", 0);
    if (setegid(worker_gid))
	ids_fatal("setegid", (u_long) worker_gid);
}

int ids_incoming_ok(const struct stat *st)
{
    return root_worker ? st->st_uid != 0 : (st->st_uid == worker_uid && st->st_gid == worker_gid);
}

int ids_owner(struct context *ctx, const struct stat *st)
{
    if (!ids_incoming_ok(st))
	return -1;
    if (!root_worker)
	return 0;
    if (seteuid(0))
	ids_fatal("seteuid", 0);
    if (setgroups(0, NULL) || setegid(st->st_gid) || seteuid(st->st_uid)) {
	logerr("%s: the worker cannot change to the owner %lu:%lu of the upload directory", ctx->user, (u_long) st->st_uid,
	       (u_long) st->st_gid);
	ids_session(ctx);
	return -1;
    }
    return 0;
}

void ids_clear(struct context *ctx)
{
    ctx->uid = (uid_t) - 1;
    ctx->gid = (gid_t) - 1;
    ctx->gids_size = 0;
}
