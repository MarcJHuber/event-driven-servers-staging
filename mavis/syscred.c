/*
 * syscred.c
 *
 * The passwd entry and the group list of a system user, for the answer of the PAM back-ends.
 */

#if defined(__sun__) || defined(__sun)
#define _POSIX_PTHREAD_SEMANTICS	// the POSIX getpwnam_r() on Solaris before 11.4
#endif
#include "misc/sysconf.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "misc/memops.h"
#include "mavis.h"
#include "groups.h"
#include "syscred.h"

#define SYSCRED_BUF_MAX (1024 * 1024)
// calls of getpwnam_r() that EINTR can stop, then the error answer
#define SYSCRED_EINTR_TRIES 3

enum syscred_status syscred_passwd(const char *user, struct syscred *c)
{
    long suggested = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t len = suggested > 1024 ? (size_t) suggested : 1024;
    struct passwd *res = NULL;
    int r, tries = 0;

    memset(c, 0, sizeof(*c));
    if (len > SYSCRED_BUF_MAX)
	len = SYSCRED_BUF_MAX;
    for (;;) {
	c->buf = Xrealloc(c->buf, len);
	r = getpwnam_r(user, &c->pw, c->buf, len, &res);
	if (r == EINTR && ++tries < SYSCRED_EINTR_TRIES)
	    continue;
	if (r != ERANGE)
	    break;
	if (len == SYSCRED_BUF_MAX) {
	    c->comment = "passwd entry too large";
	    break;
	}
	len = len > SYSCRED_BUF_MAX / 2 ? SYSCRED_BUF_MAX : 2 * len;
    }

    enum syscred_status status;
    if (r == ERANGE)
	status = SYSCRED_FAIL;
    else if (!r && res)
	return SYSCRED_OK;
    else
	switch (r) {
	case 0:		// getpwnam(3): these values mean "name not found" too
	case ENOENT:
	case ESRCH:
	case EBADF:
	case EPERM:
	    status = SYSCRED_NOUSER;
	    break;
	case EINVAL:		// from the name or from one entry
	case ENAMETOOLONG:
	case EOVERFLOW:
	    c->comment = "passwd lookup failed";
	    status = SYSCRED_FAIL;
	    break;
	default:
	    c->err = r;
	    status = SYSCRED_ERROR;
	}
    Xfree(&c->buf);
    return status;
}

enum syscred_status syscred_recheck(const char *user, struct syscred *c)
{
    struct syscred fresh;
    enum syscred_status status = syscred_passwd(user, &fresh);

    if (status == SYSCRED_NOUSER
	|| (status == SYSCRED_OK && (fresh.pw.pw_uid != c->pw.pw_uid || strcmp(fresh.pw.pw_name, c->pw.pw_name)))) {
	syscred_free(&fresh);
	syscred_free(c);
	memset(c, 0, sizeof(*c));
	c->comment = "passwd entry changed";
	return SYSCRED_FAIL;
    }
    syscred_free(c);
    *c = fresh;
    return status;
}

static enum syscred_status same_user(const char *name, const char *user, struct syscred *c)
{
    struct syscred other = { 0 };
    enum syscred_status status;

    if (name && !strcmp(name, user))
	return SYSCRED_OK;
    status = name ? syscred_passwd(name, &other) : SYSCRED_NOUSER;	// another spelling can give the same entry
    if (status == SYSCRED_OK && other.pw.pw_uid == c->pw.pw_uid && !strcmp(other.pw.pw_name, c->pw.pw_name)) {
	syscred_free(&other);
	return SYSCRED_OK;
    }
    syscred_free(&other);
    if (status == SYSCRED_OK || status == SYSCRED_NOUSER) {
	c->comment = "PAM user changed";
	return SYSCRED_FAIL;
    }
    c->comment = other.comment;
    c->err = other.err;
    return status;
}

enum syscred_status syscred_pam_user(const struct syscred_pam *p, const char *user, struct syscred *c)
{
    enum syscred_status status = SYSCRED_OK;
    for (int i = 0; i < p->steps && status == SYSCRED_OK; i++)
	status = same_user(p->name[i], user, c);
    return status;
}

void syscred_pam_free(struct syscred_pam *p)
{
    for (int i = 0; i < p->steps; i++)
	Xfree(&p->name[i]);
    p->steps = 0;
}

enum syscred_status syscred_groups(struct syscred *c, size_t len)
{
    c->gids = Xcalloc(1, len);
    if (groups_getlist(c->pw.pw_name, c->pw.pw_gid, c->gids, len))
	return SYSCRED_OK;
    Xfree(&c->gids);
    c->comment = GROUPS_INCOMPLETE;
    return SYSCRED_FAIL;
}

int syscred_refuse(av_ctx *ac, const struct syscred *c, enum syscred_status status)
{
    switch (status) {
    case SYSCRED_NOUSER:
	return MAVIS_DOWN;
    case SYSCRED_ERROR:
	syscred_unset(ac);
	av_setf(ac, AV_A_COMMENT, "getpwnam_r(): error %d", c->err);	// strerror() is not thread-safe
	av_set(ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	return MAVIS_FINAL;
    default:
	syscred_unset(ac);
	av_set(ac, AV_A_COMMENT, (char *) c->comment);
	av_set(ac, AV_A_RESULT, AV_V_RESULT_FAIL);
	return MAVIS_FINAL;
    }
}

void syscred_accept(av_ctx *ac, const struct syscred *c)
{
    av_setf(ac, AV_A_UID, "%lu", (u_long) c->pw.pw_uid);
    av_setf(ac, AV_A_GID, "%lu", (u_long) c->pw.pw_gid);
    av_set(ac, AV_A_GIDS, c->gids);
    av_set(ac, AV_A_HOME, c->pw.pw_dir);
    av_set(ac, AV_A_SHELL, c->pw.pw_shell);
    av_unset(ac, AV_A_ROOT);	// the pam module sets its own
    av_unset(ac, AV_A_RESULT);
    av_unset(ac, AV_A_PASSWORD_MUSTCHANGE);
}

void syscred_unset(av_ctx *ac)
{
    av_unset(ac, AV_A_UID);
    av_unset(ac, AV_A_GID);
    av_unset(ac, AV_A_GIDS);
    av_unset(ac, AV_A_HOME);
    av_unset(ac, AV_A_SHELL);
    av_unset(ac, AV_A_ROOT);
    av_unset(ac, AV_A_PASSWORD_MUSTCHANGE);
}

void syscred_free(struct syscred *c)
{
    Xfree(&c->buf);
    Xfree(&c->gids);
}
