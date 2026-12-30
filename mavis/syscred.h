/*
 * syscred.h
 *
 * The passwd entry and the group list of a system user, for the answer of the PAM back-ends.
 * Include it after mavis.h.
 */

#ifndef __SYSCRED_H_
#define __SYSCRED_H_
#include <pwd.h>

enum syscred_status {
    SYSCRED_OK,
    SYSCRED_NOUSER,		// no passwd entry: the next module decides
    SYSCRED_FAIL,		// a condition of this user or name, comment says which
    SYSCRED_ERROR		// the passwd database gave the error err
};

struct syscred {
    struct passwd pw;		// the strings point into buf
    char *buf;
    char *gids;			// the complete group list, after syscred_groups() gave SYSCRED_OK
    const char *comment;
    int err;
};

// The passwd entry of user, in memory of c (also safe in threads). Sets all of *c.
enum syscred_status syscred_passwd(const char *user, struct syscred *c);
// After PAM: the passwd entry of user again. SYSCRED_FAIL when it is gone or has another uid or name.
enum syscred_status syscred_recheck(const char *user, struct syscred *c);
// PAM_USER after each PAM step that ran: pam_authenticate() or pam_chauthtok(), then pam_acct_mgmt()
struct syscred_pam {
    char *name[2];		// NULL: the step gave no PAM_USER
    int steps;
};
// After PAM: SYSCRED_FAIL when a name is missing or does not give the passwd entry of c (pw_name and pw_uid).
// A name that is the request name user needs no lookup.
enum syscred_status syscred_pam_user(const struct syscred_pam *p, const char *user, struct syscred *c);
void syscred_pam_free(struct syscred_pam *p);
// The group list of c->pw.pw_name, at most len bytes with the NUL. SYSCRED_OK or SYSCRED_FAIL.
enum syscred_status syscred_groups(struct syscred *c, size_t len);
// The answer for a status that is not SYSCRED_OK: MAVIS_DOWN (ac not changed) or MAVIS_FINAL.
int syscred_refuse(av_ctx *ac, const struct syscred *c, enum syscred_status status);
// UID, GID, GIDS, HOME and SHELL of c into ac; values of the request do not stay. Removes ROOT, RESULT and
// PASSWORD_MUSTCHANGE: the caller sets its own.
void syscred_accept(av_ctx *ac, const struct syscred *c);
// Removes UID, GID, GIDS, HOME, SHELL, ROOT and PASSWORD_MUSTCHANGE.
void syscred_unset(av_ctx *ac);
void syscred_free(struct syscred *c);

#endif				/* __SYSCRED_H_ */
