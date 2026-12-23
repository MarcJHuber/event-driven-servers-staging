/*
 * ids.c
 *
 * Checked changes of the effective user and group ids for MAVIS modules.
 */

#include "misc/sysconf.h"
#include <sys/types.h>
#include <errno.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>
#include "log.h"
#include "ids.h"

// root: the real user id was 0 at the switch; *first: no call changed an id yet, and the next call is the first attempt
static int set_ids(uid_t uid, gid_t gid, int root, int *first)
{
    // an ftpd worker can have the effective user id of a session, and PAM can change the real user id: both need euid 0 first
    if (root && geteuid() != 0 && (geteuid() != uid || getegid() != gid || getuid() != 0)) {
	// a process of the real user root may change its ids: a failure here is not a missing permission
	*first = 0;
	if (seteuid(0))
	    return -1;
    }
    // without the real user id 0, the next switch could not change back
    if (root && getuid() != 0) {
	*first = 0;
	if (setreuid(0, (uid_t) -1))
	    return -1;
    }
    if (getegid() != gid) {
	if (setegid(gid))
	    return -1;
	*first = 0;
    }
    if (geteuid() != uid) {
	if (seteuid(uid))
	    return -1;
	*first = 0;
    }
    return 0;
}

int mavis_ids_switch(uid_t uid, gid_t gid, struct mavis_ids *saved)
{
    static int logged = 0;
    // the kernel reads -1 as "no change", and glibc gives EINVAL: never a target, also not on the keep path
    if (uid == (uid_t) -1 || gid == (gid_t) -1) {
	saved->active = 0;
	errno = EINVAL;
	logerr("Can't set the effective user and group ids to %lu:%lu", (u_long) uid, (u_long) gid);
	return -1;
    }
    saved->uid = geteuid();
    saved->gid = getegid();
    // a module (PAM) can change the real user id: the restore uses this value
    saved->root = (getuid() == 0);
    int first = 1;
    // also after no change: the work (a PAM module) can change the ids
    saved->active = 1;
    if (!set_ids(uid, gid, saved->root, &first))
	return 0;
    int e = errno;
    // EPERM or EINVAL (an id not in the user namespace) at the first attempt, not as root: the ids stay
    if (first && (e == EPERM || e == EINVAL) && !saved->root && geteuid() != 0) {
	if (!logged)
	    logmsg("The effective user and group ids stay %lu:%lu: the change to %lu:%lu failed (%s)", (u_long) saved->uid,
		   (u_long) saved->gid, (u_long) uid, (u_long) gid, strerror(e));
	logged = 1;
	saved->active = 0;
	return 0;
    }
    mavis_ids_restore(saved);
    errno = e;
    logerr("Can't set the effective user and group ids to %lu:%lu", (u_long) uid, (u_long) gid);
    return -1;
}

void mavis_ids_restore(struct mavis_ids *saved)
{
    int first = 1;
    // no log: syslog() can block, and the process must not wait with these ids
    if (saved->active && set_ids(saved->uid, saved->gid, saved->root, &first))
	_exit(EX_OSERR);
}
