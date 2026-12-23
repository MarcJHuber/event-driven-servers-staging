/*
 * ids.c
 *
 * Checked changes of the effective user and group ids for MAVIS modules.
 */

#include "misc/sysconf.h"
#include <sys/types.h>
#include <errno.h>
#include <sysexits.h>
#include <unistd.h>
#include "log.h"
#include "ids.h"

static int set_ids(uid_t uid, gid_t gid)
{
    if (geteuid() == uid && getegid() == gid)
	return 0;
    // the group id first: only euid 0 can set it to any value
    if (geteuid() != 0 && seteuid(0))
	return -1;
    if (getegid() != gid && setegid(gid))
	return -1;
    if (geteuid() != uid && seteuid(uid))
	return -1;
    return 0;
}

int mavis_ids_switch(uid_t uid, gid_t gid, struct mavis_ids *saved)
{
    saved->uid = geteuid();
    saved->gid = getegid();
    // only a process of the real user root changes its ids, any other keeps them
    saved->active = (getuid() == 0);
    if (!saved->active)
	return 0;
    if (!set_ids(uid, gid))
	return 0;
    int e = errno;
    mavis_ids_restore(saved);
    errno = e;
    logerr("Can't set the effective user and group ids to %lu:%lu", (u_long) uid, (u_long) gid);
    return -1;
}

void mavis_ids_restore(struct mavis_ids *saved)
{
    // no log: syslog() can block, and the process must not wait with these ids
    if (saved->active && set_ids(saved->uid, saved->gid))
	_exit(EX_OSERR);
}
