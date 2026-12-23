/*
 * ids.h
 *
 * Checked changes of the effective user and group ids for MAVIS modules.
 */

#ifndef __MAVIS_IDS_H_
#define __MAVIS_IDS_H_
#include <sys/types.h>

struct mavis_ids {
    uid_t uid;
    gid_t gid;
    int active;			/* 0 after "may not change ids": restore keeps the ids */
    int root;			/* the real user id was 0 at the switch */
};

/* 0: the ids are uid and gid, or the process cannot change to them (EPERM or EINVAL at the first call, not as root) and they stay;
 * -1: no change, the ids are as before */
int mavis_ids_switch(uid_t, gid_t, struct mavis_ids *);
/* Back to the ids that mavis_ids_switch() saved. The process ends (exit code EX_OSERR) if this fails. */
void mavis_ids_restore(struct mavis_ids *);

#endif				/* __MAVIS_IDS_H_ */
