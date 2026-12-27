/*
  * io_child.h
  * (C)2006-2011 by Marc Huber <Marc.Huber@web.de>
  * All rights reserved.
  *
  * $Id: io_child.h,v 1.6 2011/07/17 19:12:19 marc Exp $
  *
 */

#ifndef __IO_CHILD_H__
#define __IO_CHILD_H__

#include "misc/sysconf.h"
#include "misc/io_child.h"

// the child starts with an empty signal mask and SIG_DFL for each signal except SIGPIPE (SIG_IGN)
pid_t io_child_fork(void (*)(pid_t, void *, int), void *);
void io_child_set(pid_t, void (*)(pid_t, void *, int), void *);
void io_child_reap(void);
void io_child_ign(pid_t);
void io_child_closefrom(int);
// 0: done, or nothing to do; 1: the process may not change ids (EPERM, EINVAL) and keeps them and its groups; -1: a change failed, no exec
int io_child_set_ids(uid_t, gid_t);

#endif
