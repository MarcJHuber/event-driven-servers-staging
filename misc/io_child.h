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

struct io_child_struct;

// the child starts with an empty signal mask and SIG_DFL for each signal except SIGPIPE (SIG_IGN)
// *held gets the handle; held NULL: no handle, io_child_reap() reaps the child. An ignored SIGCHLD becomes SIG_DFL.
pid_t io_child_fork(struct io_child_struct **held);
// handle not NULL. 0: kill() took sig for the child (a child that ended and is not reaped ignores it);
// -1 with ESRCH: the child is reaped, no process got sig
int io_child_kill(struct io_child_struct *, int sig);
// handle not NULL. 1: the child ended and is reaped (waitpid(pid, WNOHANG) if not known yet); ECHILD counts as ended
int io_child_ended(struct io_child_struct *);
// frees the handle (NULL allowed); io_child_reap() reaps the child later if it is not reaped yet
void io_child_release(struct io_child_struct *);
// reaps each child that ended; only io_child reaps in a process that loads a module
void io_child_reap(void);
void io_child_closefrom(int);
// 0: done, or nothing to do; 1: the process may not change ids (EPERM, EINVAL) and keeps them and its groups; -1: a change failed, no exec
int io_child_set_ids(uid_t, gid_t);

#endif
