/*
  * io_child.c
  * (C)2006-2011 by Marc Huber <Marc.Huber@web.de>
  * All rights reserved.
  *
  * $Id$
  *
 */

#include "misc/sysconf.h"

#include <unistd.h>
#include <grp.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sysexits.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/wait.h>
#ifdef __linux__
#include <dirent.h>
#include <sys/syscall.h>
#endif

#include "misc/io_child.h"


struct io_child_struct {
    pid_t pid;
    void (*fun)(pid_t pid, void *ctx, int status);
    void *ctx;
    struct io_child_struct *next;
};

static struct io_child_struct *list = NULL;

pid_t io_child_fork(void (*fun)(pid_t, void *, int), void *ctx)
{
    pid_t pid = fork();
    switch (pid) {
    case 0:
	{
	    // exec keeps the mask and SIG_IGN; handlers first, so a handler of the parent cannot run in the child
	    struct sigaction sa = { 0 };
	    sigemptyset(&sa.sa_mask);
	    for (int i = 1; i < NSIG; i++) {
		// back-ends such as ldapmavis-mt write to sockets and expect EPIPE, not SIGPIPE
		sa.sa_handler = (i == SIGPIPE) ? SIG_IGN : SIG_DFL;
		sigaction(i, &sa, NULL);
	    }
	    sigprocmask(SIG_SETMASK, &sa.sa_mask, NULL);
	}
	while (list) {
	    struct io_child_struct *t = list;
	    list = list->next;
	    free(t);
	}
    case -1:
	break;
    default:
	{
	    struct io_child_struct *t = calloc(1, sizeof(struct io_child_struct));
	    if (!t)
		exit(EX_OSERR);
	    t->pid = pid;
	    t->fun = fun;
	    t->ctx = ctx;
	    t->next = list;
	    list = t;
	}
    }
    return pid;
}

void io_child_reap(void)
{
    pid_t pid;
    int status;

    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
	struct io_child_struct **l = &list;
	struct io_child_struct *t;

	while (*l && (*l)->pid != pid)
	    l = &(*l)->next;
	if (*l) {
	    t = *l;
	    if (t->fun)
		t->fun(t->pid, t->ctx, status);
	    *l = t->next;
	    free(t);
	}
    }
}

void io_child_ign(pid_t pid)
{
    if (pid) {
	struct io_child_struct **l = &list;
	struct io_child_struct *t;

	while (*l && (*l)->pid != pid)
	    l = &(*l)->next;
	if (*l) {
	    t = *l;
	    *l = (*l)->next;
	    free(t);
	}
    }
}

void io_child_set(pid_t pid, void (*fun)(pid_t, void *, int), void *ctx)
{
    struct io_child_struct *l = list;

    while (l && l->pid != pid)
	l = l->next;
    if (l) {
	l->fun = fun;
	l->ctx = ctx;
    }
}

// Closes each fd from lowfd on, in a child before exec.
void io_child_closefrom(int lowfd)
{
#ifdef __linux__
    // not closefrom() of glibc: it aborts without close_range(2) (Linux before 5.9) and without /proc
#ifdef SYS_close_range
    if (!syscall(SYS_close_range, (unsigned int) lowfd, ~0U, 0))
	return;
#endif
    DIR *dir = opendir("/proc/self/fd");
    if (dir) {
	struct dirent *de;
	// readdir() gives NULL at the end and on an error; only an error sets errno
	while ((errno = 0, de = readdir(dir))) {
	    int fd = atoi(de->d_name);
	    if (fd >= lowfd && fd != dirfd(dir))
		close(fd);
	}
	int failed = errno;
	closedir(dir);
	if (!failed)
	    return;
    }
#elif defined(HAVE_CLOSEFROM)
    closefrom(lowfd);
    return;
#endif
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 0)
	max = getdtablesize();
    struct rlimit rlim;
    // an fd above the soft limit stays open when the limit went down after the fd was opened (select in io_init())
    if (!getrlimit(RLIMIT_NOFILE, &rlim) && rlim.rlim_max != RLIM_INFINITY && rlim.rlim_max > (rlim_t) max)
	max = (long) rlim.rlim_max;
    for (long fd = lowfd; fd < max; fd++)
	close((int) fd);
}

#ifdef __linux__
// all three ids, or a failure: without a capability, setgid() and setuid() change only the effective id
static int set_gid(gid_t id)
{
    return setresgid(id, id, id);
}

static int set_uid(uid_t id)
{
    return setresuid(id, id, id);
}
#else
#define set_gid setgid
#define set_uid setuid
#endif

// EPERM or EINVAL (an id not in the user namespace) at the first change, not as root: the process keeps its ids
static int set_ids_failed(int first)
{
    return (first && (errno == EPERM || errno == EINVAL) && geteuid()) ? 1 : -1;
}

// For a child before exec: all ids to uid and gid (0: not set). With a user id, the groups end empty, except on the keep path (1).
int io_child_set_ids(uid_t uid, gid_t gid)
{
    // a reserved id, never a target: setresgid() and setresuid() read -1 as "no change"
    if (uid == (uid_t) -1 || gid == (gid_t) -1) {
	errno = EINVAL;
	return -1;
    }
    if (!uid && !gid)
	return 0;
    // with a user id, the group id 0 (for example of root) must not stay, also not on the keep path
    if (uid && !gid && (!getgid() || !getegid())) {
	errno = EINVAL;
	return -1;
    }
    // equal ids are no reason to skip a call: in a user namespace, each unmapped id shows as one fallback id
    int groups = uid ? getgroups(0, NULL) : 0;
    if (groups < 0)
	return -1;
    uid_t euid = geteuid();
    // an ftpd worker can have the effective user id of a session
    if (!getuid() && euid && seteuid(0))
	return -1;
    int first = 1;
    if (groups) {
	if (setgroups(0, NULL))
	    return set_ids_failed(first);
	first = 0;
    }
    if (gid) {
	if (set_gid(gid))
	    return set_ids_failed(first);
	first = 0;
	// the real and the effective id must both change
	if (getgid() != gid || getegid() != gid) {
	    errno = EPERM;
	    return -1;
	}
    }
    if (!uid)
	return (geteuid() != euid && seteuid(euid)) ? -1 : 0;
    if (set_uid(uid))
	return set_ids_failed(first);
    if (getuid() != uid || geteuid() != uid) {
	errno = EPERM;
	return -1;
    }
    return 0;
}
