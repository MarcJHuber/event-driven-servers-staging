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
    int ended;			// reaped: no signal goes to pid
    struct io_child_struct *next;
};

// the children with a handle that are not reaped: a pid in this list is the pid of its child only
static struct io_child_struct *list = NULL;

static void unlink_child(struct io_child_struct *c)
{
    for (struct io_child_struct **l = &list; *l; l = &(*l)->next)
	if (*l == c) {
	    *l = c->next;
	    break;
	}
}

static void reaped(struct io_child_struct *c)
{
    unlink_child(c);
    c->ended = 1;
}

pid_t io_child_fork(struct io_child_struct **held)
{
    io_child_reap();
    struct io_child_struct *c = NULL;
    if (held && !(c = calloc(1, sizeof(struct io_child_struct))))
	return -1;
    // an ignored SIGCHLD reaps a child at its end, and its pid can go to another process before the owner signals it
    struct sigaction chld;
    if (!sigaction(SIGCHLD, NULL, &chld) && (chld.sa_handler == SIG_IGN || (chld.sa_flags & SA_NOCLDWAIT))) {
	if (chld.sa_handler == SIG_IGN)
	    chld.sa_handler = SIG_DFL;
	chld.sa_flags &= ~SA_NOCLDWAIT;
	sigaction(SIGCHLD, &chld, NULL);
    }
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
	free(c);
	while (list) {
	    struct io_child_struct *t = list;
	    list = list->next;
	    free(t);
	}
	break;
    case -1:
	free(c);
	break;
    default:
	if (c) {
	    c->pid = pid;
	    c->next = list;
	    list = c;
	    *held = c;
	}
    }
    return pid;
}

void io_child_reap(void)
{
    pid_t pid;
    int status;

    while ((pid = waitpid(-1, &status, WNOHANG)) > 0)
	for (struct io_child_struct *c = list; c; c = c->next)
	    if (c->pid == pid) {
		reaped(c);
		break;
	    }
}

int io_child_ended(struct io_child_struct *c)
{
    if (!c->ended) {
	int status;
	pid_t pid = waitpid(c->pid, &status, WNOHANG);
	// ECHILD: other code reaped it; the pid can be free, so it gets no signal
	if (pid == c->pid || (pid < 0 && errno == ECHILD))
	    reaped(c);
    }
    return c->ended;
}

int io_child_kill(struct io_child_struct *c, int sig)
{
    if (c->ended) {
	errno = ESRCH;
	return -1;
    }
    return kill(c->pid, sig);
}

void io_child_release(struct io_child_struct *c)
{
    if (c) {
	// a child that is not reaped yet: io_child_reap() reaps it without an entry
	if (!c->ended)
	    unlink_child(c);
	free(c);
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
