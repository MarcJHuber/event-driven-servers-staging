/* LD_PRELOAD for the daemon: syscall(SYS_pidfd_open) fails, as on a system without pidfds.
 *
 * Environment:
 *   FAIL_PIDFD_ERRNO   ENOSYS (as on Linux before 5.3) or EMFILE
 *   FAIL_PIDFD_LOG     gets "<pid>\n" for each failed call
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef SYS_pidfd_open
static long (*real_syscall)(long, ...);

__attribute__((constructor))
static void resolve(void)
{
    real_syscall = (long (*)(long, ...)) dlsym(RTLD_NEXT, "syscall");
}

// libmavis calls pidfd_open(2) through syscall(): the hook passes the other calls on with six arguments, as glibc reads them
long syscall(long number, ...)
{
    va_list ap;
    va_start(ap, number);
    long a[6];
    for (int i = 0; i < 6; i++)
	a[i] = va_arg(ap, long);
    va_end(ap);
    const char *fail = getenv("FAIL_PIDFD_ERRNO");
    if (number == SYS_pidfd_open && fail) {
	const char *log = getenv("FAIL_PIDFD_LOG");
	int fd = log ? open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
	if (fd > -1) {
	    dprintf(fd, "%d\n", (int) getpid());
	    close(fd);
	}
	errno = strcmp(fail, "EMFILE") ? ENOSYS : EMFILE;
	return -1;
    }
    if (!real_syscall)
	resolve();
    return real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
#endif
