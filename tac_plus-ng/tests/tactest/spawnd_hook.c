/* LD_PRELOAD for spawnd: holds or fails connect() of a UDP reply socket (bound before connect()), or holds sendmsg().
 *
 * TACTEST_SPAWND_HOOK names a directory. The test creates one of these files in it:
 *   pause-before, pause-after: the next such connect() creates "paused" before (or after) the connect and waits up
 *       to 10 s for "go"; then it removes "paused". "paused" has the inode of the socket.
 *   fail: each such connect() fails with EACCES, as for a route of type "prohibit", and creates "failed"
 *   pause-send-N: the next sendmsg() on a Unix socket of a message of type N (enum scm_token) waits as above
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int take(const char *dir, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    return !unlink(path);
}

static void create(const char *dir, const char *name, const char *text)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s.new", dir, name);
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0)
	return;
    if (write(fd, text, strlen(text)) < 0)
	perror("spawnd_hook");
    close(fd);
    char final[4096];
    snprintf(final, sizeof(final), "%s/%s", dir, name);
    rename(path, final);
}

static void hold(const char *dir, int fd)
{
    struct stat st = { 0 };
    char text[64];
    fstat(fd, &st);
    snprintf(text, sizeof(text), "%lu\n", (unsigned long) st.st_ino);
    create(dir, "paused", text);
    struct timespec ms = {.tv_nsec = 1000000 };
    for (int i = 0; i < 10000 && !take(dir, "go"); i++)
	nanosleep(&ms, NULL);
    take(dir, "paused");
}

static int family(int fd)
{
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *) &local, &local_len) || local_len < sizeof(sa_family_t))
	return -1;
    return ((struct sockaddr *) &local)->sa_family;
}

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real)
	real = (int (*)(int, const struct sockaddr *, socklen_t)) dlsym(RTLD_NEXT, "connect");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    int type = 0;
    socklen_t type_len = sizeof(type);
    if (!dir || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) || type != SOCK_DGRAM
	|| getsockname(fd, (struct sockaddr *) &local, &local_len) || local_len < sizeof(sa_family_t)
	|| !(((struct sockaddr *) &local)->sa_family == AF_INET ? ((struct sockaddr_in *) &local)->sin_port
	     : ((struct sockaddr_in6 *) &local)->sin6_port))
	return real(fd, sa, len);
    char path[4096];
    snprintf(path, sizeof(path), "%s/fail", dir);
    if (!access(path, F_OK)) {
	create(dir, "failed", "");
	errno = EACCES;
	return -1;
    }
    if (take(dir, "pause-before"))
	hold(dir, fd);
    int result = real(fd, sa, len);
    int e = errno;
    if (take(dir, "pause-after"))
	hold(dir, fd);
    errno = e;
    return result;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    static ssize_t (*real)(int, const struct msghdr *, int);
    if (!real)
	real = (ssize_t (*)(int, const struct msghdr *, int)) dlsym(RTLD_NEXT, "sendmsg");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    int type;
    if (dir && msg->msg_iovlen > 0 && msg->msg_iov[0].iov_len >= sizeof(type) && family(fd) == AF_UNIX) {
	char name[64];
	memcpy(&type, msg->msg_iov[0].iov_base, sizeof(type));
	snprintf(name, sizeof(name), "pause-send-%d", type);
	if (take(dir, name))
	    hold(dir, fd);
    }
    return real(fd, msg, flags);
}
