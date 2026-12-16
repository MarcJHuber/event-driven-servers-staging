/* LD_PRELOAD for spawnd: holds or fails connect() of a UDP reply socket (a socket that is bound before connect()).
 *
 * TACTEST_CONNECT_HOOK names a directory. The test creates one of these files in it:
 *   pause-before, pause-after: the next such connect() creates "paused" before (or after) the connect and waits up
 *       to 10 s for "go"; then it removes "paused"
 *   fail: each such connect() fails with EACCES, as for a route of type "prohibit", and creates "failed"
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int take(const char *dir, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    return !unlink(path);
}

static void create(const char *dir, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    if (fd > -1)
	close(fd);
}

static void hold(const char *dir)
{
    create(dir, "paused");
    struct timespec ms = {.tv_nsec = 1000000 };
    for (int i = 0; i < 10000 && !take(dir, "go"); i++)
	nanosleep(&ms, NULL);
    take(dir, "paused");
}

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real)
	real = (int (*)(int, const struct sockaddr *, socklen_t)) dlsym(RTLD_NEXT, "connect");
    const char *dir = getenv("TACTEST_CONNECT_HOOK");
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
	create(dir, "failed");
	errno = EACCES;
	return -1;
    }
    if (take(dir, "pause-before"))
	hold(dir);
    int result = real(fd, sa, len);
    int e = errno;
    if (take(dir, "pause-after"))
	hold(dir);
    errno = e;
    return result;
}
