/*
 * pickystat.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#if defined(O_PATH)
#define O_DIRSEARCH O_PATH
#elif defined(O_SEARCH)
#define O_DIRSEARCH O_SEARCH
#else
#define O_DIRSEARCH O_RDONLY
#endif

#define MAX_LINKS 40

static char *component_end(char *c)
{
    char *e = strchr(c, '/');
    return e ? e : c + strlen(c);
}

static char *skip_slashes(char *c)
{
    while (*c == '/')
	c++;
    return c;
}

/* lst: the component as lstat() gives it, st: the object it names */
static int picky_check(struct context *ctx, struct stat *lst, struct stat *st)
{
    if (S_ISLNK(lst->st_mode) && !(((ctx->allow_symlinks & SYMLINKS_YES)) ||
				   ((ctx->allow_symlinks & SYMLINKS_REAL) && !ctx->anonymous) ||
				   ((ctx->allow_symlinks & SYMLINKS_ROOT) && lst->st_uid == 0) ||
				   ((ctx->allow_symlinks & SYMLINKS_SAME) && lst->st_uid == st->st_uid))) {
	Debug((DEBUG_PROC, "  %s FAILURE (unsafe symlink)\n", __func__));
	return -1;
    }

    if (!S_ISREG(st->st_mode) && !S_ISDIR(st->st_mode)) {
	Debug((DEBUG_PROC, "  %s FAILURE (not a plain file or directory)\n", __func__));
	return -1;
    }

    if (ctx->picky_uidcheck && !ctx->picky_gidcheck && (st->st_uid != ctx->uid)) {
	Debug((DEBUG_PROC, "  %s FAILURE (UID check)\n", __func__));
	return -1;
    }

    if (ctx->picky_gidcheck && !check_gids(ctx, st->st_gid)) {
	Debug((DEBUG_PROC, "  %s FAILURE (GID check)\n", __func__));
	return -1;
    }

    if (ctx->picky_permcheck && !(st->st_mode & S_IROTH)) {
	Debug((DEBUG_PROC, "  %s FAILURE (not world readable)\n", __func__));
	return -1;
    }

    return 0;
}

/* the target of the symlink that lst describes; fails if the link changed meanwhile */
static int picky_readlink(int dirfd, char *name, struct stat *lst, char *buf, size_t buflen)
{
    ssize_t len;
#if defined(__linux__) && defined(O_PATH)
    // the fd binds lstat() and readlink() to one inode
    struct stat lst2;
    int lfd = openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (lfd < 0)
	return -1;
    len = (fstat(lfd, &lst2) || lst2.st_dev != lst->st_dev || lst2.st_ino != lst->st_ino) ? -1 : readlinkat(lfd, "", buf, buflen - 1);
    close(lfd);
#else
    struct stat lst2;
    len = readlinkat(dirfd, name, buf, buflen - 1);
    if (len > -1 && (fstatat(dirfd, name, &lst2, AT_SYMLINK_NOFOLLOW) || lst2.st_dev != lst->st_dev
		     || lst2.st_ino != lst->st_ino || lst2.st_ctime != lst->st_ctime || lst2.st_uid != lst->st_uid))
	len = -1;
#endif
    if (len < 0 || (size_t) len >= buflen - 1) {
	errno = EACCES;
	return -1;
    }
    buf[len] = 0;
    return 0;
}

/* *name = the last component of target, *fd = its directory */
static int picky_split(int *fd, char *target, char **name, int *dir_only)
{
    char *t;
    int nfd;
    size_t len = strlen(target);

    // "dir/" is "dir" in its parent, and must be a directory
    for (; len > 1 && target[len - 1] == '/'; len--)
	target[len - 1] = 0, *dir_only = 1;
    t = strrchr(target, '/');
    if (t && !t[1])
	*name = "";
    else
	*name = t ? t + 1 : target;
    if (!**name || !strcmp(*name, ".") || !strcmp(*name, "..")) {
	nfd = openat(*fd, target, O_DIRECTORY | O_DIRSEARCH | O_CLOEXEC);
	*name = ".";
    } else if (t) {
	char c = *++t;
	*t = 0;
	nfd = openat(*fd, target, O_DIRECTORY | O_DIRSEARCH | O_CLOEXEC);
	*t = c;
    } else
	return 0;
    if (nfd < 0)
	return -1;
    close(*fd);
    *fd = nfd;
    return 0;
}

/* check path, return an fd of the directory of its last component *name; act with *at() calls that don't follow a symlink */
int pickyat(struct context *ctx, char *path, int mode, struct stat *st, char **name)
{
    static char target[PATH_MAX + 1], link[PATH_MAX + 1];
    struct stat lst;
    char *c, *e, save;
    int fd, links = 0, checked = 0, dir_only = 0;
    size_t offset = ctx->rootlen ? ctx->rootlen : 1;

    Debug((DEBUG_PROC, "+ %s(%s, %d)\n", __func__, path, mode));

    errno = 0;

    if (!*path) {
	errno = ENOENT;
	return -1;
    }

    if (*path == '/') {
	for (c = skip_slashes(path); *c; c = skip_slashes(e)) {
	    e = component_end(c);
	    if ((size_t) (e - path) >= offset || !*skip_slashes(e))
		break;
	}
	save = *c, *c = 0;
	fd = open(path, O_DIRECTORY | O_DIRSEARCH | O_CLOEXEC);
	*c = save;
    } else
	c = path, fd = open(".", O_DIRECTORY | O_DIRSEARCH | O_CLOEXEC);

    if (fd < 0)
	goto fail;

    if (!*c) {
	// no component to check: path is "/"
	if (mode == PICKY_PARENT || fstat(fd, st) || picky_check(ctx, st, st))
	    goto fail_close;
	*name = ".";
	Debug((DEBUG_PROC, "- %s SUCCESS\n", __func__));
	return fd;
    }

    for (;; c = skip_slashes(e)) {
	int last;
	e = component_end(c);
	last = !*skip_slashes(e);
	save = *e, *e = 0;

	if (last && mode == PICKY_PARENT) {
	    *e = save;
	    if ((*path == '/' && (size_t) (e - path) <= ctx->rootlen)
		|| (!checked && (fstat(fd, st) || picky_check(ctx, st, st)))) {
		// the root itself, or an unchecked directory
		errno = EACCES;
		goto fail_close;
	    }
	    *name = c;
	    Debug((DEBUG_PROC, "- %s SUCCESS\n", __func__));
	    return fd;
	}

	if (fstatat(fd, c, &lst, AT_SYMLINK_NOFOLLOW))
	    goto fail_restore;

	// "name/" (from a rewrite rule) must be a directory, as in the kernel lookup
	dir_only = last && save == '/';

	if (!S_ISLNK(lst.st_mode)) {
	    if (picky_check(ctx, &lst, &lst))
		goto fail_restore;
	    if (last) {
		if (dir_only && !S_ISDIR(lst.st_mode)) {
		    errno = ENOTDIR;
		    goto fail_restore;
		}
		*e = save;
		*st = lst;
		*name = c;
		Debug((DEBUG_PROC, "- %s SUCCESS\n", __func__));
		return fd;
	    }
	    int nfd = openat(fd, c, O_DIRECTORY | O_NOFOLLOW | O_DIRSEARCH | O_CLOEXEC);
	    if (nfd < 0 || fstat(nfd, st) || st->st_dev != lst.st_dev || st->st_ino != lst.st_ino) {
		if (nfd > -1)
		    close(nfd);
		errno = EACCES;
		goto fail_restore;
	    }
	    close(fd);
	    fd = nfd;
	    checked = 1;
	} else if (last && mode == PICKY_NOFOLLOW) {
	    if (fstatat(fd, c, st, 0) || picky_check(ctx, &lst, st))
		goto fail_restore;
	    if (dir_only && !S_ISDIR(st->st_mode)) {
		errno = ENOTDIR;
		goto fail_restore;
	    }
	    *e = save;
	    *name = c;
	    Debug((DEBUG_PROC, "- %s SUCCESS\n", __func__));
	    return fd;
	} else {
	    char *n;
	    if (picky_readlink(fd, c, &lst, target, sizeof(target)))
		goto fail_restore;
	    *e = save;
	    if (!last) {
		// the kernel resolves the target, as stat() did
		int nfd = openat(fd, target, O_DIRECTORY | O_DIRSEARCH | O_CLOEXEC);
		if (nfd < 0 || fstat(nfd, st) || picky_check(ctx, &lst, st)) {
		    if (nfd > -1)
			close(nfd);
		    goto fail_close;
		}
		close(fd);
		fd = nfd;
		checked = 1;
		continue;
	    }
	    // follow a chain of symlinks to the last object, as stat() did
	    for (;;) {
		if (picky_split(&fd, target, &n, &dir_only) || fstatat(fd, n, st, AT_SYMLINK_NOFOLLOW))
		    goto fail_close;
		if (!S_ISLNK(st->st_mode))
		    break;
		strcpy(link, n);
		if (++links >= MAX_LINKS || picky_readlink(fd, link, st, target, sizeof(target))) {
		    errno = ELOOP;
		    goto fail_close;
		}
	    }
	    if (dir_only && !S_ISDIR(st->st_mode)) {
		errno = ENOTDIR;
		goto fail_close;
	    }
	    if (picky_check(ctx, &lst, st))
		goto fail_close;
	    if (n != target)
		memmove(target, n, strlen(n) + 1);
	    *name = target;
	    Debug((DEBUG_PROC, "- %s SUCCESS\n", __func__));
	    return fd;
	}
	*e = save;
    }

  fail_restore:
    *e = save;
  fail_close:
    close(fd);
  fail:
    if (!errno)
	errno = EACCES;
    Debug((DEBUG_PROC, "- %s FAILURE\n", __func__));
    return -1;
}

int pickystat(struct context *ctx, struct stat *st, char *path)
{
    char *name;
    int fd = pickyat(ctx, path, PICKY_FOLLOW, st, &name);
    if (fd < 0)
	return -1;
    close(fd);
    return 0;
}

/* open the checked object, never a different one; a plain file without O_DIRECTORY */
int pickyopen(struct context *ctx, char *path, int flags, struct stat *st)
{
    struct stat fst;
    char *name;
    int fd, dirfd = pickyat(ctx, path, PICKY_FOLLOW, st, &name);

    if (dirfd < 0)
	return -1;
    fd = openat(dirfd, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dirfd);
    if (fd > -1 && (fstat(fd, &fst) || fst.st_dev != st->st_dev || fst.st_ino != st->st_ino
		    || (!(flags & O_DIRECTORY) && !S_ISREG(fst.st_mode)))) {
	close(fd);
	errno = EACCES;
	return -1;
    }
    if (fd > -1 && !(flags & O_NONBLOCK))
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    return fd;
}

/* chmod the object, never the target of a symlink */
int picky_chmod(int dirfd, char *name, mode_t mode)
{
    if (!fchmodat(dirfd, name, mode, AT_SYMLINK_NOFOLLOW))
	return 0;
#ifdef O_PATH
    if (errno == ENOTSUP || errno == EOPNOTSUPP) {
	// glibc before 2.32 has no AT_SYMLINK_NOFOLLOW here; do what later glibc does
	struct stat st;
	char p[40];
	int fd = openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC), r = -1;
	if (fd < 0)
	    return -1;
	if (!fstat(fd, &st) && !S_ISLNK(st.st_mode)) {
	    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
	    r = chmod(p, mode);
	}
	close(fd);
	return r;
    }
#endif
    return -1;
}
