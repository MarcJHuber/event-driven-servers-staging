/*
 * path.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"
#include <grp.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

char *parsepath(struct context *ctx, char *path)
{
    static char tmp[PATH_MAX + 1];
    char *t = tmp;

    Debug((DEBUG_PATH, "+ %s(\"%s\")\n", __func__, path));

    while (*path) {
	if (*path == '/') {
	    if (*++path == '/')
		continue;

	    if (*path == '.') {
		path++;
		if (*path == '/' || *path == 0)
		    continue;

		if (*path == '.' && (*(path + 1) == '/' || *(path + 1) == 0)) {
		    if (t == tmp) {
			Debug((DEBUG_PATH, "- %s = NULL\n", __func__));
			return NULL;
		    }
		    path++;
		    if (*t == '/' && t > tmp)
			t--;
		    while (t > tmp && *t != '/')
			t--;
		    if ((u_int) (t - tmp) < ctx->rootlen) {
			if (t == tmp && ctx->rootlen == 0) {
			    tmp[1] = '/', tmp[0] = 0;
			    Debug((DEBUG_PATH, "- %s = \"/\"\n", __func__));
			    return tmp;
			}
			Debug((DEBUG_PATH, "- %s = NULL\n", __func__));
			return NULL;
		    }
		    continue;
		}
		path--;
	    }
	    path--;
	}
	*t++ = *path++;
    }

    do
	*t-- = 0;
    while (t >= tmp && *t == '/');

    if (!tmp[0])
	tmp[0] = '/', tmp[1] = 0;

    Debug((DEBUG_PATH, "- %s = %s\n", __func__, tmp));
    return tmp;
}

#ifdef WITH_PCRE2
/* a "." or ".." component, or a dotfile when they are not allowed: a capture can copy them from the client path */
static int dot_component(const char *p, int allow_dotfiles)
{
    while (*p) {
	size_t l;
	p += strspn(p, "/");
	l = strcspn(p, "/");
	if (*p == '.' && (!allow_dotfiles || l == 1 || (l == 2 && p[1] == '.')))
	    return -1;
	p += l;
    }
    return 0;
}
#endif				/* WITH_PCRE2 */

/* the full path of a client path below the root, before the rewrite rules; NULL if it is not valid */
static char *abspath(struct context *ctx, char *path)
{
    static char tmp[PATH_MAX + 1];
    char *t = tmp, *c = tmp;

    Debug((DEBUG_PATH, "+ %s(\"%s\")\n", __func__, path));
    Debug((DEBUG_PATH, "  cwd =\"%s\"\n", ctx->cwd));

    if (!path || (ctx->cwdlen + strlen(path) + 3 > PATH_MAX)) {
	Debug((DEBUG_PATH, "- %s = NULL\n", __func__));
	return NULL;
    }

    if ((size_t) snprintf(tmp, sizeof(tmp), "%s/%s", path[0] == '/' ? ctx->root : ctx->cwd, path) >= sizeof(tmp)) {
	Debug((DEBUG_PATH, "- %s: path too long\n", __func__));
	return NULL;
    }

    while (*c)
	if (*c == '/' && *(c + 1) == '/')
	    c++;
	else
	    *t++ = *c++;

    if (t > tmp + 1 && *(t - 1) == '/')
	t--;
    *t = 0;

    t = parsepath(ctx, tmp);

    if ((!t || strncmp(t, ctx->root, ctx->rootlen)) ||
	(ctx->rootlen && t[ctx->rootlen] && (t[ctx->rootlen] != '/')) || (!ctx->allow_dotfiles && strstr(t, "/."))) {
	Debug((DEBUG_PATH, "- %s = NULL\n", __func__));
	return NULL;
    }
    Debug((DEBUG_PATH, "- %s = %s\n", __func__, t));
    return t;
}

/* the rewrite rules for a path from abspath(); NULL if the result is not valid */
char *rewritepath(struct context *ctx __attribute__((unused)), char *t)
{
#ifdef WITH_PCRE2
    static char pcretmp[PATH_MAX + 1];
    if (t && PCRE_exec(t, pcretmp, sizeof(pcretmp)))
	t = (*pcretmp && !dot_component(pcretmp, ctx->allow_dotfiles)) ? pcretmp : NULL;
#endif				/* WITH_PCRE2 */
    Debug((DEBUG_PATH, "  %s = %s\n", __func__, t ? t : "NULL"));
    return t;
}

char *buildpath(struct context *ctx, char *path)
{
    return rewritepath(ctx, abspath(ctx, path));
}

/* the upload regex matches path */
static int incoming_match(struct context *ctx, char *path)
{
    int res;

    if (!ctx->incoming || !path || !strchr(path, '/'))
	return 0;
    Debug((DEBUG_PATH, "  is_incoming %s\n", path));
    if ((res = regexec(ctx->incoming, path, 0, NULL, 0))) {
	if (res != REG_NOMATCH) {
	    char buf[160];
	    regerror(res, ctx->incoming, buf, sizeof(buf));
	    logmsg("%s: match error for the upload regex: %s", ctx->user, buf);
	}
	return 0;
    }
    Debug((DEBUG_PATH, "  regex passed"));
    return -1;
}

// never the directory "/": its owner is not an upload directory owner
static int is_root_dir(struct stat *st)
{
    struct stat root;
    return stat("/", &root) || (root.st_dev == st->st_dev && root.st_ino == st->st_ino);
}

/* is_incoming: the MLST and MLSD c and m facts; an absolute path gets its own lookup, a relative one (it resolves against
 * the process directory, which a listing changes) uses st of the listed object; changes no ids */
int is_incoming(struct context *ctx, char *path, struct stat *st)
{
    struct stat own;
    if (!incoming_match(ctx, path))
	return 0;
    if (*path == '/') {
	if (pickystat(ctx, &own, path) || !S_ISDIR(own.st_mode))
	    return 0;
	st = &own;
    }
    return !is_root_dir(st) && ids_incoming_ok(st);
}

/* check_incoming: as is_incoming(), logs a refused owner, sets the umask of the upload; changes no ids */
int check_incoming(struct context *ctx, char *path, struct stat *st, u_int mask)
{
    if (!incoming_match(ctx, path) || is_root_dir(st))
	return 0;
    if (!ids_incoming_ok(st)) {
	logmsg("%s: upload directory %s refused: owned by uid %lu, gid %lu", ctx->user, path, (u_long) st->st_uid, (u_long) st->st_gid);
	return 0;
    }
    ctx->umask = mask ? mask : (u_int) (~(st->st_mode & 0777) | 022);
    Debug((DEBUG_PATH, "  umask set to %.4o\n", ctx->umask));
    return -1;
}
