/*
 * h_cwd.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

/* the end of the parent directory in ctx->cwd for "..", or NULL at the root */
static char *parent_end(struct context *ctx)
{
    char *u;
    for (u = ctx->cwd + ctx->cwdlen; u > ctx->cwd + ctx->rootlen && *u != '/'; u--);
    return (*u == '/') ? u : NULL;
}

/* the directory that CWD enters, for the command rules: ".." is the parent of the current directory, without a rewrite */
char *cwd_path(struct context *ctx, char *arg)
{
    static char parent[PATH_MAX + 1];
    char *u;

    if (arg[0] == '.' && arg[1] == '.' && !arg[2] && (u = parent_end(ctx))) {
	// the empty cwd of a parent "/" below a root "/" is the path "/"
	snprintf(parent, sizeof(parent), "%.*s", (int) (u > ctx->cwd ? u - ctx->cwd : 1), ctx->cwd);
	return parent;
    }
    return buildpath(ctx, arg);
}

/* the argument below the home directory that CWD tries for "~" or "~/..." if the path does not exist, else NULL */
char *cwd_home_arg(struct context *ctx, char *arg)
{
    static char home[PATH_MAX + 1];

    if (arg[0] != '~' || (arg[1] != '/' && arg[1]))
	return NULL;
    if ((size_t) snprintf(home, sizeof(home), "/%s/%s", ctx->home + ctx->rootlen, arg + 1) >= sizeof(home))
	return NULL;
    return home;
}

void h_cwd(struct context *ctx, char *arg)
{
    char *t = NULL, *u = NULL;
    struct stat st;
    int r = -1;

    Debug((DEBUG_COMMAND, "+ %s %s\n", __func__, arg));

    if (arg[0] == '.' && arg[1] == '.' && !arg[2])
	u = parent_end(ctx);

  again:

    if (u) {
	*u = 0;
	ctx->cwdlen = (u_int) (u - ctx->cwd);
	acl_conf_readme(ctx);
	file2control(ctx, "250", ctx->readme);
	replyf(ctx, MSG_250_Dir_changed, ctx->cwdlen == ctx->rootlen ? "/" : ctx->cwd + ctx->rootlen);
    } else if ((t = buildpath(ctx, arg)) && !(r = pickystat(ctx, &st, t)) && S_ISDIR(st.st_mode)) {
	if ((st.st_mode & S_IXOTH) || ((st.st_mode & S_IXUSR) && (st.st_uid == ctx->uid)) || ((st.st_mode & S_IXGRP) && check_gids(ctx, st.st_gid))) {
	    u_int l = (u_int) strlen(t);

	    if (ctx->cwdlen >= sizeof(ctx->cwd)) {
		logerr("buffer too small in %s:%d (%s/%s)", __FILE__, __LINE__, ctx->user, t);
		reply(ctx, MSG_551_Internal_error);
		DebugOut(DEBUG_COMMAND);
		return;
	    }
	    strcpy(ctx->cwd, t);
	    ctx->cwdlen = l;
	    acl_conf_readme(ctx);
	    file2control(ctx, "250", ctx->readme);
	    replyf(ctx, MSG_250_Dir_changed, ctx->cwdlen == ctx->rootlen ? "/" : ctx->cwd + ctx->rootlen);
	} else
	    reply(ctx, MSG_550_Permission_denied);
    } else {
	if (r && (arg = cwd_home_arg(ctx, arg)))
	    goto again;

	reply(ctx, MSG_501_No_such_dir);
    }

    DebugOut(DEBUG_COMMAND);
}

void h_cdup(struct context *ctx, char *arg __attribute__((unused)))
{
    h_cwd(ctx, "..");
}
