/*
 * parse.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"
#include <grp.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

int get_request_index(struct service_req *cmds, char *cmd)
{
    static int requests_count = 0, requests_site_count = 0;
    int i, len, mid, start = 0;

    if (!requests_count) {
	struct service_req *c;
	char *s;

	for (s = NULL, c = requests; c->cmd; c++, requests_count++) {
	    if (s && 0 < strcasecmp(s, c->cmd))
		logmsg("Warning! Check request array sort order! " "%s > %s", s, c->cmd);
	    s = c->cmd;
	}
	for (s = NULL, c = requests_site; c->cmd; c++, requests_site_count++) {
	    if (s && 0 < strcasecmp(s, c->cmd))
		logmsg("Warning! Check requests_site array sort order! " "%s > %s", s, c->cmd);
	    s = c->cmd;
	}
    }

    len = (cmds == requests) ? requests_count : requests_site_count;

    do {
	mid = len / 2;
	i = strcasecmp(cmd, cmds[start + mid].cmd);
	if (i < 0)
	    len = mid;
	else if (!i)
	    return start + mid;
	else
	    start += mid, len -= mid;
    }
    while (mid);
    return -1;
}

/* the commands that use a REST or RANG restart point */
static int is_transfer(struct service_req *c)
{
    return c->handler == h_retr || c->handler == h_stor || c->handler == h_appe || c->handler == h_stou
	|| c->handler == h_list || c->handler == h_nlst || c->handler == h_mlsd;
}

/* the commands that open, use or end a data connection: they end a TLS shutdown that still waits */
static int uses_data(struct service_req *c)
{
    return is_transfer(c) || c->handler == h_pasv || c->handler == h_epsv || c->handler == h_lpsv || c->handler == h_port
	|| c->handler == h_eprt || c->handler == h_lprt || c->handler == h_esta || c->handler == h_estp || c->handler == h_abor
	|| c->handler == h_rein || c->handler == h_quit;
}

/* REST and RANG apply only to the transfer command after them, also if it is refused; a pending transfer or HASH keeps its own */
static void end_restart(struct context *ctx)
{
    if (!ctx->transfer_in_progress && ctx->ffn < 0) {
	ctx->io_offset = 0;
	ctx->io_offset_start = 0;
	ctx->io_offset_end = -1;
    }
}

void checkcmd(struct context *ctx, char *cmd)
{
    int i, do_log = 0, transfer = 0;
    static int idx_site = -1, idx_rnto, idx_chmod, idx_pass, idx_noop, idx_mff, idx_mfmt, idx_hash;
    struct service_req *cmds = requests;
    set64 req = ctx->requests, req_dunno = ctx->requests_dunno, req_log = ctx->requests_log;
    struct acl_set **ras = requests_aclset;
    char *cpy = alloca(strlen(cmd) + 1), *arg = NULL, *site = NULL, *list_other = NULL;

    Debug((DEBUG_COMMAND, "+ %s (%s)\n", __func__, cmd));
    strcpy(cpy, cmd);
    ctx->regex_error = 0;
    list_target_clear();

  try_site:

    i = 0;
    while (*cmd && !isalpha((int) *cmd))
	cmd++;

    if (*cmd) {
	char *t = cmd;
	while (*t && !isspace((int) *t))
	    t++;
	if (*t)
	    arg = t + 1;
	else
	    arg = NULL;
	*t++ = 0;
    }

    i = get_request_index(cmds, cmd);

    if (idx_site < 0) {
	idx_pass = get_request_index(requests, "pass");
	idx_site = get_request_index(requests, "site");
	idx_rnto = get_request_index(requests, "rnto");
	idx_noop = get_request_index(requests, "noop");
	idx_mff = get_request_index(requests, "mff");
	idx_mfmt = get_request_index(requests, "mfmt");
	idx_chmod = get_request_index(requests_site, "chmod");
	idx_hash = get_request_index(requests, "hash");
    }

    if (!site && i != idx_rnto)
	ctx->last_command_was_rnfr = 0;

    if (i < 0) {
	if (do_log)
	    ftp_log(ctx, LOG_COMMAND | LOG_OVERRIDE, cpy);
	reply(ctx, MSG_500_Syntax_cmd_unrec);
	Debug((DEBUG_COMMAND, "- %s (command unrecognized)\n", __func__));
	return;
    }

    transfer = cmds == requests && is_transfer(cmds + i);

    if (!SET64_ISSET(i, req)) {
	ftp_log(ctx, LOG_COMMAND | ((do_log || SET64_ISSET(i, req_log)) ? LOG_OVERRIDE : 0),
		(!site && (i == idx_pass) && !ctx->anonymous) ? "PASS ???" : cpy);
	if (transfer)
	    end_restart(ctx);
	if (ctx->state == ST_conn)
	    reply(ctx, MSG_530_Not_logged_in);
	else
	    reply(ctx, MSG_502_Command_not_implemented);
	Debug((DEBUG_COMMAND, "- %s (not available)\n", __func__));
	return;
    }

    if (!arg && cmds[i].arg_needed) {
	int rule_log = 0;
	// an undecided command: a rule that needs no argument or path (a time element) gives the log flag
	if (SET64_ISSET(i, req_dunno)) {
	    enum token res = eval_acl_set(ctx, ras[i], NULL, NULL, 0, &rule_log);
	    if (res != S_permit && res != S_deny)
		rule_log = 0;
	}
	ftp_log(ctx, LOG_COMMAND | ((do_log || rule_log || SET64_ISSET(i, req_log)) ? LOG_OVERRIDE : 0),
		(!site && (i == idx_pass) && !ctx->anonymous) ? "PASS ???" : cpy);
	if (transfer)
	    end_restart(ctx);
	reply(ctx, MSG_501_Syntax_error_arg_req);
	Debug((DEBUG_COMMAND, "- %s (syntax error)\n", __func__));
	return;
    }

    // each command of a logged-in session runs with its ids, also the lookups of its listing target
    if (!site && ctx->state == ST_pass) {
	void (*h)(struct context *, char *) = cmds[i].handler;
	ids_session(ctx);
	if (h == h_list || h == h_nlst || h == h_mlsd || (h == h_stat && arg && *arg))
	    list_other = list_target_set(ctx, h == h_mlsd ? List_mlsd : (h == h_nlst ? List_nlst : List_list), h == h_stat, arg);
    }

    if (SET64_ISSET(i, req_dunno)) {
	int res = 0, rule_log;
	size_t n;
	char *path = NULL, *home;
	char *t = (arg && *arg) ? arg : NULL;
	// the path that the handler acts on: CDUP and STOU ignore the argument, a listing without one lists "."
	if (cmds[i].handler == h_cdup)
	    t = "..";
	else if (cmds[i].handler == h_stou)
	    t = ".";
	else if (!t && (cmds[i].handler == h_list || cmds[i].handler == h_nlst || cmds[i].handler == h_mlsd || cmds[i].handler == h_mlst))
	    t = ".";
	if (t && cmds[i].buildpath) {
	    if ((!site && (i == idx_mff || i == idx_mfmt)) || (site && (i == idx_chmod))) {
		for (; *t && !isspace((int) *t); t++);
		// MFF and MFMT take the name after one space, SITE CHMOD after all spaces
		if (*t)
		    t++;
		if (site)
		    for (; *t && isspace((int) *t); t++);
	    }
	    path = (cmds[i].handler == h_cwd || cmds[i].handler == h_cdup) ? cwd_path(ctx, t) : buildpath(ctx, t);
	} else if (!arg && ctx->filename[0] && (cmds[i].handler == h_hash || cmds[i].handler == h_site_checksum))
	    path = ctx->filename;	// without an argument they use the file of the last transfer or checksum (checksum_start())

	res = eval_acl_set(ctx, ras[i], arg, path, 0, &rule_log);

	// a listing of another directory than the argument (an option or a pattern): the rules must permit it too
	if (res == S_permit && list_other) {
	    int other_log;
	    res = eval_acl_set(ctx, ras[i], arg, list_other, 0, &other_log);
	    rule_log |= other_log;
	}

	// CWD "~" enters the path below the home directory if the literal path does not exist: the rules must permit both
	if (res == S_permit && cmds[i].handler == h_cwd && t && (home = cwd_home_arg(ctx, t)) && (path = buildpath(ctx, home))) {
	    int home_log;
	    res = eval_acl_set(ctx, ras[i], arg, path, 0, &home_log);
	    rule_log |= home_log;
	}

	// RETR can send a conversion of the path without its suffix (convstat()): the rules must permit that path too
	if (res == S_permit && cmds[i].handler == h_retr && path && (n = conv_suffix_len(path))) {
	    int conv_log;
	    path[strlen(path) - n] = 0;
	    res = eval_acl_set(ctx, ras[i], arg, path, 0, &conv_log);
	    rule_log |= conv_log;
	}

	if (res != S_permit) {
	    ftp_log(ctx, LOG_COMMAND | ((do_log || rule_log) ? LOG_OVERRIDE : 0),
		    (!site && (i == idx_pass) && !ctx->anonymous) ? "PASS ???" : cpy);
	    if (transfer)
		end_restart(ctx);
	    if (ctx->state == ST_conn)
		reply(ctx, MSG_530_Not_logged_in);
	    else if (!site && i == idx_hash)
		reply(ctx, MSG_556_Not_hashable);
	    else
		reply(ctx, MSG_504_Command_not_implemented);
	    Debug((DEBUG_COMMAND, "- %s (not for this parameter)\n", __func__));
	    return;
	}
	if (rule_log)
	    do_log = 1;
    }

    // the SITE rules first, then the rules of the SITE command
    if (!site && i == idx_site) {
	if (SET64_ISSET(i, req_log))
	    do_log = 1;
	site = "site ";
	cmds = requests_site;
	req = ctx->requests_site;
	req_log = ctx->requests_site_log;
	req_dunno = ctx->requests_site_dunno;
	ras = requests_site_aclset;
	cmd = arg;
	arg = NULL;
	if (cmd)
	    goto try_site;
    }

    ftp_log(ctx, LOG_COMMAND | ((do_log || SET64_ISSET(i, req_log)) ? LOG_OVERRIDE : 0), (!site && (i == idx_pass)
											  && !ctx->anonymous) ? "PASS ???" : cpy);

    if (i != idx_noop)
	io_sched_renew_proc(ctx->io, ctx, (void *) cleanup);

    if (cmds == requests && uses_data(cmds + i))
	cleanup_data_pending_end(ctx);	// no new data connection or transfer may share ctx->dfn and ctx->ssl_d with it
    cmds[i].handler(ctx, arg);

    if (transfer)
	end_restart(ctx);
    DebugOut(DEBUG_COMMAND);
}
