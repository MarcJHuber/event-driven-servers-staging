/*
 * libmavis_pam.c
 *
 * Pluggable Authentication Modules support for MAVIS
 *
 * (C)2000-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#define MAVIS_name "pam"

#include "misc/sysconf.h"
#include "misc/strops.h"
#include "misc/memops.h"
#include "log.h"
#include "debug.h"
#include <pwd.h>
#include <sys/types.h>
#include <grp.h>
#include <errno.h>
#include <unistd.h>
#include <dlfcn.h>
#ifdef HAVE_SECURITY_PAM_APPL_H
#include <security/pam_appl.h>
#else
#include <pam/pam_appl.h>
#endif
#include "ids.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define MAVIS_CTX_PRIVATE	\
	int initialized;	\
	int ftp_chroot;		\
	char *service;

#include "mavis.h"
#include "syscred.h"

struct appdata {
    char *user;
    char *pass;
};

/*
 * The conversation function. Alas, OSF-RFC 86.0 doesn't go into
 * much detail, so this is largely based upon linux-pam documentation.
 */
static int pam_conv(int num_msg, PAM_CONV_ARG2_TYPE ** msg, struct pam_response **response, void *appdata_ptr)
{
    struct pam_response *reply = Xcalloc(num_msg, sizeof(struct pam_response));

    for (int count = 0; count < num_msg; count++)
	switch (msg[count]->msg_style) {
	case PAM_PROMPT_ECHO_ON:
	    reply[count].resp = Xstrdup(((struct appdata *) appdata_ptr)->user);
	    break;
	case PAM_PROMPT_ECHO_OFF:
	    reply[count].resp = Xstrdup(((struct appdata *) appdata_ptr)->pass);
	case PAM_TEXT_INFO:
	    break;
	default:
	    while (--count > -1)
		Xfree(&reply[count].resp);
	    Xfree(&reply);
	    return PAM_CONV_ERR;	/* won't happen */
	}

    *response = reply;
    return PAM_SUCCESS;
}

static char *pam_user_copy(pam_handle_t *ph)
{
    const void *item = NULL;
    return pam_get_item(ph, PAM_USER, (void *) &item) == PAM_SUCCESS && item ? Xstrdup((char *) item) : NULL;
}

// pam_user: copies of PAM_USER after each step (a PAM module can change it)
static int check_auth(mavis_ctx * mcx, char *user, char *pass, struct syscred_pam *pam_user)
{
    struct pam_conv pc = { 0 };
    struct appdata ad;
    pam_handle_t *ph;
    int res;

    ad.user = user, ad.pass = pass;

    pc.conv = &pam_conv;
    pc.appdata_ptr = &ad;

    res = pam_start(mcx->service, user, &pc, &ph);

    if (res != PAM_SUCCESS)
	return 0;

    res = pam_authenticate(ph, PAM_SILENT);
    pam_user->name[pam_user->steps++] = pam_user_copy(ph);

    /* check whether user account is to be considered healthy */
    if (res == PAM_SUCCESS) {
	res = pam_acct_mgmt(ph, PAM_SILENT);
	pam_user->name[pam_user->steps++] = pam_user_copy(ph);
    }

    pam_end(ph, res);

    return res == PAM_SUCCESS;
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx * mcx)
{
    DebugIn(DEBUG_MAVIS);
    if (!mcx->initialized) {
	mcx->initialized++;
	if (!mcx->service)
	    mcx->service = Xstrdup("mavis");
	if (geteuid())
	    logmsg("Warning: PAM module may require root privileges");
    }
    DebugOut(DEBUG_MAVIS);
    return MAVIS_INIT_OK;
}

/*
chroot = yes | no service = name
*/
#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx * mcx, struct sym *sym)
{
    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_chroot:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->ftp_chroot = parse_bool(sym);
	    continue;
	case S_service:
	    sym_get(sym);
	    parse(sym, S_equal);
	    strset(&mcx->service, sym->buf);
	    sym_get(sym);
	    continue;
	case S_eof:
	case S_closebra:
	    return MAVIS_CONF_OK;
	case S_action:
	    mavis_module_parse_action(mcx, sym);
	    continue;
	default:
	    parse_error_expect(sym, S_script, S_service, S_chroot, S_action, S_closebra, S_unknown);
	}
    }
}


#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx * mcx)
{
    Xfree(&mcx->service);
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx * mcx, av_ctx ** ac)
{
    struct syscred c;
    enum syscred_status status;
    char *t, *u, *p, *m;
    struct syscred_pam pam_user = { 0 };
    struct mavis_ids ids;
    int res;

    t = av_get(*ac, AV_A_TYPE);
    u = av_get(*ac, AV_A_USER);
    p = av_get(*ac, AV_A_PASSWORD);

    if (!t || strcmp(t, AV_V_TYPE_FTP))
	return MAVIS_DOWN;

/* no VHOST support yet */
    m = av_get(*ac, AV_A_FTP_ANONYMOUS);
    if (m && !strcmp(m, AV_V_BOOL_TRUE))
	return MAVIS_DOWN;

    // a copy: a PAM module that calls getpwnam() does not change it
    if ((status = syscred_passwd(u, &c)) != SYSCRED_OK)
	return syscred_refuse(*ac, &c, status);

    if (!c.pw.pw_dir) {
	syscred_free(&c);
	syscred_unset(*ac);
	av_set(*ac, AV_A_COMMENT, "home dir not set");
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_FAIL);
	return MAVIS_FINAL;
    }

    if (mavis_ids_switch(0, getegid(), &ids)) {
	syscred_free(&c);
	av_set(*ac, AV_A_COMMENT, "can't change the effective user id");
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	return MAVIS_DOWN;
    }
    res = check_auth(mcx, u, p, &pam_user);
    mavis_ids_restore(&ids);

    /* The PAM routines may have spoiled our logging identity. */
    logopen();

    if (!res) {
	syscred_pam_free(&pam_user);
	syscred_free(&c);
	syscred_unset(*ac);
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_FAIL);
	return MAVIS_FINAL;
    }

    // the entry of the user that PAM accepted, and its groups
    status = syscred_recheck(u, &c);
    if (status == SYSCRED_OK)
	status = syscred_pam_user(&pam_user, u, &c);
    syscred_pam_free(&pam_user);
    if (status == SYSCRED_OK && !c.pw.pw_dir) {
	status = SYSCRED_FAIL;
	c.comment = "home dir not set";
    }
    if (status == SYSCRED_OK)
	status = syscred_groups(&c, 1024);
    if (status != SYSCRED_OK) {
	int result = syscred_refuse(*ac, &c, status);
	syscred_free(&c);
	return result;
    }

    syscred_accept(*ac, &c);	// no RESULT: the auth module compares DBPASSWORD
    av_set(*ac, AV_A_DBPASSWORD, p);
    if (mcx->ftp_chroot) {
	t = strstr(c.pw.pw_dir, "/./");
	if (t) {
	    *t = 0;
	    av_set(*ac, AV_A_HOME, t + 2);
	} else
	    av_set(*ac, AV_A_HOME, "/");
	av_set(*ac, AV_A_ROOT, c.pw.pw_dir);
    } else {
	av_set(*ac, AV_A_HOME, c.pw.pw_dir);
	av_set(*ac, AV_A_ROOT, "/");
    }
    syscred_free(&c);
    return MAVIS_FINAL;
}

#define HAVE_mavis_new
static void mavis_new(mavis_ctx * pc)
{
    pc->ftp_chroot = -1;
}

#include "mavis_glue.c"
