/*
 * pammavis [ -s service ]
 *
 * $Id$
 */

#include "misc/sysconf.h"
#include <string.h>
#include "mavis.h"
#include "misc/memops.h"
#include <pwd.h>
#include <sys/types.h>
#include <grp.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
#ifdef HAVE_SECURITY_PAM_APPL_H
#include <security/pam_appl.h>
#else
#include <pam/pam_appl.h>
#endif
#include "groups.h"
#include "misc/version.h"

static char *service = "mavis";

static void usage(void)
{
    fprintf(stderr,		// The comments are here to keep indent(1) from messing with code formatting.
	    "\n"		//
	    "Usage: pammavis <options>]\n"	//
	    "\n"		//
	    "Options:\n"	//
	    "  -s <service>     PAM service to use (default: mavis)\n"	//
	    "\n");
    exit(-1);
}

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
    struct pam_response *reply = calloc(num_msg, sizeof(struct pam_response));

    for (int count = 0; count < num_msg; count++)
	switch (msg[count]->msg_style) {
	case PAM_PROMPT_ECHO_ON:
	    reply[count].resp = strdup(((struct appdata *) appdata_ptr)->user);
	    break;
	case PAM_PROMPT_ECHO_OFF:
	    reply[count].resp = strdup(((struct appdata *) appdata_ptr)->pass);
	case PAM_TEXT_INFO:
	    break;
	default:
	    while (--count > -1)
		free(reply[count].resp);
	    free(reply);
	    return PAM_CONV_ERR;	/* won't happen */
	}

    *response = reply;
    return PAM_SUCCESS;
}

static int check_auth(char *user, char *pass, int chpass, const char **pamerr)
{
    struct pam_conv pc = { 0 };
    struct appdata ad;
    pam_handle_t *ph;
    int res;

    ad.user = user, ad.pass = pass;

    pc.conv = &pam_conv;
    pc.appdata_ptr = &ad;

    res = pam_start(service, user, &pc, &ph);

    if (res != PAM_SUCCESS)
	return res;

    res = chpass ? pam_chauthtok(ph, PAM_SILENT) : pam_authenticate(ph, PAM_SILENT);

    /* check whether user account is to be considered healthy */
    if (res == PAM_SUCCESS)
	res = pam_acct_mgmt(ph, PAM_SILENT);

    *pamerr = pam_strerror(ph, res);

    pam_end(ph, res);

    return res;
}

struct credentials {
    uid_t uid;
    gid_t gid;
    char *dir, *shell;
    char gids[2048];
};

// 0: read; -1: no passwd entry; 1: the group list is not complete
static int read_credentials(char *user, struct credentials *c)
{
    struct passwd *pw = getpwnam(user);
    if (!pw)
	return -1;
    if (!groups_getlist(pw->pw_name, pw->pw_gid, c->gids, sizeof(c->gids)))
	return 1;
    c->uid = pw->pw_uid;
    c->gid = pw->pw_gid;
    c->dir = pw->pw_dir ? Xstrdup(pw->pw_dir) : NULL;
    c->shell = pw->pw_shell ? Xstrdup(pw->pw_shell) : NULL;
    return 0;
}

// r: the result of read_credentials(); 1 prints the FAIL result
static void print_credentials(int r, struct credentials *c)
{
    if (r) {
	printf("%d %s\n%d %s\n", AV_A_COMMENT, GROUPS_INCOMPLETE, AV_A_RESULT, AV_V_RESULT_FAIL);
	return;
    }
    printf("%d %lu\n", AV_A_UID, (u_long) c->uid);
    printf("%d %lu\n", AV_A_GID, (u_long) c->gid);
    printf("%d %s\n", AV_A_GIDS, c->gids);
    if (c->dir)
	printf("%d %s\n", AV_A_HOME, c->dir);
    if (c->shell)
	printf("%d %s\n", AV_A_SHELL, c->shell);
}

int main(int argc, char **argv)
{
    extern char *optarg;
    extern int optind;
    int c;

    char buf[4096], *user = NULL, *pass = NULL, *pass_new = NULL, *gids_line = NULL;
    int tact_auth = 0;
    int tact_info = 0;
    int tact_chpw = 0;
    int tact_other = 0;
    int caller_cap_chpw = 0;
    int more = 0;		// 1: the next read goes on with the line of buf
    int in_gids = 0;		// 1: that line is the GIDS line of the request

    while ((c = getopt(argc, argv, "s:")) != EOF)
	switch (c) {
	case 's':
	    service = optarg;
	    break;
	default:
	    usage();
	    exit(EX_OK);
	}

    if (argv[optind])
	usage();

    if (snprintf(buf, sizeof(buf), "/etc/pam.d/%s", service) < (int) sizeof(buf)) {
	if (access(buf, F_OK))
	    fprintf(stderr,
		    "Service file %s for PAM service %s does not exist, you may need to specify "
		    "a valid service using the '-s <service>' option.\n", buf, service);
    }

    if (geteuid())
	fprintf(stderr, "Not running as root, PAM may or may not work as expected.\n");

    while (fgets(buf, sizeof(buf), stdin)) {
	int mavis_attr;
	char mavis_val[4096];
	int rest = more;
	more = !strchr(buf, '\n');
	if (rest) {		// the rest of a line longer than buf: no attribute line of its own
	    if (in_gids) {
		gids_line = Xrealloc(gids_line, strlen(gids_line) + strlen(buf) + 1);
		strcat(gids_line, buf);
	    } else
		printf("%s", buf);
	} else if (2 == sscanf(buf, "%d%[^\n]\n", &mavis_attr, mavis_val) && *mavis_val) {
	    in_gids = mavis_attr == AV_A_GIDS;
	    if (in_gids) {	// printed with the answer, see keep_gids
		free(gids_line);
		gids_line = Xstrdup(buf);
	    } else
		printf("%s", buf);
	    switch (mavis_attr) {
	    case AV_A_USER:
		user = strdup(mavis_val + 1);
		break;
	    case AV_A_PASSWORD:
		pass = strdup(mavis_val + 1);
		break;
	    case AV_A_PASSWORD_NEW:
		pass_new = strdup(mavis_val + 1);
		break;
	    case AV_A_TACTYPE:
		tact_auth = !strcmp(mavis_val + 1, AV_V_TACTYPE_AUTH);
		tact_info = !strcmp(mavis_val + 1, AV_V_TACTYPE_INFO);
		tact_chpw = !strcmp(mavis_val + 1, AV_V_TACTYPE_CHPW);
		tact_other = !tact_auth && !tact_info && !tact_chpw;
		break;
	    case AV_A_CALLER_CAP:
		caller_cap_chpw = strstr(mavis_val + 1, ":chpw:") ? 1 : 0;
		break;
	    default:;
	    }
	} else if (!strcmp(buf, "=\n")) {
	    struct credentials cr = { 0 };
	    int r = -2;		// -2: read_credentials() not called
	    int result = MAVIS_FINAL;
	    int keep_gids = 1;	// 0: the answer has the GIDS of this program, or none
	    *buf = 0;

	    if (tact_other)	// this program checks only AUTH and CHPW and answers INFO: the next module, if any, decides
		result = MAVIS_DOWN;	// the echo above keeps the result
	    else if (!user || !getpwnam(user))	// as in pammavis-mt: the next module decides
		result = MAVIS_DOWN;
	    else if ((tact_auth && !pass) || (tact_chpw && (!pass || !pass_new)))	// a password is missing, as in pammavis-mt
		printf("%d %s\n", AV_A_RESULT, AV_V_RESULT_FAIL);
	    else if (pass) {
		const char *pamerr = NULL;
		int res = check_auth(user, pass, 0, &pamerr);
		// the passwd entry and the group list of the answer before the password change, so that a FAIL leaves the password as it is
		if ((res == PAM_SUCCESS || res == PAM_AUTHTOK_EXPIRED) && tact_chpw && pass_new && (r = read_credentials(user, &cr))) {
		    pamerr = r < 0 ? "passwd entry changed" : GROUPS_INCOMPLETE;
		    res = PAM_AUTH_ERR;
		    keep_gids = 0;
		}
		if ((res == PAM_SUCCESS || res == PAM_AUTHTOK_EXPIRED) && tact_chpw && pass_new) {
		    free(pass);
		    pass = pass_new;
		    pass_new = NULL;
		    res = check_auth(user, pass, 1, &pamerr);
		}

		switch (res) {
		case PAM_SUCCESS:
		    if (r == -2)
			r = read_credentials(user, &cr);
		    if (r < 0)	// not found by getpwnam()
			result = MAVIS_DOWN;
		    else {
			print_credentials(r, &cr);
			keep_gids = 0;
			if (!r)	// PAM checks each password: the daemon must not keep a hash of it
			    printf("%d %s\n%d %s\n%d 1\n", AV_A_RESULT, AV_V_RESULT_OK, AV_A_DBPASSWORD, pass, AV_A_PASSWORD_ONESHOT);
		    }
		    break;
		case PAM_USER_UNKNOWN:
		    result = MAVIS_DOWN;
		    break;
		case PAM_AUTHTOK_EXPIRED:
		    if (caller_cap_chpw) {
			printf("%d %s\n%d %s\n%d 1\n", AV_A_RESULT, AV_V_RESULT_OK, AV_A_DBPASSWORD, pass, AV_A_PASSWORD_MUSTCHANGE);
			break;
		    }
		default:
		    if (pamerr)
			printf("%d %s\n", AV_A_COMMENT, pamerr);
		    printf("%d %s\n", AV_A_RESULT, AV_V_RESULT_FAIL);
		    break;
		}
	    } else if ((r = read_credentials(user, &cr)) < 0)
		result = MAVIS_DOWN;
	    else {
		print_credentials(r, &cr);
		keep_gids = 0;
		if (tact_info && !r)
		    printf("%d %s\n", AV_A_RESULT, AV_V_RESULT_OK);
	    }

	    if (keep_gids && gids_line)
		printf("%s", gids_line);
	    printf("=%d\n", result);
	    free(cr.dir);
	    free(cr.shell);
	    free(gids_line);
	    gids_line = NULL;

	    fflush(stdout);

	    if (user) {
		free(user);
		user = NULL;
	    }
	    if (pass) {
		free(pass);
		pass = NULL;
	    }
	    if (pass_new) {
		free(pass_new);
		pass_new = NULL;
	    }
	    tact_auth = 0;
	    tact_info = 0;
	    tact_chpw = 0;
	    tact_other = 0;
	    caller_cap_chpw = 0;
	} else {
	    fprintf(stderr, "%s: Protocol violation. Exiting.\n", argv[0]);
	    exit(-1);
	}
    }

    exit(-1);
}
