/*
 * pcre_rewrite.c
 * (C)1999-2011 Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef WITH_PCRE2
#include <pcre2.h>
#endif
#include "headers.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#ifdef WITH_PCRE2
struct pcre_rule {
    pcre2_code *p;
    PCRE2_SIZE rlength;		/* strlen(replacement string) */
    struct pcre_rule *next;
    char *flags;
    char replacement[1];
};
#endif

static struct pcre_rule *pcre_start = NULL, *pcre_last = NULL;

int PCRE_add(char *regex, char *replacement, char *flags)
{
    struct pcre_rule *pr;
    size_t rlen = strlen(replacement);
#ifdef WITH_PCRE2
    int errorcode;
    PCRE2_SIZE erroffset;
#endif

    if (!flags || !*flags)
	flags = "L";

    // replacement[1] holds the NUL of the replacement, the flags follow it
    size_t len = sizeof(struct pcre_rule) + rlen + strlen(flags) + 1;
    pr = Xcalloc(1, len);

#ifdef WITH_PCRE2
    pr->p = pcre2_compile((PCRE2_SPTR) regex, PCRE2_ZERO_TERMINATED, FTPD_PCRE2_UTF, &errorcode, &erroffset, NULL);
    if (!pr->p) {
	PCRE2_UCHAR buffer[256];
	pcre2_get_error_message(errorcode, buffer, sizeof(buffer));
	logmsg("pcre2_compile: %s: %s", regex, buffer);
	free(pr);
	return -1;
    }
#endif

    strcpy(pr->replacement, replacement);
    pr->flags = pr->replacement + rlen + 1;
    strcpy(pr->flags, flags);
    pr->next = NULL;

    if (!pcre_start)
	pcre_start = pcre_last = pr;
    else {
	pcre_last->next = pr;
	pcre_last = pr;
    }

    Debug((DEBUG_PROC, " PCRE_add(%s, %s, %s)\n", regex, replacement, flags));
    return 0;
}

/* 0: no rule matches; -1: outbuf holds the new path, an empty one for a rejected path */
int PCRE_exec(const char *inbuf, char *outbuf, size_t outlen)
{
    int restarts = 20, changed = 0;
    struct pcre_rule *pr = pcre_start;
    size_t tbuflen = 2 * outlen;
    char *tbuf = alloca(tbuflen);

    if (!pcre_start)
	return 0;		/* no match */

    strncpy(tbuf, inbuf, tbuflen);
    tbuf[tbuflen - 1] = 0;

    while (pr) {
	int m;
#ifdef WITH_PCRE2
	PCRE2_SIZE outlength = (PCRE2_SIZE) outlen;
	pcre2_match_data *match_data = pcre2_match_data_create_from_pattern(pr->p, NULL);
	m = match_data ? pcre2_substitute(pr->p, (PCRE2_SPTR) tbuf, PCRE2_ZERO_TERMINATED, 0, PCRE2_SUBSTITUTE_EXTENDED, match_data,
					  NULL, (PCRE2_SPTR) pr->replacement, PCRE2_ZERO_TERMINATED, (PCRE2_UCHAR8 *) outbuf,
					  &outlength) : PCRE2_ERROR_NOMEMORY;
	pcre2_match_data_free(match_data);

	if (m < 0) {
	    PCRE2_UCHAR buffer[160];
	    pcre2_get_error_message(m, buffer, sizeof(buffer));
	    logmsg("rewrite of %s failed: %s", inbuf, buffer);
	    *outbuf = 0;	/* reject */
	    return -1;
	}

	if (m > 0) {
	    if (!strcmp(pr->flags, "N")) {	/* Next: the rules again, on the new path */
		if (!restarts--) {
		    logmsg("rewrite of %s: too many N rules apply", inbuf);
		    *outbuf = 0;
		    return -1;
		}
		strncpy(tbuf, outbuf, tbuflen);
		tbuf[tbuflen - 1] = 0;
		changed = 1;
		pr = pcre_start;
		continue;
	    }
	    if (!strcmp(pr->flags, "R"))	/* Reject */
		*outbuf = 0;
	    Debug((DEBUG_PROC, " PCRE_exec(%s) = %s\n", inbuf, outbuf));
	    return -1;
	}
#endif				/* WITH_PCRE2 */
	pr = pr->next;
    }
    if (changed)		/* the result of the last N rule */
	strcpy(outbuf, tbuf);
    return changed ? -1 : 0;
}
