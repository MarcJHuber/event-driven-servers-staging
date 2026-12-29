/*
 * groups.c
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#include "misc/sysconf.h"
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <grp.h>
#include <sys/types.h>
#include <limits.h>
#include <unistd.h>
#include <stdlib.h>
#include "misc/memops.h"
#include "debug.h"
#include "groups.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#ifndef NGROUPS
#define NGROUPS 100
#endif

char *groups_list2ascii(size_t size, gid_t * list, char *buf, size_t buflen)
{
    char *t = buf;

    DebugIn(DEBUG_PROC);

    if (size > NGROUPS_MAX)
	size = NGROUPS_MAX;

    for (u_int i = 0; i < size; i++) {
	int len;
	if (i)
	    *t++ = ',';
	len = snprintf(t, (size_t) (buf + buflen - t), "%lu", (u_long) list[i]);
	if (len < buf + buflen - t)
	    t += len;
    }
    DebugOut(DEBUG_PROC);
    return buf;
}

void groups_ascii2list(char *alist, int *size, gid_t * list)
{
    char *t;
    char *next = alist;
    u_long g;
    int i = 0;

    DebugIn(DEBUG_PROC);

    while (next && i < NGROUPS_MAX) {
	t = strchr(alist, ',');
	if (t) {
	    *t = 0;
	    next = t + 1;
	} else
	    next = NULL;

	if (1 == sscanf(alist, "%lu", &g))
	    list[i++] = (gid_t) g;

	alist = next;
    }

    *size = i;
    DebugOut(DEBUG_PROC);
}

/*
 * Retrieving the group access list is rather inefficient, but we don't
 * really care, because we'll be using the caching module.
 */

// NULL: the list is not complete (more groups than fit into buf, or a lookup error)
char *groups_getlist(char *name, gid_t gid, char *buf, size_t buflen)
{
#ifdef HAVE_GETGROUPLIST
    GETGROUPLIST_ARG2_TYPE *g = NULL;
    int size = NGROUPS, n, r;
    char *b = buf;
    size_t left = buflen;

    DebugIn(DEBUG_MAVIS);

    // each entry needs at least 2 bytes of buf, so no more than buflen / 2 entries fit
    for (;;) {
	g = Xrealloc(g, (size_t) size * sizeof(*g));
	n = size;
	r = getgrouplist(name, (GETGROUPLIST_ARG2_TYPE) gid, g, &n);
	if (r > -1 || (size_t) size > buflen / 2)
	    break;
	size = n > size ? n : 2 * size;	// glibc sets n to the number of groups, the BSDs do not
    }

    *buf = 0;
    for (int i = 0; r > -1 && i < n; i++) {
	int j = snprintf(b, left, "%s%lu", i ? "," : "", (u_long) (gid_t) g[i]);
	if (j < 0 || (size_t) j >= left)
	    r = -1;
	else
	    b += j, left -= (size_t) j;
    }
    free(g);

    DebugOut(DEBUG_MAVIS);
    return r < 0 ? NULL : buf;
#else
    struct group *g;
    char *t = buf, **m;
    int len;

    DebugIn(DEBUG_MAVIS);

    len = snprintf(buf, buflen, "%lu", (u_long) gid);
    if (len < 0 || (size_t) len >= buflen) {
	DebugOut(DEBUG_MAVIS);
	return NULL;
    }
    t += len;

    setgrent();
    while (t) {
	errno = 0;
	if (!(g = getgrent())) {
	    if (errno)	// a read error, not the end of the group database
		t = NULL;
	    break;
	}
	if ((m = g->gr_mem)) {
	    while (*m && strcmp(*m, name))
		m++;
	    if (*m) {
		len = snprintf(t, (size_t) (buf + buflen - t), ",%lu", (u_long) g->gr_gid);
		t = (len < 0 || len >= buf + buflen - t) ? NULL : t + len;
	    }
	}
    }
    endgrent();
    DebugOut(DEBUG_MAVIS);
    return t ? buf : NULL;
#endif
}
