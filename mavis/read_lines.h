#ifndef __READ_LINES_H__
#define __READ_LINES_H__

#include <string.h>
#include "misc/io.h"
#include "log.h"

/*
 * Reads fd into buf and calls match() for each line that ends with '\n', until match() returns nonzero; that line
 * (NUL-terminated, in buf) is the result, else NULL. A line that does not fit into buf, or that has a NUL, is logged
 * and skipped.
 */
static __inline__ char *read_lines(int fd, char *buf, size_t buflen, const char *file, int (*match)(char *, void *), void *data)
{
    size_t offset = 0;
    ssize_t inlength;
    int skip = 0;

    while ((inlength = Read(fd, buf + offset, buflen - 1 - offset)) > 0) {
	char *linestart = buf, *end = buf + offset + inlength, *lineend;
	*end = 0;

	if (skip) {
	    if (!(lineend = memchr(buf, '\n', end - buf)))
		continue;	// offset is 0: drop all of it
	    linestart = lineend + 1;
	    skip = 0;
	}

	while ((lineend = memchr(linestart, '\n', end - linestart))) {
	    *lineend = 0;
	    if (memchr(linestart, 0, lineend - linestart))
		logmsg("%s: a line with a NUL byte is skipped", file);
	    else if (match(linestart, data))
		return linestart;
	    linestart = lineend + 1;
	}

	offset = end - linestart;
	if (offset == buflen - 1) {
	    // a full buffer without a line end: a read of 0 bytes would look like the end of the file
	    logmsg("%s: a line of %lu bytes or more is skipped", file, (u_long) (buflen - 1));
	    offset = 0;
	    skip = 1;
	} else if (offset)
	    memmove(buf, linestart, offset);
    }
    return NULL;
}

#endif				/* __READ_LINES_H__ */
