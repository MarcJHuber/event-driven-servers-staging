/*
 * h_prot.c
 *
 * (C)2000-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "headers.h"
#include <ctype.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

void h_prot(struct context *ctx, char *arg)
{
    DebugIn(DEBUG_COMMAND);

    if (ctx->protected_buffer_size)
	reply(ctx, MSG_503_PBSZ_INCOMPLETE);
    else if (ctx->transfer_in_progress)	// the transfer keeps the protection of its 150 reply
	reply(ctx, MSG_501_Transfer_in_progress);
    else
	switch (tolower((int) *arg)) {
	case 'c':
	    data_protection_set(ctx, 0);
	    reply(ctx, MSG_200_PROT_C_APPLIED);
	    break;
	case 'p':
	    data_protection_set(ctx, 1);
	    reply(ctx, MSG_200_PROT_P_APPLIED);
	    break;
	default:
	    reply(ctx, MSG_536_PROT_UNDEFINED);
	}
    DebugOut(DEBUG_COMMAND);
}
