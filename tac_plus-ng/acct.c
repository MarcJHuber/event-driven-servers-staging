/*
   Copyright (C) 1999-2022 Marc Huber (Marc.Huber@web.de)
   All rights reserved.

   Redistribution and use in source and binary  forms,  with or without
   modification, are permitted provided  that  the following conditions
   are met:

   1. Redistributions of source code  must  retain  the above copyright
      notice, this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions  and  the following disclaimer in
      the  documentation  and/or  other  materials  provided  with  the
      distribution.

   3. The end-user documentation  included with the redistribution,  if
      any, must include the following acknowledgment:

          This product includes software developed by Marc Huber
	  (Marc.Huber@web.de).

      Alternately,  this  acknowledgment  may  appear  in  the software
      itself, if and wherever such third-party acknowledgments normally
      appear.

   THIS SOFTWARE IS  PROVIDED  ``AS IS''  AND  ANY EXPRESSED OR IMPLIED
   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
   MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
   IN NO EVENT SHALL  ITS  AUTHOR  BE  LIABLE FOR ANY DIRECT, INDIRECT,
   INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
   BUT NOT LIMITED  TO,  PROCUREMENT OF  SUBSTITUTE  GOODS OR SERVICES;
   LOSS OF USE,  DATA,  OR PROFITS;  OR  BUSINESS INTERRUPTION) HOWEVER
   CAUSED AND ON ANY THEORY OF LIABILITY,  WHETHER IN CONTRACT,  STRICT
   LIABILITY,  OR TORT  (INCLUDING NEGLIGENCE OR OTHERWISE)  ARISING IN
   ANY WAY OUT OF THE  USE  OF  THIS  SOFTWARE,  EVEN IF ADVISED OF THE
   POSSIBILITY OF SUCH DAMAGE.
 */

/* 
   Copyright (c) 1995-1998 by Cisco systems, Inc.

   Permission to use, copy, modify, and distribute this software for
   any purpose and without fee is hereby granted, provided that this
   copyright and permission notice appear on all copies of the
   software and supporting documentation, the name of Cisco Systems,
   Inc. not be used in advertising or publicity pertaining to
   distribution of the program without specific prior permission, and
   notice be given in supporting documentation that modification,
   copying and distribution is by permission of Cisco Systems, Inc.

   Cisco Systems, Inc. makes no representations about the suitability
   of this software for any purpose.  THIS SOFTWARE IS PROVIDED ``AS
   IS'' AND WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING,
   WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
   FITNESS FOR A PARTICULAR PURPOSE.
*/

#include "headers.h"
#include "misc/mymd5.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

static void do_acct(tac_session *);

struct correlation_id {
    u_char digest[MD5_LEN];
#define CORRELATION_ID_BYTES 4
    char id[CORRELATION_ID_BYTES * 2 + 1];
};

static int compare_correlation_id(const void *a, const void *b)
{
    return memcmp(((struct correlation_id *)a)->digest, ((struct correlation_id *)b)->digest, MD5_LEN);
}

static void init_correlation(struct context *ctx)
{
    ctx->correlation_ids = RB_tree_new(compare_correlation_id, free);
    mem_add_free(ctx->mem, free_config_tree, ctx->correlation_ids);
}

static void calc_correlation_hash(tac_session *session, u_char digest[MD5_LEN], int with_timestamp)
{
    struct iovec iov[8] = {
	{.iov_base = session->username.txt,.iov_len = session->username.len },
	{.iov_base = "",.iov_len = 1 },
	{.iov_base = session->port.txt,.iov_len = session->port.len },
	{.iov_base = "",.iov_len = 1 },
	{.iov_base = session->nac_addr_ascii.txt,.iov_len = session->nac_addr_ascii.len },
	// only for the id: device and session make it differ across devices and connections
	{.iov_base = &session->ctx->device_addr,.iov_len = sizeof(session->ctx->device_addr) },
	{.iov_base = &session->session_id,.iov_len = sizeof(session->session_id) },
	{.iov_base = &io_now,.iov_len = sizeof(io_now) },
    };
    md5v(digest, MD5_LEN, iov, with_timestamp ? 8 : 5);
}

#define STATICSTR(A,B) \
static str_t acct_type_ ## A = { .txt = #A, .len = sizeof(#A) - 1 }; \
static str_t msgid_ ## A = { .txt = B, .len = sizeof(B) - 1 }

STATICSTR(on, "ACCT-ON");
STATICSTR(off, "ACCT-OFF");
STATICSTR(stop, "ACCT-STOP");
STATICSTR(start, "ACCT-START");
STATICSTR(update, "ACCT-UPDATE");
STATICSTR(unknown, "ACCT-UNKNOWN");

void accounting(tac_session *session, tac_pak_hdr *hdr)
{
    struct acct *acct = tac_payload(hdr, struct acct *);
    u_char *p = (u_char *) acct + TAC_ACCT_REQ_FIXED_FIELDS_SIZE + acct->arg_cnt;
    tac_host *h = session->host;

    report(session, LOG_DEBUG, DEBUG_ACCT_FLAG, "Start accounting request");

    session->priv_lvl = acct->priv_lvl;

    if (acct->flags & TAC_PLUS_ACCT_FLAG_STOP) {
	session->acct_type = &acct_type_stop;
	session->msgid = &msgid_stop;
    } else if (acct->flags & TAC_PLUS_ACCT_FLAG_START) {
	session->acct_type = &acct_type_start;
	session->msgid = &msgid_start;
    } else if (acct->flags & TAC_PLUS_ACCT_FLAG_WATCHDOG) {
	session->acct_type = &acct_type_update;
	session->msgid = &msgid_update;
    } else {
	session->acct_type = &acct_type_unknown;
	session->msgid = &msgid_unknown;
    }

    str_set(&session->username, mem_strndup(session->mem, p, acct->user_len), acct->user_len);

    // script-based user rewriting, current
    enum token res = S_unknown;
    while (h && res != S_permit && res != S_deny) {
	if (h->action)
	    res = tac_script_eval_r(session, h->action, S_host);
	h = h->parent;
    }

    p += acct->user_len;
    str_set(&session->port, mem_strndup(session->mem, p, acct->port_len), acct->port_len);
    p += acct->port_len;
    str_set(&session->nac_addr_ascii, mem_strndup(session->mem, p, acct->rem_addr_len), acct->rem_addr_len);
    p += acct->rem_addr_len;
    session->argp = p;
    session->arg_cnt = acct->arg_cnt;
    session->arg_len = (u_char *) acct + TAC_ACCT_REQ_FIXED_FIELDS_SIZE;

    eval_args(session, p, session->arg_len, session->arg_cnt);

    char *nac_addr_ascii = check_client_bug_invalid_remote_address(session);

    session->nac_addr_valid = v6_ptoh(&session->nac_address, NULL, nac_addr_ascii) ? 0 : 1;
    if (session->nac_addr_valid)
	get_revmap_nac(session);

    if (session->service.txt && !strcmp(session->service.txt, "shell")) {
	if (!session->ctx->correlation_ids)
	    init_correlation(session->ctx);
	int is_stop = !session->cmdline.len && (acct->flags & TAC_PLUS_ACCT_FLAG_STOP);
	int is_start = !session->cmdline.len && (acct->flags & (TAC_PLUS_ACCT_FLAG_START | TAC_PLUS_ACCT_FLAG_WATCHDOG)) == TAC_PLUS_ACCT_FLAG_START;
	if (!is_stop && (session->cmdline.len || (acct->flags & (TAC_PLUS_ACCT_FLAG_START | TAC_PLUS_ACCT_FLAG_WATCHDOG)))) {
	    struct correlation_id c;
	    calc_correlation_hash(session, c.digest, 0);
	    rb_node_t *rbn = RB_search(session->ctx->correlation_ids, &c);
	    if (rbn && is_start) {	// a new exec session replaces an entry that got no STOP
		RB_delete(session->ctx->correlation_ids, rbn);
		rbn = NULL;
	    }
	    struct correlation_id *cid = rbn ? RB_payload(rbn, struct correlation_id *) : NULL;
	    if (cid) {
		session->correlation_id = mem_strdup(session->mem, cid->id);
	    } else {
		u_char digest[MD5_LEN];
		calc_correlation_hash(session, digest, 1);
		cid = Xcalloc(1, sizeof(struct correlation_id));
		static const char hex[] = "0123456789ABCDEF";

		for (size_t i = 0; i < CORRELATION_ID_BYTES; i++) {
		    cid->id[i << 1] = hex[digest[i] >> 4];
		    cid->id[(i << 1) | 1] = hex[digest[i] & 15];
		}
		session->correlation_id = mem_strdup(session->mem, cid->id);
		memcpy(cid->digest, c.digest, MD5_LEN);
		RB_insert(session->ctx->correlation_ids, cid);
	    }
	} else if (!session->cmdline.len && (acct->flags & TAC_PLUS_ACCT_FLAG_STOP)) {
	    tac_script_set_exec_context(session, NULL);
	    struct correlation_id c;
	    calc_correlation_hash(session, c.digest, 0);
	    rb_node_t *rbn = RB_search(session->ctx->correlation_ids, &c);
	    if (rbn) {
		struct correlation_id *cid = RB_payload(rbn, struct correlation_id *);
		session->correlation_id = mem_strdup(session->mem, cid->id);
		RB_delete(session->ctx->correlation_ids, rbn);
	    }
	}
    }

#ifdef WITH_DNS
    if ((session->ctx->host->dns_timeout > 0) && (session->revmap_pending || session->ctx->revmap_pending)) {
	session->resumefn = do_acct;
	io_sched_add(session->ctx->io, session, (void *) resume_session, session->ctx->host->dns_timeout, 0);
    } else
#endif
	do_acct(session);
}

static void do_acct(tac_session *session)
{
    log_exec(session, session->ctx, S_accounting, io_now.tv_sec);
    send_acct_reply(session, TAC_PLUS_ACCT_STATUS_SUCCESS, NULL, NULL);
}


static void do_rad_acct(tac_session *);

void rad_acct(tac_session *session)
{
    tac_host *h = session->host;

    report(session, LOG_DEBUG, DEBUG_ACCT_FLAG, "Start accounting request");

    int type = 0;
    if (!rad_get(session->radius_data->pak_in, session->mem, -1, RADIUS_A_ACCT_STATUS_TYPE, S_integer, &type, NULL)) {
	switch (type) {
	case RADIUS_V_ACCT_STATUS_TYPE_START:
	    session->acct_type = &acct_type_start;
	    session->msgid = &msgid_start;
	    break;
	case RADIUS_V_ACCT_STATUS_TYPE_STOP:
	    session->acct_type = &acct_type_stop;
	    session->msgid = &msgid_stop;
	    break;
	case RADIUS_V_ACCT_STATUS_TYPE_INTERIM_UPDATE:
	    session->acct_type = &acct_type_update;
	    session->msgid = &msgid_update;
	    break;
	case RADIUS_V_ACCT_STATUS_TYPE_ACCOUNTING_ON:
	    session->acct_type = &acct_type_on;
	    session->msgid = &msgid_on;
	    break;
	case RADIUS_V_ACCT_STATUS_TYPE_ACCOUNTING_OFF:
	    session->acct_type = &acct_type_off;
	    session->msgid = &msgid_off;
	    break;
	default:
	    session->acct_type = &acct_type_unknown;
	    session->msgid = &msgid_unknown;
	}
    }
    // script-based user rewriting, current
    enum token res = S_unknown;
    while (h && res != S_permit && res != S_deny) {
	if (h->action)
	    res = tac_script_eval_r(session, h->action, S_host);
	h = h->parent;
    }

    if (session->nac_addr_valid)
	get_revmap_nac(session);

#ifdef WITH_DNS
    if ((session->ctx->host->dns_timeout > 0) && (session->revmap_pending || session->ctx->revmap_pending)) {
	session->resumefn = do_rad_acct;
	io_sched_add(session->ctx->io, session, (void *) resume_session, session->ctx->host->dns_timeout, 0);
    } else
#endif
	do_rad_acct(session);
}

static void do_rad_acct(tac_session *session)
{
    log_exec(session, session->ctx, S_radius_accounting, io_now.tv_sec);
    rad_send_acct_reply(session);
}
