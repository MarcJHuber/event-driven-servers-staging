/*
 * smc.h
 *
 * (C)2000-2011 Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id: scm.h,v 1.2 2011/08/21 13:04:50 marc Exp marc $
 *
 */

#ifndef __SCM_H__
#define __SCM_H__

enum scm_token { SCM_DONE = 0, SCM_KEEPALIVE, SCM_MAY_DIE, SCM_DYING, SCM_BAD_CFG, SCM_MAX,
    SCM_ACCEPT, SCM_UDPDATA, SCM_UDPDATA_MORE
};

struct scm_data {
    enum scm_token type;
    int count;
};

struct scm_data_accept {
    enum scm_token type;
    u_int tls_versions;
    int aaa_protocol;
#define SCM_FLAG_HAPROXY 1
#define SCM_FLAG_RADACCT 2
#define SCM_FLAG_TLSPSK  4
#define SCM_FLAG_TLSAUTO  8
    u_int flags;
#define SCM_REALM_SIZE 16
    char realm[SCM_REALM_SIZE];
    int socktype;		// SOCK_STREAM, SOCK_SEQPACKET; SOCK_DGRAM
    int protocol;		// AF_INET, AF_INET6, ...
};

struct scm_data_udp {
//----------------------------------------
// keep this consistent to scm_data_accept
    enum scm_token type;
    u_int tls_versions;
    int aaa_protocol;
    u_int flags;
    char realm[SCM_REALM_SIZE];
//----------------------------------------
    short data_len;
    short more;
    u_char data[] __attribute__((aligned(8)));
};

#define SCM_UDP_DATA_MAX 4096	// the largest datagram that spawnd passes (RFC 2865 3: the largest RADIUS packet)

int scm_send_msg(int, struct scm_data *, int);
// SCM_DONE (one user ended) and SCM_DYING. When the socket is full, they wait and a timer sends them. 0: sent or waiting, -1: spawnd is gone.
int scm_send_done(int);
int scm_send_dying(int);
// A full socket is not an error. 0: sent or full, -1: spawnd is gone.
int scm_send_keepalive(int);
// The socket to spawnd closes: forget the messages that wait, and send no more.
void scm_spawnd_closed(void);
// 1 after scm_send_dying(): SCM_DYING waits or is sent.
int scm_dying(void);
// 1 when a message from spawnd waits to be read.
int scm_unread(int);
int scm_recv_msg(int, struct scm_data_accept *, size_t, int *);
int fakescm_send_msg(int, struct scm_data *, int);
int fakescm_recv_msg(int, struct scm_data_accept *, size_t, int *);
void scm_main(int, char **, char **);
void scm_fatal(void);

#endif				/* __SCM_H__ */
