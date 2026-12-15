/*
 * signals.c (C)1999-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#include "spawnd_headers.h"
#include "misc/sysconf.h"
#include <sysexits.h>
#ifdef __linux__
#include <sys/ioctl.h>
#include <linux/sockios.h>
#endif

static const char rcsid[] __attribute__((used)) = "$Id$";

static sigset_t master_set;

/*
 * A worker that writes to the master after the master is gone makes the
 * kernel discard what is still queued for it, connections passed with
 * SCM_ACCEPT included, and these are reset. So before going away, give the
 * workers up to a second to read their queues, SCM_MAY_DIE being the last
 * message in them.
 */
static void wait_for_servers(void)
{
#ifdef SIOCOUTQ
    for (int k = 0; k < 100; k++) {
	int queued = spawnd_retired_unread();
	for (int j = 0; j < common_data.servers_cur && !queued; j++)
	    if (ioctl(spawnd_data.server_arr[j]->fn, SIOCOUTQ, &queued))
		queued = 0;
	if (!queued)
	    return;
	usleep(10000);
    }
#endif
}

// the workers may die and get time to read their queues, then spawnd exits
void spawnd_exit(int status)
{
    struct scm_data sd = {.type = SCM_MAY_DIE };
    for (int j = 0; j < common_data.servers_cur; j++)
	common_data.scm_send_msg(spawnd_data.server_arr[j]->fn, &sd, -1);
    wait_for_servers();

    pid_unlink(&common_data.pidfile);
    exit(status);
}

static void terminate(struct spawnd_context *ctx __attribute__((unused)), int cur __attribute__((unused)))
{
    logmsg("SIGTERM: exiting");
    spawnd_exit(EX_OK);
}

// written by catchterm(), read by io_main(): terminate() runs outside the signal handler
static int term_pipe[2] = { -1, -1 };
static pid_t master_pid;

// epoll_ctl() failed for the pipe: spawnd would not see SIGTERM
static void term_pipe_error(struct spawnd_context *ctx __attribute__((unused)), int cur __attribute__((unused)))
{
    logmsg("cannot watch the termination pipe. Exiting.");
    spawnd_exit(EX_OSERR);
}

// The signal can come while spawnd is in syslog() or malloc(): only async-signal-safe calls here.
static void catchterm(int i)
{
    if (getpid() != master_pid) {
	// a worker before execv(): the signal ends it, as without this handler
	signal(i, SIG_DFL);
	raise(i);
	return;
    }
    int e = errno;
    // EAGAIN: the pipe is full, and terminate() runs anyway
    while (write(term_pipe[1], "", 1) < 0 && errno == EINTR);
    errno = e;
}

static void term_signals(sigset_t *set)
{
    sigemptyset(set);
    sigaddset(set, SIGTERM);
    sigaddset(set, SIGINT);
}

// catchhup() blocks SIGTERM and SIGINT for execve(): one that came since ends the new image here, as by default
void spawnd_unblock_term(void)
{
    sigset_t term;
    term_signals(&term);
    sigprocmask(SIG_UNBLOCK, &term, NULL);
}

static void catchhup(int i __attribute__((unused)))
{
    // A SIGTERM from now on is for the new image. A SIGTERM that came before stops spawnd here.
    sigset_t term;
    term_signals(&term);
    sigprocmask(SIG_BLOCK, &term, NULL);
    char c;
    if (read(term_pipe[0], &c, 1) == 1)
	terminate(NULL, term_pipe[0]);

    struct scm_data sd = {.type = SCM_MAY_DIE };
    for (int j = 0; j < common_data.servers_cur; j++)
	common_data.scm_send_msg(spawnd_data.server_arr[j]->fn, &sd, -1);
    // for a SIGTERM that ends the new image at once; a slower worker reads its kept socket later
    wait_for_servers();

    logmsg("SIGHUP: restarting");
    pid_unlink(&common_data.pidfile);
    execve(common_data.progpath, common_data.argv, spawnd_keep_sockets());
    exit(EX_OSERR);
}

static void catchusr1(int sig __attribute__((unused)))
{
    spawnd_data.abandon = 1;
}

void spawnd_setup_signals()
{
    struct sigaction sa;

    master_pid = getpid();
    if (pipe(term_pipe)) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	exit(EX_OSERR);
    }
    for (int i = 0; i < 2; i++) {
	fcntl(term_pipe[i], F_SETFD, fcntl(term_pipe[i], F_GETFD, 0) | FD_CLOEXEC);
	fcntl(term_pipe[i], F_SETFL, fcntl(term_pipe[i], F_GETFL, 0) | O_NONBLOCK);
    }
    struct spawnd_context *ctx = spawnd_new_context(common_data.io);
    ctx->fn = term_pipe[0];
    io_register(common_data.io, ctx->fn, ctx);
    io_set_cb_i(common_data.io, ctx->fn, (void *) terminate);
    io_set_cb_e(common_data.io, ctx->fn, (void *) term_pipe_error);
    io_set_i(common_data.io, ctx->fn);

    signal(SIGPIPE, SIG_IGN);
//    signal(SIGCHLD, SIG_IGN);
    // no catchhup() before the write: execve() would lose the byte
    sigfillset(&sa.sa_mask);
    sa.sa_handler = catchterm;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    if (spawnd_data.inetd)
	sigaction(SIGHUP, &sa, NULL);
    else
	signal(SIGHUP, catchhup);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = catchusr1;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);

    sigfillset(&master_set);
    sigdelset(&master_set, SIGSEGV);
    sigdelset(&master_set, SIGTERM);
    sigdelset(&master_set, SIGINT);
    sigdelset(&master_set, SIGUSR1);
    if (spawnd_data.inetd)
	sigdelset(&master_set, SIGHUP);
    sigprocmask(SIG_SETMASK, &master_set, NULL);
}

void spawnd_process_signals()
{
    sigprocmask(SIG_UNBLOCK, &master_set, NULL);
    sigprocmask(SIG_SETMASK, &master_set, NULL);
}
