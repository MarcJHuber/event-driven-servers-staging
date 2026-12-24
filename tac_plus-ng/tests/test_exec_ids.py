"""The user and group ids of a child before exec: a worker of spawnd, and a back-end of the external MAVIS module.

A failed change ends the child, and no exec follows. A daemon without permission to change ids, or in a user namespace that does not map them, keeps its ids.
"""

import ctypes
import errno
import grp
import os
import pwd
import socket
import subprocess
import time
import unittest

from tactest import LINUX, SYSLOG, DaemonError, DaemonTestCase, Stub, Syslog, needs_syslog, syslog_outside
from tactest.daemon import SYSCALL_MACHINE
from test_mavis import BACKEND, PERMIT
from test_spawnd_role import (ARCH, BPF_JEQ_K, BPF_LD_W_ABS, BPF_RET_K, PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP,
                              SECCOMP_MODE_FILTER, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SockFilter, SockFprog)

# the namespace of syslog_outside() maps only the ids 0: a change to this user or group id fails there
UNMAPPED = 54321

USERS = {"alice": {"password": "alicepw"}}
# (uid_t) -1 and (gid_t) -1; Python can give -1 for them
RESERVED = 0xFFFFFFFF

# Python 3.11 has no os.unshare()
LIBC = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNS, CLONE_NEWUSER, MS_BIND = 0x20000, 0x10000000, 4096


# unshare(), the map files and mount() give these where the system does not permit the namespace or the mount
NAMESPACE_REFUSED = (errno.EPERM, errno.EACCES, errno.EINVAL, errno.ENOSPC, errno.ENOSYS, errno.EUSERS)


def checked(result, what):
    if result:
        raise OSError(ctypes.get_errno(), what)


def new_user_namespace(inner, uid, gid, flags=0, group=None):
    """In a child before exec: a new user namespace (and flags) that maps only inner (group: for the group id), to
    uid and gid of the parent."""
    checked(LIBC.unshare(CLONE_NEWUSER | flags), "unshare")
    group = inner if group is None else group
    for name, text in (("uid_map", f"{inner} {uid} 1"), ("setgroups", "deny"), ("gid_map", f"{group} {gid} 1")):
        fd = os.open(f"/proc/self/{name}", os.O_WRONLY)
        try:
            os.write(fd, text.encode())
        finally:
            os.close(fd)


def as_user_1(mounts=(), group=1):
    """A preexec_fn: the daemon runs as 1:1 in a new user namespace that maps only the id 1 (to the ids of the
    test), so a change to another id fails with EINVAL. mounts: (file, target) pairs to mount first. group: the
    group id there instead of 1."""
    uid, gid = os.geteuid(), os.getegid()

    def preexec():
        if mounts:
            checked(LIBC.unshare(CLONE_NEWNS), "unshare")
        for source, target in mounts:
            checked(LIBC.mount(source.encode(), target.encode(), None, MS_BIND, None), "mount")
        new_user_namespace(1, uid, gid, group=group)

    return preexec


def as_root_without_group_map(mounts=()):
    """A preexec_fn: the daemon runs as user 0 in a new user namespace with no group map, so its group ids show as
    one fallback group id (65534), which that namespace does not map."""
    assert not mounts
    uid = os.geteuid()

    def preexec():
        checked(LIBC.unshare(CLONE_NEWUSER), "unshare")
        fd = os.open("/proc/self/uid_map", os.O_WRONLY)
        try:
            os.write(fd, f"0 {uid} 1".encode())
        finally:
            os.close(fd)

    return preexec


def skip_without_user_1(test, mounts=(), resolves=None, make=as_user_1):
    """Before syslog_outside(): test skips where its namespace cannot make the one of as_user_1(), or where resolves()
    is not true there (for example a name of a mounted file that a cache does not see). make: the namespace."""
    if os.environ.get(SYSLOG):
        return
    uid, gid = os.geteuid(), os.getegid()

    def probe():
        try:
            # as the namespace of syslog_outside()
            new_user_namespace(0, uid, gid, CLONE_NEWNS)
            make(mounts)()
            if resolves and not resolves():
                os._exit(77)
        except KeyError:
            os._exit(77)
        except OSError as e:
            # a refused namespace or mount skips; other errors fail the test (exit 100 + errno)
            os._exit(77 if e.errno in NAMESPACE_REFUSED else 100 + min(e.errno or 0, 155))

    p = subprocess.run(["true"], preexec_fn=probe, timeout=30, check=False)
    if p.returncode == 77:
        test.skipTest("no nested user namespace here")
    if p.returncode >= 100:
        test.fail(f"namespace probe: {os.strerror(p.returncode - 100)}")
    test.assertEqual(p.returncode, 0)


# machine: {syscall: number}
SYSCALLS = {"x86_64": {"setresgid": 119, "getgroups": 115}, "aarch64": {"setresgid": 149, "getgroups": 158}}
needs_seccomp = unittest.skipUnless(ARCH and SYSCALL_MACHINE in SYSCALLS, "the seccomp filter is for Linux on x86_64 "
                                    "and aarch64 only, in a 64-bit Python")


def failing(syscall, error, preexec):
    """A preexec_fn: preexec, then a seccomp filter that makes syscall fail with error."""
    def fail():
        preexec()
        program = (SockFilter * 6)(
            SockFilter(BPF_LD_W_ABS, 0, 0, 4),  # seccomp_data.arch
            SockFilter(BPF_JEQ_K, 0, 3, ARCH[0]),
            SockFilter(BPF_LD_W_ABS, 0, 0, 0),  # seccomp_data.nr
            SockFilter(BPF_JEQ_K, 0, 1, SYSCALLS[SYSCALL_MACHINE][syscall]),
            SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | error),
            SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        )
        fprog = SockFprog(len(program), program)
        checked(LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "prctl(PR_SET_NO_NEW_PRIVS)")
        checked(LIBC.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0), "prctl(PR_SET_SECCOMP)")

    return fail


def skip_with_permission(test):
    """test skips where the daemon can change ids: as root, or with CAP_SETUID or CAP_SETGID (Linux)."""
    if os.getuid() == 0:
        test.skipTest("the daemon runs as root")
    if LINUX:
        with open("/proc/self/status") as f:
            caps = int(next(line for line in f if line.startswith("CapEff:")).split()[1], 16)
        if caps & (1 << 6 | 1 << 7):
            test.skipTest("the daemon has CAP_SETGID or CAP_SETUID")


def other_id(test, kind):
    """An id that the namespace maps ("uid" or "gid"), not 0 and not the id of the test: 54321 where it can."""
    own = os.getuid() if kind == "uid" else os.getgid()
    ranges = [(0, 1 << 32)]
    if LINUX:
        with open(f"/proc/self/{kind}_map") as f:
            ranges = [(int(inner), int(inner) + int(count)) for inner, _, count in (line.split() for line in f)]
    for start, end in [(UNMAPPED, UNMAPPED + 1)] + ranges:
        # parse_int() takes no value above INT_MAX
        for i in range(max(start, 1), min(end, start + 3, 1 << 31)):
            if i != own and any(a <= i < b for a, b in ranges):
                return i
    test.skipTest(f"no {kind} other than {own} in the namespace")


def keep_error():
    """The error of the first call for "userid" alone: setgroups() if the process has groups, else setresuid()."""
    return b"Operation not permitted" if os.getgroups() else b"Invalid argument"


def proc_ids(pid):
    """(real uid, effective uid, real gid, effective gid) of pid, from /proc."""
    with open(f"/proc/{pid}/status") as f:
        st = dict(line.split(":", 1) for line in f.read().splitlines() if ":" in line)
    uid, gid = st["Uid"].split(), st["Gid"].split()
    return int(uid[0]), int(uid[1]), int(gid[0]), int(gid[1])


def assert_keeps_ids(test, pid):
    """pid has the ids and the supplementary groups of the test: the keep path does not remove the groups."""
    test.assertEqual(proc_ids(pid), (os.getuid(), os.geteuid(), os.getgid(), os.getegid()))
    with open(f"/proc/{pid}/status") as f:
        groups = next(line for line in f if line.startswith("Groups:")).split()[1:]
    test.assertEqual(sorted(map(int, groups)), sorted(os.getgroups()))


def wait_for_log(test, log, text, timeout=5):
    deadline = time.monotonic() + timeout
    while not any(text in m for m in log.messages) and time.monotonic() < deadline:
        time.sleep(0.05)
    test.assertTrue(any(text in m for m in log.messages), log.messages)


class SpawnWorkerIds(DaemonTestCase):
    """spawnd "groupid": the worker before exec."""

    CONFIG = None
    SPAWND = f"\tspawn {{ groupid = {UNMAPPED} }}\n"
    POLICY = "\tuser alice { password pap = clear alicepw }\n" + PERMIT

    @needs_syslog
    def test_failed_change_ends_the_worker(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd=self.SPAWND)
        wait_for_log(self, log, b"Can't set the user and group ids to 0:%d" % UNMAPPED)

    @needs_syslog
    def test_failed_user_change_ends_the_worker(self):
        """With "userid" too: setgroups() (denied) or, without groups, setresgid() (an unmapped id) fails."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd=f"\tspawn {{ userid = {UNMAPPED} groupid = {UNMAPPED} }}\n")
        wait_for_log(self, log, b"Can't set the user and group ids to %d:%d: %s" % (UNMAPPED, UNMAPPED, keep_error()))

    @needs_syslog
    def test_group_0_ends_the_worker(self):
        """As 1:0, "userid = 1" without "groupid": the group id 0 would stay, so the worker ends before any call (the
        calls alone would keep the ids or change nothing)."""
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd="\tspawn { userid = 1 }\n", preexec_fn=as_user_1(group=0))
        wait_for_log(self, log, b"Can't set the user and group ids to 1:0: Invalid argument")

    def assert_spawnd_ends(self, **kw):
        # EX_CONFIG from the first worker: spawnd ends too
        try:
            d = self.start_daemon(self.POLICY, check=False, **kw)
        except DaemonError as e:
            self.assertIn("exited with code 78 during startup", str(e))
            return
        try:    # start_daemon() can see the new worker before its id change
            self.assertEqual(d.proc.wait(timeout=10), 78, d.stderr_tail())
        except subprocess.TimeoutExpired:
            with self.connect(daemon=d) as c:
                status = c.pap("alice", "alicepw").status_name
            self.fail(f"the worker runs after the failed change, PAP {status}")

    @needs_syslog
    def test_unmapped_group_keeps_the_ids(self):
        """As 1:1 in a namespace that maps no other id, setresgid() fails with EINVAL: as without permission."""
        self.keeps_the_ids(f"groupid = {UNMAPPED}", b"0:%d failed (Invalid argument)" % UNMAPPED)

    @needs_syslog
    def test_unmapped_user_keeps_the_ids(self):
        """The same with "userid": setgroups() (denied, EPERM) or, without groups, setresuid() (EINVAL) fails first."""
        self.keeps_the_ids(f"userid = {UNMAPPED}", b"%d:0 failed (%s)" % (UNMAPPED, keep_error()))

    @needs_syslog
    def test_own_group_starts_the_worker(self):
        """As 1:1, "groupid = 1": setresgid(1, 1, 1) works without a capability, and the worker starts."""
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(self.POLICY, spawnd="\tspawn { groupid = 1 }\n", preexec_fn=as_user_1())
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        (worker,) = d.workers()
        self.assertEqual(proc_ids(worker), (os.getuid(), os.geteuid(), os.getgid(), os.getegid()))
        # the worker logged any id message before exec, so before its reply: a marker now comes after it
        marker = b"tactest-marker-%d" % os.getpid()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(marker, log.sock.getsockname())
        wait_for_log(self, log, marker)
        self.assertFalse([m for m in log.messages if b"user and group ids" in m], log.messages)

    def keeps_the_ids(self, ids, change):
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        preexec = as_user_1()
        log = Syslog(self)
        d = self.start_daemon(self.POLICY, spawnd=f"\tspawn {{ {ids} }}\n", preexec_fn=preexec)
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        (worker,) = d.workers()
        assert_keeps_ids(self, worker)
        wait_for_log(self, log, b"The user and group ids stay 1:1: the change to " + change)

    @needs_syslog
    def test_reserved_group_id_ends_the_worker(self):
        """A group with the id (gid_t) -1: setresgid() reads it as "no change"; the helper refuses it at once."""
        self.reserved_id_ends_the_worker("group", "reserved:x:4294967295:\n",
                                         lambda: grp.getgrnam("reserved").gr_gid & RESERVED == RESERVED, "groupid", b"0:4294967295")

    @needs_syslog
    def test_reserved_user_id_ends_the_worker(self):
        """A user with the id (uid_t) -1 and the group 0, which the namespace does not map."""
        self.reserved_id_ends_the_worker("passwd", "reserved:x:4294967295:0::/:/bin/false\n",
                                         lambda: pwd.getpwnam("reserved").pw_uid & RESERVED == RESERVED, "userid", b"4294967295:0")

    def reserved_id_ends_the_worker(self, db, line, resolves, keyword, ids):
        mounts = ((self.scratch_file(db, line), f"/etc/{db}"),)
        skip_without_user_1(self, mounts, resolves)
        if syslog_outside(self):
            return
        preexec = as_user_1(mounts)
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd=f"\tspawn {{ {keyword} = reserved }}\n", preexec_fn=preexec)
        wait_for_log(self, log, b"Can't set the user and group ids to " + ids + b": Invalid argument")

    @needs_seccomp
    @needs_syslog
    def test_other_error_ends_the_worker(self):
        """As 1:1, setresgid() fails with EIO (seccomp): only EPERM and EINVAL keep the ids, also when not root."""
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd=self.SPAWND, preexec_fn=failing("setresgid", errno.EIO, as_user_1()))
        wait_for_log(self, log, b"Can't set the user and group ids to 0:%d: Input/output error" % UNMAPPED)

    @needs_seccomp
    @needs_syslog
    def test_failed_getgroups_ends_the_worker(self):
        """As 1:1 with "userid", getgroups() fails (seccomp): no setgroups() follows, the worker ends, also for EPERM
        and EINVAL."""
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        log = Syslog(self)
        for error in (errno.EIO, errno.EPERM, errno.EINVAL):
            with self.subTest(error=errno.errorcode[error]):
                self.assert_spawnd_ends(spawnd=f"\tspawn {{ userid = {UNMAPPED} }}\n",
                                        preexec_fn=failing("getgroups", error, as_user_1()))
                wait_for_log(self, log, b"Can't set the user and group ids to %d:0: %s" % (UNMAPPED,
                                                                                         os.strerror(error).encode()))
                log.messages.clear()

    @needs_syslog
    def test_fallback_group_id_ends_the_worker(self):
        """As user 0 in a namespace without a group map: the group ids show as the fallback id. "groupid" with that id
        is not the same group: setresgid() fails with EINVAL, and the worker ends."""
        skip_without_user_1(self, make=as_root_without_group_map)
        shown = subprocess.run(["id", "-g"], stdout=subprocess.PIPE, check=True, timeout=30,
                               preexec_fn=as_root_without_group_map()).stdout.strip()
        if shown == b"0":
            self.skipTest("the fallback group id is 0, which means \"not set\" in the configuration")
        if syslog_outside(self):
            return
        log = Syslog(self)
        self.assert_spawnd_ends(spawnd=f"\tspawn {{ groupid = {int(shown)} }}\n", preexec_fn=as_root_without_group_map())
        wait_for_log(self, log, b"Can't set the user and group ids to 0:%s: Invalid argument" % shown)

    def test_daemon_without_permission_keeps_its_ids(self):
        skip_with_permission(self)
        d = self.start_daemon(self.POLICY, spawnd=f"\tspawn {{ groupid = {other_id(self, 'gid')} }}\n")
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        if LINUX:
            (worker,) = d.workers()
            assert_keeps_ids(self, worker)


class ExternalChildIds(DaemonTestCase):
    """The external module, "userid": the back-end before exec."""

    CONFIG = None

    def pap(self, check=True, ids=f"userid = {UNMAPPED}", **kw):
        d = self.start_daemon(Stub.module(childs=(1, 1), script="\t\t" + ids) + BACKEND + PERMIT, check=check, **kw)
        Stub(d).set(users=USERS)
        with self.connect(daemon=d) as c:
            return Stub(d), c.pap("alice", "alicepw").status_name

    @needs_syslog
    def test_failed_change_ends_the_child(self):
        """The namespace denies setgroups(); without supplementary groups, setresgid() of an unmapped id fails."""
        self.child_ends(f"userid = {UNMAPPED} groupid = {UNMAPPED}", b"%d:%d: %s" % (UNMAPPED, UNMAPPED, keep_error()))

    @needs_syslog
    def test_group_0_ends_the_child(self):
        """A worker as 1:0, "userid = 1" without "groupid": the group id 0 would stay, so the child ends before any
        call."""
        skip_without_user_1(self)
        self.child_ends("userid = 1", b"1:0: Invalid argument", preexec_fn=as_user_1(group=0))

    def child_ends(self, ids, error, **kw):
        if syslog_outside(self):
            return
        log = Syslog(self)
        # check=False: the back-ends end at the start
        stub, status = self.pap(check=False, ids=ids, **kw)
        self.assertFalse(os.path.exists(stub.log_path), "the back-end ran after the failed change")
        # as for a back-end that cannot start
        self.assertEqual(status, "ERROR")
        wait_for_log(self, log, b"Can't set the user and group ids to " + error)

    def test_daemon_without_permission_keeps_its_ids(self):
        skip_with_permission(self)
        stub, status = self.pap(ids=f"userid = {other_id(self, 'uid')} groupid = {other_id(self, 'gid')}")
        self.assertEqual(status, "PASS")
        (request,) = stub.requests("AUTH", "alice")
        if LINUX:
            assert_keeps_ids(self, request["pid"])

    @needs_syslog
    def test_unmapped_group_keeps_the_ids(self):
        """As 1:1 in a namespace that maps no other id, setresgid() fails with EINVAL: as without permission."""
        self.keeps_the_ids(f"groupid = {UNMAPPED}", b"0:%d failed (Invalid argument)" % UNMAPPED)

    @needs_syslog
    def test_unmapped_user_keeps_the_ids(self):
        """The same with "userid": setgroups() (denied, EPERM) or, without groups, setresuid() (EINVAL) fails first."""
        self.keeps_the_ids(f"userid = {UNMAPPED}", b"%d:0 failed (%s)" % (UNMAPPED, keep_error()))

    def keeps_the_ids(self, ids, change):
        skip_without_user_1(self)
        if syslog_outside(self):
            return
        preexec = as_user_1()
        log = Syslog(self)
        stub, status = self.pap(ids=ids, preexec_fn=preexec)
        self.assertEqual(status, "PASS")
        (request,) = stub.requests("AUTH", "alice")
        assert_keeps_ids(self, request["pid"])
        wait_for_log(self, log, b"The user and group ids stay 1:1: the change to " + change)
