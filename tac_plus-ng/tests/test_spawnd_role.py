"""scm_main() takes the spawnd or the worker role from getsockopt() on descriptor 0.

spawnd starts the worker (the same binary) with a SOCK_DGRAM socket on
descriptor 0. When getsockopt() failed with an error other than ENOTSOCK
or EBADF (e.g. a seccomp filter returns EPERM), the worker took the
spawnd role again and started a new child each time, without end.
"""

import ctypes
import os
import resource
import subprocess
import unittest

from tactest import LINUX, binary, prefix
from tactest.daemon import SYSCALL_MACHINE, sanitizer_env

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
BPF_LD_W_ABS = 0x20
BPF_JEQ_K = 0x15
BPF_RET_K = 0x06
EPERM = 1

# machine: (AUDIT_ARCH_*, getsockopt syscall number)
ARCHES = {"x86_64": (0xC000003E, 55), "aarch64": (0xC00000B7, 209)}
ARCH = ARCHES.get(SYSCALL_MACHINE) if LINUX else None


class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]


def deny_getsockopt():
    """A preexec_fn: no fork() at all, and getsockopt() fails with EPERM."""
    audit_arch, nr = ARCH
    program = (SockFilter * 6)(
        SockFilter(BPF_LD_W_ABS, 0, 0, 4),  # seccomp_data.arch
        SockFilter(BPF_JEQ_K, 0, 3, audit_arch),
        SockFilter(BPF_LD_W_ABS, 0, 0, 0),  # seccomp_data.nr
        SockFilter(BPF_JEQ_K, 0, 1, nr),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    )
    fprog = SockFprog(len(program), program)
    libc = ctypes.CDLL(None, use_errno=True)
    # the only bound on a binary that forks without end
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0):
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP)")


@unittest.skipUnless(ARCH, "the seccomp filter is for Linux on x86_64 and aarch64 only, in a 64-bit Python")
@unittest.skipIf(os.geteuid() == 0, "root ignores RLIMIT_NPROC, the bound on a binary that forks without end")
class GetsockoptDenied(unittest.TestCase):
    def check(self, program):
        p = subprocess.run([binary(program), "-v"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=sanitizer_env(), preexec_fn=deny_getsockopt, timeout=30)
        err = p.stderr.decode("utf-8", "replace")
        self.assertIn("FATAL: getsockopt() on file descriptor 0 failed: Operation not permitted", err)
        self.assertNotEqual(p.returncode, 0, err)

    def test_tac_plus_ng(self):
        self.check("tac_plus-ng")

    @unittest.skipUnless(os.access(os.path.join(prefix(), "sbin", "tac_plus"), os.X_OK),
                         "no tac_plus in the installation under test")
    def test_tac_plus(self):
        self.check("tac_plus")


if __name__ == "__main__":
    unittest.main()
