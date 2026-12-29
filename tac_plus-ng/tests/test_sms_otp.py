"""mavis_tacplus_sms.pl: a one-time code from the SMS is good for one login only.

The script sends the code with the CHAL request (the challenge of an ASCII
login with "login backend = mavis chalresp") and checks it with the AUTH
request: the password is the code, then the password of the next module.
Here the stub back-end is the next module; the mail with the code goes
to a file (SENDMAIL), and the codes are in a directory of the test
(SMS_OTP_DIR).
"""

import contextlib
import fcntl
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from tactest import DaemonTestCase, Stub, prefix
from tactest.tacacs import AUTHEN_TYPE_ASCII

SMS_PL = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_sms.pl")
PERL = shutil.which("perl") or "/usr/bin/perl"
PIN = "pin4711"
needs_proc_locks = unittest.skipUnless(os.path.exists("/proc/locks"), "no /proc/locks")
STRACE = shutil.which("strace")
# strace makes each chmod call of the script wait 0.5 s
STRACE_DELAY = f'"{STRACE}" -f -qq -o /dev/null -e trace=chmod,fchmod,fchmodat -e inject=chmod,fchmod,fchmodat:delay_enter=500000 '


def strace_works():
    """True if STRACE_DELAY can run a program here (Yama or a sandbox can refuse ptrace)."""
    return bool(STRACE) and subprocess.run(f"{STRACE_DELAY} true", shell=True, capture_output=True, check=False).returncode == 0


@unittest.skipUnless(os.path.isfile(SMS_PL), "the installation has no Perl back-ends")
class SmsOneTimePassword(DaemonTestCase):
    CONFIG = None

    def setUp(self):
        super().setUp()
        self.mail = self.scratch_file("mail", "")
        self.start_sms(os.path.join(os.path.dirname(self.mail), "otp"))

    def start_sms(self, otp_dir, setup="", command=""):
        """A daemon with the script as the first module for the code directory otp_dir.

        setup: shell lines before the script; command: a command that runs the script.
        """
        self.otp_dir = otp_dir
        self.sendmail = self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat >> "{self.mail}"\n', mode=0o755)
        # the stderr of the script, which MAVIS gives to syslog only
        self.stderr = os.path.join(os.path.dirname(self.mail), "stderr")
        # made here: a child with the umask of setup would make it with mode 0000
        open(self.stderr, "a").close()
        wrapper = self.scratch_file("sms.sh", f'#!/bin/sh\n{setup}exec {command}"{PERL}" "{SMS_PL}" 2>>"{self.stderr}"\n', mode=0o755)
        sms = ("\tmavis module = external {\n"
               f'\t\tsetenv SMS_OTP_DIR = "{otp_dir}"\n'
               # the script gives SENDMAIL to the shell: quotes for a scratch directory with a space
               f'\t\tsetenv SENDMAIL = "\'{self.sendmail}\'"\n'
               "\t\tchilds min = 2\n\t\tchilds max = 2\n"
               f'\t\texec = "{wrapper}" "sms.sh"\n\t}}\n')
        self.d = self.start_daemon(sms + Stub.module(childs=(1, 1))
                                   + "\tuser backend = mavis\n\tlogin backend = mavis chalresp\n"
                                   + "\truleset { rule { script { permit } } }\n")
        Stub(self.d).set(users={"alice": {"password": PIN}})

    def login(self, password):
        with self.d.connect() as c:
            return c.ascii_login("alice", password)

    def codes(self):
        with open(self.mail) as f:
            return re.findall(r"^OTP: (\d{6})$", f.read(), re.M)

    def code_files(self):
        return [f for f in os.listdir(self.otp_dir) if len(f) == 64]

    def assert_used(self, r, code, n, msg):
        """r is a login with the used code: its challenge sent the n-th code, and the used code failed.

        The new code is equal to the used code with a chance of 1 in 1,000,000: then the login passes, as it must,
        and the test cannot go on.
        """
        codes = self.codes()
        self.assertEqual(len(codes), n, "no new code at the challenge after the code was used")
        if codes[-1] == code:
            self.skipTest("the new code is equal to the used code")
        self.assertEqual(r.status_name, "FAIL", msg)
        return codes

    @staticmethod
    def challenged(r):
        """The password prompt of the dialog has the challenge of the script."""
        return any("SMS serial is" in str(p) for p in r.prompts)

    def first_code(self):
        """A login without a code: the challenge sends the code, the login fails."""
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertTrue(self.challenged(r), r.prompts)
        (code,) = self.codes()
        return code

    def test_code_is_good_for_one_login(self):
        code = self.first_code()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(self.code_files(), [], "the code file is still there after the login")
        r = self.login(code + PIN)
        codes = self.assert_used(r, code, 2, "the same code passed a second login")
        # the new code of that challenge passes
        r = self.login(codes[1] + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_wrong_code_keeps_the_code(self):
        code = self.first_code()
        wrong = f"{(int(code) + 1) % 1000000:06d}"
        r = self.login(wrong + PIN)
        self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_wrong_pin_uses_up_the_code(self):
        """The script checks the code; the next module checks the rest. The code is used, also if the rest is wrong."""
        code = self.first_code()
        r = self.login(code + "wrong")
        self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(code + PIN)
        self.assert_used(r, code, 2, "the code passed after it was used")

    @needs_proc_locks
    def test_two_logins_with_one_code_at_the_same_time(self):
        """Both checks wait for the lock of the code file at the same time; then only one passes."""
        code = self.first_code()
        with self.d.connect() as c1, self.d.connect() as c2, ThreadPoolExecutor(2) as pool:
            sessions = [c1.session(), c2.session()]
            for s in sessions:
                prompt = s.start(user="alice", authen_type=AUTHEN_TYPE_ASCII)
                self.assertEqual(prompt.status_name, "GETPASS", prompt)
            with self.code_file_locked(lambda: [pool.submit(s.cont, code + PIN) for s in sessions], 2) as replies:
                pass  # the end of the block frees the lock
            results = sorted(f.result().status_name for f in replies)
        self.assertEqual(results, ["FAIL", "PASS"])

    def wrong(self, code, n):
        return f"{(int(code) + n) % 1000000:06d}"

    def test_wrong_codes_below_the_limit(self):
        code = self.first_code()
        for n in (1, 2):
            r = self.login(self.wrong(code, n) + PIN)
            self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_wrong_codes_at_the_limit(self):
        """After 3 wrong codes the code is gone; the next challenge sends a new code."""
        code = self.first_code()
        for n in (1, 2, 3):
            r = self.login(self.wrong(code, n) + PIN)
            self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual(self.codes(), [code], "a new code before the next challenge")
        self.assertEqual(self.code_files(), [], "the code file is still there")
        with self.d.connect() as c:
            s = c.session()
            prompt = s.start(user="alice", authen_type=AUTHEN_TYPE_ASCII)
            self.assertEqual(prompt.status_name, "GETPASS", prompt)
            # the challenge sent the new code
            codes = self.codes()
            self.assertEqual(len(codes), 2, "no new code at the challenge after 3 wrong codes")
            r = s.cont(code + PIN)
        self.assert_used(r, code, 2, "the code passed after 3 wrong codes")
        r = self.login(codes[1] + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def lock_waiters(self, f):
        """The number of processes that wait for the lock of the open file f.

        /proc/locks has "->" before such a lock, then the type, the pid and "major:minor:inode". On a Btrfs
        subvolume the device is not the one of fstat(), so the waiter counts if it has the file open.
        """
        st = os.fstat(f.fileno())
        n = 0
        with open("/proc/locks") as locks:
            for line in locks:
                w = line.split()
                if "->" not in w or not w[w.index("->") + 5].endswith(f":{st.st_ino}"):
                    continue
                fds = f"/proc/{w[w.index('->') + 4]}/fd"
                # the waiter can end meanwhile; the file descriptors of another user are closed to the test
                with contextlib.suppress(FileNotFoundError, PermissionError):
                    n += any(os.path.samestat(os.stat(os.path.join(fds, fd)), st) for fd in os.listdir(fds))
        return n

    @contextlib.contextmanager
    def code_file_locked(self, start, waiters):
        """Hold the lock of the code file, call start(), and give its result when waiters scripts wait for the lock.

        The lock is free after the with block.
        """
        (name,) = self.code_files()
        with open(os.path.join(self.otp_dir, name), "r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            result = start()
            deadline = time.monotonic() + 10
            while self.lock_waiters(held) < waiters:
                self.assertLess(time.monotonic(), deadline, f"not {waiters} scripts wait for the lock of the code file")
                time.sleep(0.02)
            yield result

    def check_with_failed_unlink(self, password):
        """The script checks the password while the code file is in another directory, so its unlink fails."""
        with self.d.connect() as c, ThreadPoolExecutor(1) as pool:
            s = c.session()
            prompt = s.start(user="alice", authen_type=AUTHEN_TYPE_ASCII)
            self.assertEqual(prompt.status_name, "GETPASS", prompt)
            with self.code_file_locked(lambda: pool.submit(s.cont, password), 1) as reply:
                # the script has the code file open: its unlink of the path finds no file
                os.rename(self.otp_dir, self.otp_dir + "-real")
                os.mkdir(self.otp_dir, 0o700)
            r = reply.result()
        os.rmdir(self.otp_dir)
        os.rename(self.otp_dir + "-real", self.otp_dir)
        return r

    @needs_proc_locks
    def test_code_is_used_also_if_unlink_fails(self):
        code = self.first_code()
        r = self.check_with_failed_unlink(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)
        r = self.login(code + PIN)
        self.assert_used(r, code, 2, "the same code passed a second login after its unlink failed")

    @needs_proc_locks
    def test_wrong_codes_at_the_limit_also_if_unlink_fails(self):
        code = self.first_code()
        for n in (1, 2):
            r = self.login(self.wrong(code, n) + PIN)
            self.assertEqual(r.status_name, "FAIL", r)
        r = self.check_with_failed_unlink(self.wrong(code, 3) + PIN)
        self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(code + PIN)
        self.assert_used(r, code, 2, "the code passed after 3 wrong codes and a failed unlink")

    def test_mail_program_with_output(self):
        """The output of the mail program goes to stderr, not into the answer of the script to MAVIS."""
        self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat >> "{self.mail}"\necho queued\n', mode=0o755)
        code = self.first_code()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_mail_program_gets_the_umask_of_the_parent(self):
        """The script makes its files with umask 077, but the mail program gets the umask of the parent."""
        self.start_sms(self.otp_dir, "umask 022\n")
        umask = os.path.join(os.path.dirname(self.mail), "umask")
        self.scratch_file("sendmail.sh", f'#!/bin/sh\numask > "{umask}"\ncat >> "{self.mail}"\n', mode=0o755)
        self.first_code()
        with open(umask) as f:
            self.assertEqual(f.read().strip(), "0022")

    @unittest.skipUnless(os.path.exists("/proc/self/status"), "no /proc/<pid>/status")
    def test_mail_program_gets_the_sigxfsz_action_of_the_parent(self):
        """The script ignores SIGXFSZ, but the mail program gets the default action from MAVIS."""
        status = os.path.join(os.path.dirname(self.mail), "status")
        self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat /proc/$$/status > "{status}"\ncat >> "{self.mail}"\n', mode=0o755)
        self.first_code()
        with open(status) as f:
            ignored = int(re.search(r"^SigIgn:\s*([0-9a-f]+)$", f.read(), re.M)[1], 16)
        self.assertFalse(ignored >> (signal.SIGXFSZ - 1) & 1, "the mail program ignores SIGXFSZ")

    def test_failed_mail(self):
        """A mail program that fails: the challenge fails and keeps no code."""
        self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat >> "{self.mail}"\nexit 1\n', mode=0o755)
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertFalse(self.challenged(r), "a challenge after the mail program failed")
        self.assertEqual(len(self.codes()), 1, "the mail program did not get the code")
        self.assertEqual(self.code_files(), [], "a code file after the mail program failed")

    def test_failed_write_of_the_code_file(self):
        """The mail program sent the code, but the script cannot write the code file: the challenge fails, no code is kept."""
        # a file size limit of 0 for the script (writes fail with EFBIG), not for the mail program
        self.start_sms(self.otp_dir, "ulimit -S -f 0\n")
        self.scratch_file("sendmail.sh", f'#!/bin/sh\nulimit -S -f "$(ulimit -H -f)"\ncat >> "{self.mail}"\n', mode=0o755)
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertFalse(self.challenged(r), "a challenge for a code that the script did not write")
        self.assertEqual(len(self.codes()), 1, "the mail program did not get the code")
        self.assertEqual(self.code_files(), [], "a code file that the script did not write")

    @needs_proc_locks
    def test_challenge_waits_for_a_check_that_removes_the_code(self):
        """A check removes the code file while a challenge waits for its lock: the challenge makes a new code file."""
        code = self.first_code()
        (name,) = self.code_files()
        with self.d.connect() as c, ThreadPoolExecutor(1) as pool:
            s = c.session()
            with self.code_file_locked(lambda: pool.submit(s.start, user="alice", authen_type=AUTHEN_TYPE_ASCII), 1) as prompt:
                # as a check of the right code does, with the lock held
                os.truncate(os.path.join(self.otp_dir, name), 0)
                os.unlink(os.path.join(self.otp_dir, name))
            self.assertEqual(prompt.result().status_name, "GETPASS")
            codes = self.codes()
            self.assertEqual(len(codes), 2, "no new code at the challenge")
            r = s.cont(codes[1] + PIN)
        self.assertEqual(r.status_name, "PASS", f"the new code of the challenge failed (the first code was {code})")

    def expired_code_files(self, mode, *names):
        """The code directory with mode, and an expired code file for each name; the paths of the files."""
        os.makedirs(self.otp_dir, exist_ok=True)
        os.chmod(self.otp_dir, mode)
        paths = [os.path.join(self.otp_dir, name * 64) for name in names]
        for path in paths:
            with open(path, "w") as f:
                f.write("serial=1\n")
            os.utime(path, (time.time() - 3600,) * 2)
        return paths

    def run_to_end(self):
        """The script with no request: it cleans up at its end."""
        with open(self.stderr, "a") as err:
            subprocess.run([PERL, SMS_PL], input=b"", stderr=err, timeout=30, check=True, env=dict(os.environ, SMS_OTP_DIR=self.otp_dir))

    def test_cleanup_skips_a_locked_file(self):
        """At its end the script removes the expired code files, but not one that another process holds locked."""
        locked, free = self.expired_code_files(0o700, "a", "b")
        with open(locked, "r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.run_to_end()
        self.assertTrue(os.path.exists(locked), "the script removed a locked code file")
        self.assertFalse(os.path.exists(free), "the script did not remove an expired code file")

    def test_cleanup_keeps_other_files(self):
        """The script removes only expired files whose name is 64 lowercase hexadecimal digits.

        It keeps a code file that has not expired, 64 other letters, and 64 hexadecimal digits with a newline after them.
        """
        code, newline, fresh, *others = self.expired_code_files(0o700, "a", "b", "c", "g", "D")
        os.rename(newline, newline + "\n")
        os.utime(fresh)
        self.run_to_end()
        self.assertFalse(os.path.exists(code), "the script did not remove an expired code file")
        self.assertTrue(os.path.exists(fresh), "the script removed a code file that has not expired")
        for path in [newline + "\n"] + others:
            self.assertTrue(os.path.exists(path), f"the script removed {os.path.basename(path)!r}, which is not a code file")

    def test_cleanup_in_a_refused_directory(self):
        """The script does not clean up a code directory that it refuses (here mode 0755)."""
        (expired,) = self.expired_code_files(0o755, "a")
        self.run_to_end()
        self.assertTrue(os.path.exists(expired), "the script removed a file from a directory with mode 0755")
        self.assert_refused()

    def test_umask_777(self):
        """With umask 0777 the script still makes its directory with mode 0700 and its code file with mode 0600."""
        self.start_sms(self.otp_dir, "umask 0777\n")
        code = self.first_code()
        self.assertEqual(stat.S_IMODE(os.lstat(self.otp_dir).st_mode), 0o700)
        (name,) = self.code_files()
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(self.otp_dir, name)).st_mode), 0o600)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    @unittest.skipUnless(strace_works(), "no strace, or no ptrace")
    def test_two_first_challenges_with_umask_777(self):
        """Two challenges at the same time make the code directory and the code file, with umask 0777: both pass.

        strace makes each chmod call wait 0.5 s: a script that sets the mode after it made the directory or the file
        shows them with mode 0000 to the other challenge meanwhile.
        """
        self.start_sms(self.otp_dir, "umask 0777\n", STRACE_DELAY)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.login("x"), range(2)))
        self.assertEqual([self.challenged(r) for r in results], [True, True], [r.prompts for r in results])

    @needs_proc_locks
    def test_two_first_challenges_send_one_code(self):
        """Two challenges at the same time: the second waits for the lock while the first sends the code. One code, which passes.

        The mail program of the first challenge waits until the second script waits for the lock of the code file.
        """
        go = os.path.join(os.path.dirname(self.mail), "go")
        self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat >> "{self.mail}"\nwhile [ ! -e "{go}" ]; do sleep 0.05; done\n', mode=0o755)
        with ThreadPoolExecutor(2) as pool:
            replies = [pool.submit(self.login, "x") for _ in range(2)]
            try:
                deadline = time.monotonic() + 10
                # the first challenge makes the code directory too
                # the mail of the first challenge is written: its mail program runs
                while not (os.path.isdir(self.otp_dir) and self.code_files() and self.codes()):
                    self.assertLess(time.monotonic(), deadline, "no challenge made the code file")
                    time.sleep(0.02)
                with open(os.path.join(self.otp_dir, self.code_files()[0])) as f:
                    while self.lock_waiters(f) < 1:
                        self.assertLess(time.monotonic(), deadline, "the second challenge does not wait for the lock of the code file")
                        time.sleep(0.02)
            finally:
                open(go, "w").close()
            results = [reply.result() for reply in replies]
        self.assertEqual([self.challenged(r) for r in results], [True, True], [r.prompts for r in results])
        (code,) = self.codes()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def first_code_with_a_size_limit(self):
        """first_code() with a file size limit of 79 bytes for the script.

        The code file of the challenge fits; the count of wrong codes makes it 87 bytes, so its write fails after 79.
        """
        self.start_sms(self.otp_dir, "", f'"{shutil.which("prlimit")}" --fsize=79: ')
        self.scratch_file("sendmail.sh", f'#!/bin/sh\nulimit -S -f "$(ulimit -H -f)"\ncat >> "{self.mail}"\n', mode=0o755)
        code = self.first_code()
        (name,) = self.code_files()
        self.assertEqual(os.path.getsize(os.path.join(self.otp_dir, name)), 79, "the code file of the challenge")
        return code

    @unittest.skipUnless(shutil.which("prlimit"), "no prlimit")
    def test_failed_write_of_the_wrong_code_count(self):
        """The script cannot write the count of wrong codes: it removes the code, so the count cannot start again."""
        code = self.first_code_with_a_size_limit()
        r = self.login(self.wrong(code, 1) + PIN)
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual(self.code_files(), [], "the code file is still there after a failed write")
        r = self.login(code + PIN)
        self.assert_used(r, code, 2, "the code passed after the script could not write its count of wrong codes")

    @needs_proc_locks
    @unittest.skipUnless(shutil.which("prlimit"), "no prlimit")
    def test_failed_write_of_the_wrong_code_count_and_failed_unlink(self):
        """The write of the count fails after 79 bytes, and the unlink fails too: the code is gone all the same."""
        code = self.first_code_with_a_size_limit()
        r = self.check_with_failed_unlink(self.wrong(code, 1) + PIN)
        self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(code + PIN)
        self.assert_used(r, code, 2, "the code passed after a failed write of its count and a failed unlink")

    @needs_proc_locks
    @unittest.skipUnless(shutil.which("prlimit"), "no prlimit")
    def test_failed_write_of_the_challenge_and_failed_unlink(self):
        """The write of the code file of a challenge fails after 70 bytes, and the unlink fails too.

        The part keeps expires, hash and a part of the serial: the next challenge must not show it, but send a new code.
        """
        self.start_sms(self.otp_dir, "", f'"{shutil.which("prlimit")}" --fsize=70: ')
        self.scratch_file("sendmail.sh", f'#!/bin/sh\nulimit -S -f "$(ulimit -H -f)"\ncat >> "{self.mail}"\n', mode=0o755)
        # an empty code file: the test holds its lock until the challenge waits for it
        open(self.code_file_path(), "w").close()
        with self.d.connect() as c, ThreadPoolExecutor(1) as pool:
            s = c.session()
            with self.code_file_locked(lambda: pool.submit(s.start, user="alice", authen_type=AUTHEN_TYPE_ASCII), 1) as prompt:
                # the script has the code file open: its unlink of the path finds no file
                os.rename(self.otp_dir, self.otp_dir + "-real")
                os.mkdir(self.otp_dir, 0o700)
            prompt.result()
        os.rmdir(self.otp_dir)
        os.rename(self.otp_dir + "-real", self.otp_dir)
        self.assertEqual(len(self.codes()), 1, "the mail program did not get the code")
        r = self.login("x")
        self.assertEqual(len(self.codes()), 2, f"no new code at the next challenge: {r.prompts}")

    @unittest.skipUnless(shutil.which("setfacl"), "no setfacl")
    def test_default_acl_without_write(self):
        """A default ACL of the code directory without the write bit: the code file still gets mode 0600."""
        os.makedirs(self.otp_dir, 0o700, exist_ok=True)
        acl = subprocess.run(["setfacl", "-d", "-m", "u::r-x,g::---,o::---", self.otp_dir], capture_output=True, check=False)
        if acl.returncode:
            self.skipTest(f"no default ACL here: {acl.stderr.decode().strip()}")
        code = self.first_code()
        (name,) = self.code_files()
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(self.otp_dir, name)).st_mode), 0o600)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    @unittest.skipUnless(shutil.which("setfacl"), "no setfacl")
    def test_new_directory_under_a_default_acl_without_write(self):
        """A default ACL of the parent without the write bit: the script still makes the code directory with mode 0700."""
        parent = os.path.join(os.path.dirname(self.mail), "acl")
        os.mkdir(parent, 0o700)
        acl = subprocess.run(["setfacl", "-d", "-m", "u::r-x,g::---,o::---", parent], capture_output=True, check=False)
        if acl.returncode:
            self.skipTest(f"no default ACL here: {acl.stderr.decode().strip()}")
        self.start_sms(os.path.join(parent, "otp"))
        code = self.first_code()
        self.assertEqual(stat.S_IMODE(os.lstat(self.otp_dir).st_mode), 0o700)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def code_file_path(self):
        """The path of the code file of alice and the address of the test."""
        with self.d.connect() as c:
            address = c.sock.getsockname()[0]
        os.makedirs(self.otp_dir, 0o700, exist_ok=True)
        return os.path.join(self.otp_dir, "".join(hashlib.md5(t.encode()).hexdigest() for t in ("alice", address)))

    def test_record_without_hash(self):
        """A code file that has not expired, with a serial but no hash: the challenge sends a new code."""
        with open(self.code_file_path(), "w") as f:
            f.write(f"expires={int(time.time()) + 100}\nserial=1\n")
        code = self.first_code()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_expired_record(self):
        """A complete code file that has expired: the challenge sends a new code, and the old code fails."""
        with open(self.code_file_path(), "w") as f:
            # 60 s: time(NULL) of glibc in Perl can lag some milliseconds behind time.time()
            f.write(f"expires={int(time.time()) - 60}\nhash={hashlib.md5(b'123456').hexdigest()}\nserial=1\n")
        code = self.first_code()
        if code != "123456":
            r = self.login("123456" + PIN)
            self.assertEqual(r.status_name, "FAIL", r)
        r = self.login(self.codes()[-1] + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_record_with_an_empty_serial(self):
        """A code file that has not expired, with a hash but an empty serial: the challenge sends a new code."""
        with open(self.code_file_path(), "w") as f:
            f.write(f"expires={int(time.time()) + 100}\nhash={hashlib.md5(b'123456').hexdigest()}\nserial=\n")
        code = self.first_code()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_code_file_that_cannot_be_opened(self):
        """A directory has the name of the code file: the challenge fails before it sends a code."""
        os.mkdir(self.code_file_path())
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertFalse(self.challenged(r), "a challenge for a code file that the script cannot open")
        self.assertEqual(self.codes(), [], "a code was sent that the script cannot keep")

    def assert_refused(self):
        with open(self.stderr) as f:
            self.assertIn(f"{self.otp_dir} is not a directory of uid {os.geteuid()} with mode 0700", f.read())

    def test_directory_with_another_mode(self):
        code = self.first_code()
        # the script makes the directory with mode 0700
        self.assertEqual(stat.S_IMODE(os.lstat(self.otp_dir).st_mode), 0o700)
        os.chmod(self.otp_dir, 0o755)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "FAIL", "a code passed from a directory with mode 0755")
        self.assertFalse(self.challenged(r), "a challenge for a directory with mode 0755")
        self.assert_refused()
        self.assertEqual(self.codes(), [code], "a code was sent for a directory with mode 0755")
        # the code is still there: with mode 0700 it passes
        os.chmod(self.otp_dir, 0o700)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)

    def test_directory_with_the_setgid_bit(self):
        """A new directory can get the setgid bit from its parent: mode 2700 is good too."""
        code = self.first_code()
        os.chmod(self.otp_dir, 0o2700)
        if stat.S_IMODE(os.lstat(self.otp_dir).st_mode) != 0o2700:
            self.skipTest("the kernel does not keep the setgid bit for the group of the directory")
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", "a code failed from a directory with mode 2700")

    def test_directory_that_is_a_symbolic_link_with_a_slash(self):
        """SMS_OTP_DIR with a slash at the end, as the default /tmp/sms-otp/: a symbolic link is refused too."""
        os.mkdir(self.otp_dir + "-real", 0o700)
        os.symlink(self.otp_dir + "-real", self.otp_dir)
        self.start_sms(self.otp_dir + "/")
        self.otp_dir = self.otp_dir.rstrip("/")
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertFalse(self.challenged(r), "a challenge for a directory behind a symbolic link")
        self.assert_refused()
        self.assertEqual(self.codes(), [], "a code was sent for a directory behind a symbolic link")

    def test_directory_that_is_a_symbolic_link(self):
        code = self.first_code()
        os.rename(self.otp_dir, self.otp_dir + "-real")
        os.symlink(self.otp_dir + "-real", self.otp_dir)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "FAIL", "a code passed from a directory behind a symbolic link")
        self.assertFalse(self.challenged(r), "a challenge for a directory behind a symbolic link")
        self.assert_refused()
        self.assertEqual(self.codes(), [code], "a code was sent for a directory behind a symbolic link")

    def test_directory_of_another_user(self):
        """A directory with mode 0700 that another user owns (here /root): the script refuses it."""
        st = os.lstat("/root") if os.path.lexists("/root") else None
        if not st or not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid == os.geteuid():
            self.skipTest("/root is not a directory of another user with mode 0700")
        self.start_sms("/root")
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertFalse(self.challenged(r), "a challenge for a directory of another user")
        self.assert_refused()
        self.assertEqual(self.codes(), [], "a code was sent for a directory of another user")
