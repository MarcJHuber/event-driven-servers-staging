"""pammavis-mt with a real PAM stack: a password that PAM reports as expired (PAM_AUTHTOK_EXPIRED).

A PAM service file must be in /etc/pam.d, so these tests run in a user and
mount namespace of their own: Namespace runs this module again under
"unshare --user --mount --map-root-user" with TACTEST_PAMNS set, and only
there the PAM tests load (load_tests). In the namespace, setUpModule puts a
directory with the service file on /etc/pam.d. The service accepts every
password (pam_debug), and the account check reports an expired password
(pam_debug) until a password change (pam_exec) made the flag file. A third
service accepts every password until a flag file locks the account.

TACTEST_REQUIRE_PAM=1 turns the skip into a failure when the namespace
cannot be made (CI sets it, so that a skip cannot pass).
"""

import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest

from tactest import LINUX, DaemonTestCase, prefix
from tactest.daemon import sanitizer_env

PAMNS = "TACTEST_PAMNS"
REQUIRE = "TACTEST_REQUIRE_PAM"
UNSHARE = ["unshare", "--user", "--mount", "--map-root-user"]
PAMMAVIS = os.path.join(prefix(), "sbin", "pammavis-mt")
PAMMAVIS_LEGACY = os.path.join(prefix(), "sbin", "pammavis")
SERVICE = "tactest"
# accepts every password and account; a password change makes the flag file CHANGED_OK
SERVICE_OK = "tactest-ok"
INNER_TIMEOUT = 300
# __name__ is __main__ when the file runs directly
MODULE = os.path.splitext(os.path.basename(__file__))[0]
# in the namespace: the directory on /etc/pam.d, with the flag file of a changed password
PAM_DIR = tempfile.mkdtemp(prefix="tactest-pam-") if os.environ.get(PAMNS) else None
CHANGED = os.path.join(PAM_DIR, "changed") if PAM_DIR else None
CHANGED_OK = os.path.join(PAM_DIR, "changed-ok") if PAM_DIR else None
# accepts every password until the flag file LOCKED exists
SERVICE_LOCK = "tactest-lock"
LOCKED = os.path.join(PAM_DIR, "locked") if PAM_DIR else None

# the account check skips the expired password once the flag file exists
SERVICE_FILE = """\
auth required pam_debug.so auth=success
account [success=1 default=ignore] pam_exec.so quiet {test} -e {changed}
account required pam_debug.so acct=authtok_expired
account required pam_permit.so
password required pam_exec.so quiet {touch} {changed}
"""


def setUpModule():
    if os.environ.get(PAMNS):
        with open(os.path.join(PAM_DIR, SERVICE), "w") as f:
            f.write(SERVICE_FILE.format(test=shutil.which("test"), touch=shutil.which("touch"), changed=CHANGED))
        with open(os.path.join(PAM_DIR, SERVICE_OK), "w") as f:
            f.write("auth required pam_debug.so auth=success\naccount required pam_permit.so\n"
                    f"password required pam_exec.so quiet {shutil.which('touch')} {CHANGED_OK}\n")
        with open(os.path.join(PAM_DIR, SERVICE_LOCK), "w") as f:
            f.write(f"auth requisite pam_exec.so quiet {shutil.which('test')} ! -e {LOCKED}\n"
                    "auth required pam_permit.so\naccount required pam_permit.so\n")
        subprocess.run(["mount", "--bind", PAM_DIR, "/etc/pam.d"], check=True)


def tearDownModule():
    if PAM_DIR:
        shutil.rmtree(PAM_DIR)


def namespace_problem(backend=PAMMAVIS):
    """Why no namespace with a directory of our own on /etc/pam.d for the back-end can be made here, or None."""
    if not LINUX:
        return "Linux only"
    if not os.path.exists(backend):
        return f"the build has no {os.path.basename(backend)}"
    for tool in ("unshare", "mount", "test", "touch"):
        if not shutil.which(tool):
            return f"no {tool} command"
    with tempfile.TemporaryDirectory() as d:
        p = subprocess.run(UNSHARE + ["mount", "--bind", d, "/etc/pam.d"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30, check=False)
    if p.returncode:
        return "no bind mount on /etc/pam.d in a user namespace: " + p.stdout.decode("utf-8", "replace").strip()
    return None


def mount_many_groups(test, count=700):
    """Put root into count more groups for test; 700 entries of 7 bytes do not fit into 4096 bytes (pammavis-mt)."""
    if not os.environ.get(PAMNS):
        test.skipTest("only in the namespace with the PAM service of the test")  # not the group file of the host
    tmp = tempfile.mkdtemp(prefix="tactest-group-")
    test.addCleanup(shutil.rmtree, tmp)
    db = os.path.join(tmp, "group")
    with open("/etc/group") as f, open(db, "w") as g:
        g.write(f.read() + "".join(f"tactestroot{n}:x:{n}:root\n" for n in range(100000, 100000 + count)))
    subprocess.run(["mount", "--bind", db, "/etc/group"], check=True)
    test.addCleanup(subprocess.run, ["umount", "/etc/group"], check=True)
    return tmp


# LD_PRELOAD: getgrouplist() fails and keeps the count
FAILING_GETGROUPLIST = r"""
#include <sys/types.h>

int getgrouplist(const char *user, gid_t group, gid_t *groups, int *ngroups)
{
    (void) user, (void) group, (void) groups, (void) ngroups;
    return -1;
}
"""

# LD_PRELOAD: only the first passwd lookup of the process finds the user
GETPWNAM_ONCE = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pwd.h>
#include <stddef.h>

static int calls;

struct passwd *getpwnam(const char *name)
{
    struct passwd *(*real)(const char *) = (struct passwd *(*)(const char *)) dlsym(RTLD_NEXT, "getpwnam");
    if (calls++) {
        errno = 0;
        return NULL;
    }
    return real(name);
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t len, struct passwd **result)
{
    int (*real)(const char *, struct passwd *, char *, size_t, struct passwd **) =
        (int (*)(const char *, struct passwd *, char *, size_t, struct passwd **)) dlsym(RTLD_NEXT, "getpwnam_r");
    if (calls++) {
        *result = NULL;
        return 0;
    }
    return real(name, pwd, buf, len, result);
}
"""

# LD_PRELOAD: the passwd entry has other ids and another home directory once pam_chauthtok() starts
PASSWD_CHANGES_IN_CHAUTHTOK = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pwd.h>
#include <stddef.h>

static int changed;

int pam_chauthtok(void *ph, int flags)
{
    int (*real)(void *, int) = (int (*)(void *, int)) dlsym(RTLD_NEXT, "pam_chauthtok");
    changed = 1;
    return real(ph, flags);
}

static struct passwd *change(struct passwd *pw)
{
    if (pw && changed) {
        pw->pw_uid = 4242;
        pw->pw_gid = 4242;
        pw->pw_dir = "/changed";
    }
    return pw;
}

struct passwd *getpwnam(const char *name)
{
    struct passwd *(*real)(const char *) = (struct passwd *(*)(const char *)) dlsym(RTLD_NEXT, "getpwnam");
    return change(real(name));
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t len, struct passwd **result)
{
    int (*real)(const char *, struct passwd *, char *, size_t, struct passwd **) =
        (int (*)(const char *, struct passwd *, char *, size_t, struct passwd **)) dlsym(RTLD_NEXT, "getpwnam_r");
    int r = real(name, pwd, buf, len, result);
    change(*result);
    return r;
}
"""


def compile_library(test, tmp, name, source, *libs):
    """Build source into tmp/name (a shared library); skips without a C compiler."""
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        test.skipTest("no C compiler for the test library")
    lib = os.path.join(tmp, name)
    with open(lib[:-3] + ".c", "w") as f:
        f.write(source)
    p = subprocess.run([cc, "-shared", "-fPIC", "-o", lib, lib[:-3] + ".c", *libs], timeout=120,
                       stdin=subprocess.DEVNULL, capture_output=True, check=False)
    test.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
    return lib


def preload_env(lib, **values):
    """sanitizer_env() with lib in LD_PRELOAD and the values."""
    env = sanitizer_env()
    env.update(LD_PRELOAD=lib, **values,      # a gcc build: the wrapper comes before libasan
               ASAN_OPTIONS=":".join(filter(None, (env.get("ASAN_OPTIONS"), "verify_asan_link_order=0"))))
    return env


class Namespace(unittest.TestCase):
    patterns = ()

    def test_pam_tests_in_a_mount_namespace(self):
        problem = namespace_problem()
        if problem:
            # a build without PAM has nothing to test
            if os.environ.get(REQUIRE) and os.path.exists(PAMMAVIS):
                self.fail(f"{REQUIRE} is set, but {problem}")
            self.skipTest(problem)
        env = dict(os.environ, **{PAMNS: "1"})
        selection = [arg for pattern in self.patterns for arg in ("-k", pattern)]
        p = subprocess.run(UNSHARE + [sys.executable, "-m", "unittest", "-v", *selection, MODULE],
                           cwd=os.path.dirname(os.path.abspath(__file__)), env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=INNER_TIMEOUT, check=False)
        out = p.stdout.decode("utf-8", "replace")
        self.assertEqual(p.returncode, 0, "PAM tests in the namespace failed:\n" + out)
        self.assertRegex(out, r"\nRan [1-9]", out)


class ExpiredPassword(DaemonTestCase):
    """PAM_AUTHTOK_EXPIRED: pammavis-mt sends PASSWORD_MUSTCHANGE, so the daemon starts the password change dialog."""

    # Pytest selects these cases, then runs them together inside the namespace.
    namespace_runner = Namespace

    CONFIG = f"""
	mavis module = external-mt {{
		exec = "{PAMMAVIS}" "pammavis-mt" "-s" "{SERVICE}"
	}}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {{
		rule {{ script {{ permit }} }}
	}}
"""
    # the user must be in the passwd file; in the namespace that is root
    USER = "root"

    def setUp(self):
        super().setUp()
        if os.path.exists(CHANGED):
            os.unlink(CHANGED)

    def test_ascii_login_asks_for_a_new_password(self):
        with self.daemon.connect() as c:
            r = c.ascii_login(self.USER, "old", data=["new", "new"])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "PASS"], r)
        self.assertTrue(os.path.exists(CHANGED), "PAM did not change the password")
        with self.daemon.connect() as c:
            r = c.ascii_login(self.USER, "new")
        self.assertEqual(r.statuses, ["GETPASS", "PASS"], r)

    def test_pap_fails(self):
        """PAP cannot change the password."""
        with self.daemon.connect() as c:
            self.assertEqual(c.pap(self.USER, "old").status_name, "FAIL")
        self.assertFalse(os.path.exists(CHANGED))


class LockedAccount(DaemonTestCase):
    """The daemon keeps no password of a PAM user: after PAM locked the account, the next login fails.

    The daemon keeps the user for 120 s; the logins are in that period.
    """

    namespace_runner = Namespace

    CONFIG = None
    POLICY = """
	mavis cache timeout = 120
	mavis module = {module} {{
		exec = "{exe}" "{name}" "-s" "{service}"
	}}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {{
		rule {{ script {{ permit }} }}
	}}
"""

    def test_login_after_the_lock(self):
        for module, exe in (("external-mt", PAMMAVIS), ("external", PAMMAVIS_LEGACY)):
            name = os.path.basename(exe)
            if not os.path.exists(exe):
                continue
            with self.subTest(name):
                if os.path.exists(LOCKED):
                    os.unlink(LOCKED)
                d = self.start_daemon(self.POLICY.format(module=module, exe=exe, name=name, service=SERVICE_LOCK))
                for locked, status in ((False, "PASS"), (True, "FAIL")):
                    if locked:
                        open(LOCKED, "w").close()
                    with d.connect() as c:
                        self.assertEqual(c.pap("root", "pw").status_name, status, f"locked={locked}")


class GroupListIncomplete(DaemonTestCase):
    """A user whose group list does not fit gets FAIL from pammavis-mt: no back-end error, so no fallback."""

    namespace_runner = Namespace

    CONFIG = f"""
	mavis module = external-mt {{
		exec = "{PAMMAVIS}" "pammavis-mt" "-s" "{SERVICE_OK}"
	}}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	authentication fallback = permit
	user rescue {{
		fallback-only
		password pap = clear rescuepw
	}}
	ruleset {{
		rule {{ script {{ permit }} }}
	}}
"""

    def test_pap_without_fallback(self):
        mount_many_groups(self)
        with self.daemon.connect() as c:
            self.assertEqual(c.pap("root", "pw").status_name, "FAIL")
        with self.daemon.connect() as c:
            self.assertEqual(c.pap("rescue", "rescuepw").status_name, "FAIL")


@unittest.skipUnless(os.path.exists(PAMMAVIS_LEGACY), "the build has no pammavis")
class LegacyRequests(unittest.TestCase):
    """pammavis with the legacy protocol, with a PAM service that accepts everything."""

    namespace_runner = Namespace

    def setUp(self):
        if not os.environ.get(PAMNS):
            self.skipTest("only in the namespace with the PAM service of the test")  # not the PAM services of the host
        if os.path.exists(CHANGED_OK):
            os.unlink(CHANGED_OK)

    def answer(self, request, earlier, backend=PAMMAVIS_LEGACY, user="root", env=None):
        """The last RESULT, the other pairs and the verdict of the reply to a request of the user with an earlier result."""
        p = subprocess.run([backend, "-s", SERVICE_OK], capture_output=True, timeout=30, check=False,
                           env=env or sanitizer_env(), input=f"0 TACPLUS\n4 {user}\n{request}6 {earlier}\n=\n".encode())
        self.assertEqual(p.returncode, 255, p)  # stdin ends
        lines = p.stdout.decode().splitlines()
        pairs = [line.split(" ", 1) for line in lines[:-1]]
        return [v for k, v in pairs if k == "6"][-1], dict(pairs), lines[-1]

    def test_missing_password_is_a_failure(self):
        for name, request in (("AUTH", "49 AUTH\n"), ("CHPW", "49 CHPW\n8 old\n"), ("CHPW new only", "49 CHPW\n50 new\n")):
            with self.subTest(name):
                result, _, verdict = self.answer(request, "ACK")
                self.assertEqual((result, verdict, os.path.exists(CHANGED_OK)), ("NAK", "=0", False))

    def test_missing_password_of_an_unknown_user_goes_on(self):
        """As in pammavis-mt: the next module decides about a user that is not in the passwd file."""
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            for name, request in (("AUTH", "49 AUTH\n"), ("CHPW", "49 CHPW\n8 old\n")):
                if os.path.exists(backend):
                    with self.subTest(os.path.basename(backend), request=name):
                        result, _, verdict = self.answer(request, "ACK", backend, "nosuchuser")
                        self.assertEqual((result, verdict), ("ACK", "=16"))

    def test_password_change_with_both_passwords(self):
        result, pairs, verdict = self.answer("49 CHPW\n8 old\n50 new\n", "NFD")
        self.assertEqual((result, pairs.get("36"), verdict), ("ACK", "new", "=0"))
        self.assertTrue(os.path.exists(CHANGED_OK), "PAM did not change the password")

    def test_group_list_does_not_fit(self):
        """The PAM back-ends and the pam module answer FAIL, and no GIDS, when the group list does not fit."""
        tmp = mount_many_groups(self)
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            for name, request in (("INFO", "49 INFO\n"), ("AUTH", "49 AUTH\n8 pw\n")):
                for gids in ("", "24 99\n"):     # the back-ends echo the request lines
                    if os.path.exists(backend):
                        with self.subTest(os.path.basename(backend), request=name, gids=gids):
                            result, pairs, verdict = self.answer(request + gids, "NFD", backend)
                            self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "group list incomplete", "=0"))
                            self.assertNotIn("24", pairs)
        cfg = os.path.join(tmp, "mavistest.cfg")
        with open(cfg, "w") as f:
            # the asciiftp module after it would set GIDS if the pam module did not end the request
            users = os.path.join(tmp, "users")
            with open(users, "w") as u:
                u.write("root:pw:0:0::/:/\n")
            f.write(f"id = test {{\n\tmavis module = pam {{\n\t\tservice = {SERVICE_OK}\n"
                    '\t\tscript in { set $GIDS = "99" }\n\t}\n'      # the GIDS of the request does not stay
                    f'\tmavis module = asciiftp {{\n\t\tfile = "{users}"\n\t}}\n}}\n')
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "FTP", "root", "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        out = p.stderr.decode(errors="replace")
        answer = out.split("Output attribute-value-pairs:\n", 1)[-1]
        self.assertEqual(p.returncode, 0, out)
        self.assertRegex(answer, r"(?m)^RESULT +NAK$", out)
        self.assertRegex(answer, r"(?m)^COMMENT +group list incomplete$", out)
        self.assertNotRegex(answer, r"(?m)^GIDS ", out)

    def test_no_password_change_when_the_group_list_does_not_fit(self):
        """CHPW: the PAM back-ends check the group list before PAM changes the password."""
        mount_many_groups(self)
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            if os.path.exists(backend):
                with self.subTest(os.path.basename(backend)):
                    if os.path.exists(CHANGED_OK):
                        os.unlink(CHANGED_OK)
                    result, pairs, verdict = self.answer("49 CHPW\n8 old\n50 new\n24 99\n", "NFD", backend)
                    self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "group list incomplete", "=0"))
                    self.assertNotIn("24", pairs)
                    self.assertFalse(os.path.exists(CHANGED_OK), "PAM changed the password")

    def test_no_password_change_when_the_passwd_entry_goes(self):
        """CHPW: pammavis does not change the password when the passwd entry is gone after PAM accepted the old one."""
        tmp = tempfile.mkdtemp(prefix="tactest-getpwnam-")
        self.addCleanup(shutil.rmtree, tmp)
        env = preload_env(compile_library(self, tmp, "getpwnam_once.so", GETPWNAM_ONCE, "-ldl"))
        result, pairs, verdict = self.answer("49 CHPW\n8 old\n50 new\n24 99\n", "NFD", env=env)
        self.assertFalse(os.path.exists(CHANGED_OK), "PAM changed the password")
        self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "passwd entry changed", "=0"))
        self.assertNotIn("24", pairs)

    def test_password_change_answers_the_entry_from_before_the_change(self):
        """CHPW: UID, GID, HOME and GIDS of the answer come from one passwd entry, read before PAM changes the password."""
        tmp = tempfile.mkdtemp(prefix="tactest-chauthtok-")
        self.addCleanup(shutil.rmtree, tmp)
        env = preload_env(compile_library(self, tmp, "passwd_changes.so", PASSWD_CHANGES_IN_CHAUTHTOK, "-ldl"))
        root = pwd.getpwnam("root")
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            if os.path.exists(backend):
                with self.subTest(os.path.basename(backend)):
                    if os.path.exists(CHANGED_OK):
                        os.unlink(CHANGED_OK)
                    result, pairs, verdict = self.answer("49 CHPW\n8 old\n50 new\n", "NFD", backend, env=env)
                    self.assertTrue(os.path.exists(CHANGED_OK), "PAM did not change the password")
                    self.assertEqual((result, verdict), ("ACK", "=0"))
                    self.assertEqual((pairs.get("9"), pairs.get("10"), pairs.get("19")),
                                     (str(root.pw_uid), str(root.pw_gid), root.pw_dir))
                    self.assertEqual(pairs.get("24", "").split(",")[0], str(root.pw_gid))

    def test_request_gids_stays_in_an_answer_without_credentials(self):
        """The GIDS of the request stays when the back-end leaves the user to the next module."""
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            if os.path.exists(backend):
                with self.subTest(os.path.basename(backend)):
                    result, pairs, verdict = self.answer("49 AUTH\n8 pw\n24 99\n", "ACK", backend, "nosuchuser")
                    self.assertEqual((result, pairs.get("24"), verdict), ("ACK", "99", "=16"))

    def test_long_request_lines(self):
        """pammavis: a request line longer than 4096 bytes stays one line, is read whole, and its rest is no attribute."""
        gids = ",".join(str(n) for n in range(10000, 10682)) + ",1,2"     # pammavis-mt refuses a line this long
        with self.subTest("GIDS", user="nosuchuser"):
            result, pairs, verdict = self.answer(f"49 INFO\n24 {gids}\n", "ACK", user="nosuchuser")
            self.assertEqual((result, pairs.get("24"), verdict), ("ACK", gids, "=16"))
        with self.subTest("GIDS", user="root"):     # one GIDS line: the group list of root
            p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=30, check=False,
                               env=sanitizer_env(), input=f"0 TACPLUS\n4 root\n49 INFO\n24 {gids}\n=\n".encode())
            lines = p.stdout.decode().splitlines()
            self.assertEqual(lines[-1], "=0", lines)
            own = ",".join(str(g) for g in os.getgrouplist("root", pwd.getpwnam("root").pw_gid))
            self.assertEqual([line for line in lines if line.startswith("24 ")], ["24 " + own])
        comment = "x" * 4092 + "24 99"     # the rest of the line starts with "24 "
        with self.subTest("COMMENT"):
            result, pairs, verdict = self.answer(f"49 INFO\n17 {comment}\n", "ACK", user="nosuchuser")
            self.assertEqual((result, pairs.get("17"), pairs.get("24"), verdict), ("ACK", comment, None, "=16"))
        password = "x" * 4093 + "4 nosuchuser"     # the rest of the line starts with "4 "
        with self.subTest("PASSWORD"):
            result, pairs, verdict = self.answer(f"49 AUTH\n8 {password}\n", "NFD")
            self.assertEqual((result, pairs.get("4"), pairs.get("9"), verdict), ("ACK", "root", "0", "=0"))
            self.assertEqual(pairs.get("36"), password)     # the password that PAM got
        with self.subTest("PASSWORD_NEW"):
            result, pairs, verdict = self.answer(f"49 CHPW\n8 old\n50 {password}\n", "NFD")
            self.assertEqual((result, pairs.get("36"), verdict), ("ACK", password, "=0"))

    def test_attribute_number_out_of_range(self):
        """pammavis: a number out of the attribute range is no GIDS line."""
        result, pairs, verdict = self.answer("49 INFO\n24 99\n4294967320 other\n", "ACK", user="nosuchuser")
        self.assertEqual((result, pairs.get("24"), pairs.get("4294967320"), verdict), ("ACK", "99", "other", "=16"))

    def test_malformed_line_is_a_protocol_violation(self):
        """pammavis: a request line with a NUL byte, or without a space after the number, gets no answer."""
        for line in (b"17 a\0b\n", b"24x\n", b" 24 99\n"):
            with self.subTest(line=line):
                p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=30, check=False,
                                   env=sanitizer_env(), input=b"0 TACPLUS\n4 root\n49 INFO\n24 99\n" + line + b"6 NFD\n=\n")
                self.assertEqual((p.returncode, p.stdout), (255, b"0 TACPLUS\n4 root\n49 INFO\n"))
                self.assertIn(b"Protocol violation", p.stderr)

    def test_group_lookup_error(self):
        """The PAM back-ends answer FAIL when getgrouplist() fails."""
        tmp = tempfile.mkdtemp(prefix="tactest-getgrouplist-")
        self.addCleanup(shutil.rmtree, tmp)
        env = preload_env(compile_library(self, tmp, "failing_getgrouplist.so", FAILING_GETGROUPLIST))
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            if os.path.exists(backend):
                with self.subTest(os.path.basename(backend)):
                    result, pairs, verdict = self.answer("49 INFO\n", "NFD", backend, env=env)
                    self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "group list incomplete", "=0"))
                    self.assertNotIn("24", pairs)

    def test_info_of_a_known_user(self):
        """Both PAM back-ends answer INFO themselves (pammavis-mt reads the legacy protocol too)."""
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            if os.path.exists(backend):
                with self.subTest(os.path.basename(backend)):
                    result, pairs, verdict = self.answer("49 INFO\n", "NFD", backend)
                    self.assertEqual((result, pairs.get("9"), verdict), ("ACK", "0", "=0"))


def load_tests(loader, tests, pattern):
    """The PAM tests only in the namespace; outside it, the test that runs the selected ones there."""
    classes = [ExpiredPassword, LockedAccount, GroupListIncomplete, LegacyRequests]
    if os.environ.get(PAMNS):
        return unittest.TestSuite(loader.loadTestsFromTestCase(cls) for cls in classes)
    test = Namespace("test_pam_tests_in_a_mount_namespace")
    if loader.testNamePatterns and any(loader.getTestCaseNames(cls) for cls in classes):
        test.patterns = loader.testNamePatterns
    elif loader.testNamePatterns and not loader.getTestCaseNames(Namespace):
        return unittest.TestSuite()
    return unittest.TestSuite([test])


if __name__ == "__main__":
    unittest.main()
