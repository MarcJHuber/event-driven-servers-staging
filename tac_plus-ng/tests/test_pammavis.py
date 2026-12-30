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

import errno
import os
import pwd
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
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
# refuses every password
SERVICE_DENY = "tactest-deny"
# accepts only the password RIGHT
SERVICE_CHECK = "tactest-check"
RIGHT = "rightpw"
# accepts the password and the change, but the account check after the change still reports an expired password
SERVICE_STAYS_EXPIRED = "tactest-stays-expired"
# PAM_USER_UNKNOWN in the authentication, or (accepted password) in the password change
SERVICE_AUTH_UNKNOWN = "tactest-auth-unknown"
SERVICE_CHANGE_UNKNOWN = "tactest-change-unknown"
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
        with open(os.path.join(PAM_DIR, SERVICE_DENY), "w") as f:
            f.write("auth required pam_deny.so\naccount required pam_permit.so\n")
        check = os.path.join(PAM_DIR, "check-password")
        with open(check, "w") as f:      # pam_exec writes the password and a NUL byte to stdin
            f.write(f"#!/bin/sh\n[ \"$(tr -d '\\000')\" = {RIGHT} ]\n")
        os.chmod(check, 0o755)
        with open(os.path.join(PAM_DIR, SERVICE_CHECK), "w") as f:
            f.write(f"auth required pam_exec.so expose_authtok quiet {check}\naccount required pam_permit.so\n")
        with open(os.path.join(PAM_DIR, SERVICE_STAYS_EXPIRED), "w") as f:
            f.write("auth required pam_debug.so auth=success\naccount required pam_debug.so acct=authtok_expired\n"
                    f"password required pam_exec.so quiet {shutil.which('touch')} {CHANGED_OK}\n")
        with open(os.path.join(PAM_DIR, SERVICE_AUTH_UNKNOWN), "w") as f:
            f.write("auth required pam_debug.so auth=user_unknown\naccount required pam_permit.so\n")
        with open(os.path.join(PAM_DIR, SERVICE_CHANGE_UNKNOWN), "w") as f:
            f.write("auth required pam_debug.so auth=success\naccount required pam_permit.so\n"
                    "password required pam_debug.so chauthtok=user_unknown\n")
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
ENTRY_CHANGES_IN_CHAUTHTOK = r"""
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


# three users with their own uid, gid, home, shell and one more group each; 4299 is no user
ACCOUNTS = {name: 4200 + n for n, name in enumerate(("tactesta", "tactestb", "tactestc"), 1)}


def home_of(user):
    """The home directory of a user of ACCOUNTS; the one of tactestc has the chroot mark "/./"."""
    return "/home/./tactestc" if user == "tactestc" else f"/home/{user}"


def host_records(data, name):
    """The records of a host passwd or group file (bytes), one per line, without tactest* names and members."""
    out = b""
    for line in data.splitlines():
        fields = line.split(b":")
        if fields[0].startswith(b"tactest"):
            continue
        if name == "group" and len(fields) == 4:
            fields[3] = b",".join(m for m in fields[3].split(b",") if not m.startswith(b"tactest"))
        out += b":".join(fields) + b"\n"
    return out


def mount_accounts(test):
    """Put the users of ACCOUNTS into the passwd and group files for test; returns the scratch directory."""
    if not os.environ.get(PAMNS):
        test.skipTest("only in the namespace with the PAM service of the test")  # not the files of the host
    tmp = tempfile.mkdtemp(prefix="tactest-accounts-")
    test.addCleanup(shutil.rmtree, tmp)
    for name, extra in (("passwd", lambda u, i: f"{u}:x:{i}:{i}::{home_of(u)}:/bin/sh-{u[-1]}\n"),
                        ("group", lambda u, i: f"{u}:x:{i}:\n{u}x:x:{i + 100}:{u}\n")):
        db = os.path.join(tmp, name)
        with open(f"/etc/{name}", "rb") as f, open(db, "wb") as g:
            g.write(host_records(f.read(), name) + "".join(extra(u, i) for u, i in ACCOUNTS.items()).encode())
        subprocess.run(["mount", "--bind", db, f"/etc/{name}"], check=True)
        test.addCleanup(subprocess.run, ["umount", f"/etc/{name}"], check=True)
    return tmp


def credentials_of(user):
    """The UID, GID, GIDS, HOME and SHELL pairs that a back-end gives for a user of ACCOUNTS."""
    i = ACCOUNTS[user]
    return {"9": str(i), "10": str(i), "24": f"{i},{i + 100}", "19": home_of(user), "54": f"/bin/sh-{user[-1]}"}


# UID, GID, GIDS, HOME, SHELL, ROOT
CREDENTIALS = ("9", "10", "24", "19", "54", "20")
# credentials of an earlier module, in a request and in a script of the pam module
SEED = {"9": "99", "10": "99", "24": "99", "19": "/x", "54": "/x", "20": "/x"}
SEED_LINES = "".join(f"{k} {v}\n" for k, v in SEED.items())
SEED_SCRIPT = 'set $UID = 99 set $GID = 99 set $GIDS = "99" set $HOME = "/x" set $SHELL = "/x" set $ROOT = "/x"'

# LD_PRELOAD for the passwd lookups: TACTEST_PW_ALIAS=NAME:USER makes getpwnam() and getpwnam_r() give the entry of
# USER for NAME. For the user TACTEST_PW_USER, TACTEST_PW_MODE changes the answer (with TACTEST_PW_AFTER: only once
# that file exists): "gone" (no entry), "uid" (uid 4299), "name" (name tactestz), "fresh" (gid 4299, home /fresh,
# shell /bin/fresh), "eio", "eagain", "eoverflow", "enoent", "e2big", "esrch", "ebadf", "eperm", "einval",
# "enametoolong", "eintr" (that error), "eintr-N" (EINTR only from the first N getpwnam_r() calls of the process);
# getpwnam_r() gives ERANGE for a buffer below TACTEST_PW_MINBUF. The name TACTEST_PW_DIRECT_UID itself (not as an
# alias target) gets uid 4299. getgrouplist() for TACTEST_SYNC_USER makes the
# file TACTEST_SYNC_DIR/F1 after the real lookup and waits up to 10 s for TACTEST_SYNC_DIR/F2 (else the process
# exits). pam_start() fails at its call number TACTEST_PAM_START_FAIL.
PW_SHIM = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *mapped(const char *name)
{
    const char *alias = getenv("TACTEST_PW_ALIAS"), *colon = alias ? strchr(alias, ':') : NULL;
    if (colon && strlen(name) == (size_t) (colon - alias) && !strncmp(name, alias, (size_t) (colon - alias)))
        return colon + 1;
    return name;
}

// 0: the real answer; else the error number to give (-1: no entry, -2: uid 4299, -3: name tactestz,
// -4: gid 4299, home /fresh, shell /bin/fresh, -5: EINTR from the first N getpwnam_r() calls of "eintr-N")
static void change(struct passwd *pw, int m)
{
    if (m == -2)
        pw->pw_uid = 4299;
    if (m == -3)
        pw->pw_name = "tactestz";
    if (m == -4)
        pw->pw_gid = 4299, pw->pw_dir = "/fresh", pw->pw_shell = "/bin/fresh";
}

static int mode(const char *name)
{
    const char *user = getenv("TACTEST_PW_USER"), *m = getenv("TACTEST_PW_MODE"), *after = getenv("TACTEST_PW_AFTER");
    if (!user || strcmp(name, user) || !m || (after && access(after, F_OK)))
        return 0;
    return !strcmp(m, "gone") ? -1 : !strcmp(m, "uid") ? -2 : !strcmp(m, "name") ? -3 : !strcmp(m, "fresh") ? -4
        : !strcmp(m, "eio") ? EIO : !strcmp(m, "eagain") ? EAGAIN
        : !strcmp(m, "eoverflow") ? EOVERFLOW : !strcmp(m, "enoent") ? ENOENT : !strcmp(m, "e2big") ? E2BIG
        : !strcmp(m, "esrch") ? ESRCH : !strcmp(m, "ebadf") ? EBADF : !strcmp(m, "eperm") ? EPERM
        : !strcmp(m, "einval") ? EINVAL : !strcmp(m, "enametoolong") ? ENAMETOOLONG : !strcmp(m, "eintr") ? EINTR
        : !strncmp(m, "eintr-", 6) ? -5 : 0;
}

// the name itself, not through TACTEST_PW_ALIAS
static int direct(const char *name)
{
    const char *d = getenv("TACTEST_PW_DIRECT_UID");
    return d && !strcmp(name, d) ? -2 : 0;
}

struct passwd *getpwnam(const char *name)
{
    struct passwd *(*real)(const char *) = (struct passwd *(*)(const char *)) dlsym(RTLD_NEXT, "getpwnam");
    int d = direct(name);
    name = mapped(name);
    int m = d ? d : mode(name);
    if (m == -1 || m > 0) {
        errno = m > 0 ? m : 0;
        return NULL;
    }
    struct passwd *pw = real(name);
    if (pw)
        change(pw, m);
    return pw;
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t len, struct passwd **result)
{
    int (*real)(const char *, struct passwd *, char *, size_t, struct passwd **) =
        (int (*)(const char *, struct passwd *, char *, size_t, struct passwd **)) dlsym(RTLD_NEXT, "getpwnam_r");
    const char *min = getenv("TACTEST_PW_MINBUF");
    *result = NULL;
    if (min && len < strtoul(min, NULL, 10))
        return ERANGE;
    int d = direct(name);
    name = mapped(name);
    int m = d ? d : mode(name);
    static int eintr_calls;
    if (m == -1)
        return 0;
    if (m > 0)
        return m;
    if (m == -5 && __sync_add_and_fetch(&eintr_calls, 1) <= atoi(getenv("TACTEST_PW_MODE") + 6))
        return EINTR;
    int r = real(name, pwd, buf, len, result);
    if (!r && *result)
        change(*result, m);
    return r;
}

int pam_start(const char *service, const char *user, const void *conv, void **pamh)
{
    static int calls;
    int (*real)(const char *, const char *, const void *, void **) =
        (int (*)(const char *, const char *, const void *, void **)) dlsym(RTLD_NEXT, "pam_start");
    const char *fail = getenv("TACTEST_PAM_START_FAIL");
    if (fail && __sync_add_and_fetch(&calls, 1) == atoi(fail))
        return 5;       // PAM_BUF_ERR
    return real(service, user, conv, pamh);
}

int getgrouplist(const char *user, gid_t group, gid_t *groups, int *ngroups)
{
    int (*real)(const char *, gid_t, gid_t *, int *) =
        (int (*)(const char *, gid_t, gid_t *, int *)) dlsym(RTLD_NEXT, "getgrouplist");
    int r = real(user, group, groups, ngroups);
    const char *sync = getenv("TACTEST_SYNC_USER"), *dir = getenv("TACTEST_SYNC_DIR");
    if (sync && dir && !strcmp(user, sync)) {
        char f[4096];
        snprintf(f, sizeof(f), "%s/F1", dir);
        int fd = open(f, O_CREAT | O_WRONLY, 0600);
        if (fd < 0)
            _exit(97);
        close(fd);
        snprintf(f, sizeof(f), "%s/F2", dir);
        int i = 0;
        for (; i < 1000 && access(f, F_OK); i++)
            usleep(10000);
        if (i == 1000)
            _exit(97);      // no answer: the test fails
    }
    return r;
}
"""

# PAM module, arguments lookup=NAME [user=USER wait=FILE post=FILE]: authentication of USER (of each user without
# user=) waits up to 10 s for the file wait=, calls getpwnam(NAME), and makes the file post=; it fails when the file
# does not come or NAME has no entry. setuser= sets PAM_USER in the authentication and the password change,
# acctuser= in the account check (with acctafter=FILE: only when FILE exists)
PAM_GETPW = r"""
#include <fcntl.h>
#include <pwd.h>
#include <string.h>
#include <unistd.h>
#include <security/pam_modules.h>

static const char *arg(int argc, const char **argv, const char *key)
{
    size_t n = strlen(key);
    for (int i = 0; i < argc; i++)
        if (!strncmp(argv[i], key, n) && argv[i][n] == '=')
            return argv[i] + n + 1;
    return NULL;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *user = NULL, *only = arg(argc, argv, "user"), *wait = arg(argc, argv, "wait");
    const char *post = arg(argc, argv, "post"), *lookup = arg(argc, argv, "lookup"), *set = arg(argc, argv, "setuser");
    (void) flags;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user)
        return PAM_AUTH_ERR;
    if (only && strcmp(user, only))
        return PAM_SUCCESS;
    if (wait) {
        int i = 0;
        for (; i < 1000 && access(wait, F_OK); i++)
            usleep(10000);
        if (i == 1000)
            return PAM_AUTH_ERR;
    }
    if (lookup && !getpwnam(lookup))
        return PAM_AUTH_ERR;
    if (post)
        close(open(post, O_CREAT | O_WRONLY, 0600));
    if (set && pam_set_item(pamh, PAM_USER, set) != PAM_SUCCESS)
        return PAM_AUTH_ERR;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *set = arg(argc, argv, "acctuser"), *after = arg(argc, argv, "acctafter");
    (void) flags;
    if (after && access(after, F_OK))
        return PAM_SUCCESS;
    if (set && pam_set_item(pamh, PAM_USER, strcmp(set, "-") ? set : NULL) != PAM_SUCCESS)      // "-": no name
        return PAM_PERM_DENIED;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *set = arg(argc, argv, "setuser"), *post = arg(argc, argv, "post");
    if (!(flags & PAM_UPDATE_AUTHTOK))
        return PAM_SUCCESS;
    if (post)
        close(open(post, O_CREAT | O_WRONLY, 0600));
    if (set && pam_set_item(pamh, PAM_USER, set) != PAM_SUCCESS)
        return PAM_AUTHTOK_ERR;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void) pamh, (void) flags, (void) argc, (void) argv;
    return PAM_SUCCESS;
}
"""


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

    def answer(self, request, earlier, backend=PAMMAVIS_LEGACY, user="root", env=None, service=SERVICE_OK):
        """The last RESULT, the other pairs and the verdict of the reply to a request of the user with an earlier result."""
        p = subprocess.run([backend, "-s", service], capture_output=True, timeout=30, check=False,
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
        for backend in (PAMMAVIS_LEGACY, PAMMAVIS):
            for name, request, service, flag in (("AUTH with GIDS", "49 AUTH\n8 pw\n24 99\n", SERVICE_OK, CHANGED_OK),
                                                 ("CHPW", "49 CHPW\n8 old\n50 new\n", SERVICE_OK, CHANGED_OK),
                                                 ("CHPW, expired", "49 CHPW\n8 old\n50 new\n", SERVICE, CHANGED)):
                if os.path.exists(backend):
                    with self.subTest(os.path.basename(backend), request=name):
                        if os.path.exists(flag):
                            os.unlink(flag)
                        result, pairs, verdict = self.answer(request, "NFD", backend, service=service)
                        self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "group list incomplete", "=0"))
                        self.assertNotIn("24", pairs)
                        self.assertFalse(os.path.exists(flag), "PAM changed the password")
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
        env = preload_env(compile_library(self, tmp, "entry_changes.so", ENTRY_CHANGES_IN_CHAUTHTOK, "-ldl"))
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
        """pammavis: a number out of the attribute range is no GIDS line, and the answer drops it."""
        result, pairs, verdict = self.answer("49 INFO\n24 99\n4294967320 other\n", "ACK", user="nosuchuser")
        self.assertEqual((result, pairs.get("24"), pairs.get("4294967320"), verdict), ("ACK", "99", None, "=16"))

    def test_malformed_line_is_a_protocol_violation(self):
        """pammavis: a request line with a NUL byte, or without a space after the number, gets no answer."""
        for line in (b"17 a\0b\n", b"24x\n", b" 24 99\n"):
            with self.subTest(line=line):
                p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=30, check=False,
                                   env=sanitizer_env(), input=b"0 TACPLUS\n4 root\n49 INFO\n24 99\n" + line + b"6 NFD\n=\n")
                self.assertEqual((p.returncode, p.stdout), (255, b""))     # the answer comes after the whole request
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


# the names of CREDENTIALS in the output of mavistest
CREDENTIAL_NAMES = ("UID", "GID", "GIDS", "HOME", "SHELL", "ROOT")


class Credentials(unittest.TestCase):
    """UID, GID, GIDS, HOME, SHELL (and ROOT) come only in an answer that accepts the user, from the entry of that user.

    The PAM back-ends and the pam module read the passwd entry before PAM, again after PAM accepts the password,
    and the group list after that, before a password change.
    """

    namespace_runner = Namespace

    def setUp(self):
        if not os.environ.get(PAMNS):
            self.skipTest("only in the namespace with the PAM service of the test")  # not the PAM services of the host
        for flag in (CHANGED, CHANGED_OK):
            if os.path.exists(flag):
                os.unlink(flag)
        self.tmp = tempfile.mkdtemp(prefix="tactest-cred-")
        self.addCleanup(shutil.rmtree, self.tmp)

    def backends(self):
        return [b for b in (PAMMAVIS_LEGACY, PAMMAVIS) if os.path.exists(b)]

    def answer(self, request, backend, user="tactesta", service=SERVICE_OK, env=None, earlier="NFD"):
        """The RESULT, the pairs (the last value of each) and the verdict of the answer, and its lines."""
        p = subprocess.run([backend, "-s", service], capture_output=True, timeout=60, check=False,
                           env=env or sanitizer_env(), input=f"0 TACPLUS\n4 {user}\n{request}6 {earlier}\n=\n".encode())
        self.assertEqual(p.returncode, 255, p)  # stdin ends
        lines = p.stdout.decode().splitlines()
        pairs = dict(line.split(" ", 1) for line in lines[:-1])
        return pairs.get("6"), pairs, lines[-1], lines[:-1]

    def assert_no_credentials(self, lines):
        self.assertFalse([line for line in lines if line.split(" ", 1)[0] in CREDENTIALS], lines)

    def pam_module(self, user, password, service=SERVICE_OK, script_in="", after="", env=None, options="",
                   before=""):
        """The output pairs of mavistest for an FTP request through the pam module (and the modules around it)."""
        return self.mavistest(f"{before}\tmavis module = pam {{\n\t\tservice = {service}\n\t\t{options}\n"
                              f"\t\t{'script in { ' + script_in + ' }' if script_in else ''}\n\t}}\n{after}",
                              user, password, env)

    def mavistest(self, modules, user, password, env=None):
        """The output pairs of mavistest for an FTP request through the module blocks."""
        cfg = os.path.join(self.tmp, "mavistest.cfg")
        with open(cfg, "w") as f:
            f.write(f"id = test {{\n{modules}}}\n")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "FTP", user, password],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=env or sanitizer_env(),
                           check=False)
        out = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, out)
        self.assertIn("Output attribute-value-pairs:\n", out)
        answer = out.split("Output attribute-value-pairs:\n", 1)[1]
        return dict(line.split(None, 1) if " " in line else (line, "") for line in answer.splitlines() if line)

    def marked_service(self):
        """A service that accepts everything; a successful account check makes the file self.mark."""
        self.mark = os.path.join(self.tmp, "account-checked")
        return self.service("tactest-mark", "auth required pam_debug.so auth=success\n"
                                            f"account required pam_exec.so quiet {shutil.which('touch')} {self.mark}\n"
                                            "account required pam_permit.so\n"
                                            f"password required pam_exec.so quiet {shutil.which('touch')} {CHANGED_OK}\n")

    def unmark(self):
        for flag in (self.mark, CHANGED_OK):
            if os.path.exists(flag):
                os.unlink(flag)

    def shim(self, **values):
        return preload_env(compile_library(self, self.tmp, "pw_shim.so", PW_SHIM, "-ldl"), **values)

    def service(self, name, text):
        path = os.path.join(PAM_DIR, name)
        with open(path, "w") as f:
            f.write(text)
        self.addCleanup(os.unlink, path)
        return name

    def v1_answer(self, body, env=None, service=SERVICE_OK, preexec_fn=None):
        """The header result and the pairs of the framed (v1) answer of pammavis-mt to one request (LF at its end)."""
        self.assertTrue(body.endswith("\n"), body)      # as external-mt sends it
        body = body.encode()
        with subprocess.Popen([PAMMAVIS, "-s", service], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env or sanitizer_env(), preexec_fn=preexec_fn) as p:
            watchdog = threading.Timer(60, p.kill)
            watchdog.start()
            try:
                p.stdin.write(struct.pack("!III", 0x4d610001, len(body), 0) + body)
                p.stdin.flush()     # stdin stays open: at its end pammavis-mt exits at once
                magic, length, result = struct.unpack("!III", p.stdout.read(12))
                raw = p.stdout.read(length)
            finally:
                watchdog.cancel()
                p.kill()
        self.assertEqual(magic, 0x4d610001)
        self.assertEqual(len(raw), length)
        self.assertTrue(raw.endswith(b"\n"), raw)      # the reader of external-mt needs the LF at the end
        self.assertFalse(b"\0" in raw or b"\r" in raw, raw)      # a CR becomes a LF in a value
        return result, raw[:-1].decode().split("\n")

    def assert_request_fields(self, pairs, tactype):
        """TYPE, TIMESTAMP, USER, SERIAL and TACTYPE of a framed request stay in its answer (the daemon matches them)."""
        self.assertEqual({k: pairs.get(k) for k in ("0", "3", "4", "21", "49")},
                         {"0": "TACPLUS", "3": "ts1", "4": "tactesta", "21": "s1", "49": tactype})

    def test_wrong_password_has_no_credentials(self):
        """A refused password: NAK, and no credential pair, also none of the request."""
        mount_accounts(self)
        seeded = "".join(f"{a} 99\n{a} 98\n" for a in CREDENTIALS)      # each one twice
        for backend in self.backends():
            for service in (SERVICE_DENY, SERVICE_CHECK):
                for name, extra in (("plain", ""), ("credentials in the request", seeded)):
                    with self.subTest(os.path.basename(backend), service=service, request=name):
                        result, pairs, verdict, lines = self.answer(f"49 AUTH\n8 wrong\n21 s1\n{extra}", backend,
                                                                    service=service)
                        self.assertEqual((result, verdict, pairs.get("21")), ("NAK", "=0", "s1"))
                        self.assert_no_credentials(lines)
                    if backend == PAMMAVIS:
                        with self.subTest("pammavis-mt v1", service=service, request=name):
                            result, lines = self.v1_answer(f"0 TACPLUS\n4 tactesta\n8 wrong\n21 s1\n49 AUTH\n{extra}",
                                                           service=service)
                            self.assertEqual(result, 0)      # MAVIS_FINAL
                            self.assertIn("6 NAK", lines)
                            self.assert_no_credentials(lines)
            with self.subTest(os.path.basename(backend), service=SERVICE_CHECK, request="right password"):
                result, pairs, verdict, _ = self.answer(f"49 AUTH\n8 {RIGHT}\n", backend, service=SERVICE_CHECK)
                self.assertEqual((result, verdict), ("ACK", "=0"))
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
        if os.path.exists(PAMMAVIS):
            with self.subTest("pammavis-mt v1", service=SERVICE_CHECK, request="right password"):
                result, lines = self.v1_answer(f"0 TACPLUS\n4 tactesta\n8 {RIGHT}\n21 s1\n49 AUTH\n",
                                               service=SERVICE_CHECK)
                pairs = dict(line.split(" ", 1) for line in lines)
                self.assertEqual((result, pairs.get("6")), (0, "ACK"))
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
        seed = SEED_SCRIPT
        for service in (SERVICE_DENY, SERVICE_CHECK):
            for name, script in (("plain", ""), ("credentials in the request", seed)):
                with self.subTest("pam module", service=service, request=name):
                    out = self.pam_module("tactesta", "wrong", service, script)
                    self.assertEqual(out.get("RESULT"), "NAK", out)
                    self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)
        with self.subTest("pam module", service=SERVICE_CHECK, request="right password"):
            out = self.pam_module("tactesta", RIGHT, SERVICE_CHECK, before="\tmavis module = auth { }\n")
            self.assertEqual((out.get("RESULT"), out.get("UID")), ("ACK", "4201"), out)

    def test_accepting_answer_keeps_no_refusal(self):
        """An answer with the credentials of the user has no NAK of the request."""
        mount_accounts(self)
        with self.subTest("pammavis without TACTYPE"):
            if os.path.exists(PAMMAVIS_LEGACY):
                p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=60, check=False,
                                   env=sanitizer_env(), input=b"4 tactesta\n6 NAK\n=\n")
                lines = p.stdout.decode().splitlines()
                pairs = dict(line.split(" ", 1) for line in lines[:-1])
                self.assertEqual((pairs.get("6"), lines[-1]), (None, "=0"), lines)
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
        with self.subTest("pam module"):
            # script out sees the answer of the module before mavis_send() sets NFD for no RESULT
            out = self.pam_module("tactesta", "pw", script_in="set $RESULT = NAK",
                                  options='script out { if (undef($RESULT)) set $COMMENT = "no result" }')
            self.assertEqual((out.get("UID"), out.get("GIDS")), ("4201", "4201,4301"), out)
            self.assertEqual((out.get("COMMENT"), out.get("RESULT")), ("no result", "NFD"), out)

    def test_password_change_that_stays_expired(self):
        """CHPW is ACK only when the change and the account check after it succeed; MUSTCHANGE of a request goes."""
        mount_accounts(self)
        for backend in self.backends():
            for seed in ("", "53 1\n"):
                with self.subTest(os.path.basename(backend), request="CHPW, stays expired", seed=seed):
                    result, pairs, verdict, lines = self.answer(f"49 CHPW\n8 old\n50 new\n42 :chpw:\n{seed}", backend,
                                                                service=SERVICE_STAYS_EXPIRED)
                    self.assertEqual((result, verdict), ("NAK", "=0"))
                    self.assertNotIn("53", pairs)      # PASSWORD_MUSTCHANGE
                    self.assert_no_credentials(lines)
                    self.assertTrue(os.path.exists(CHANGED_OK), "no password change")
                    os.unlink(CHANGED_OK)
            with self.subTest(os.path.basename(backend), request="CHPW accepted"):
                result, pairs, verdict, _ = self.answer("49 CHPW\n8 old\n50 new\n42 :chpw:\n53 1\n", backend)
                self.assertEqual((result, pairs.get("36"), verdict), ("ACK", "new", "=0"))
                self.assertNotIn("53", pairs)
                os.unlink(CHANGED_OK)
            with self.subTest(os.path.basename(backend), request="AUTH, expired"):
                result, pairs, verdict, _ = self.answer("49 AUTH\n8 old\n42 :chpw:\n", backend, service=SERVICE)
                self.assertEqual((result, pairs.get("53"), verdict), ("ACK", "1", "=0"))
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))

    def test_user_unknown_to_pam(self):
        """PAM_USER_UNKNOWN: in the change, both are NAK; in the authentication, pammavis gives the request on."""
        mount_accounts(self)
        for backend in self.backends():
            with self.subTest(os.path.basename(backend), phase="change"):
                result, pairs, verdict, lines = self.answer("49 CHPW\n8 old\n50 new\n42 :chpw:\n53 1\n", backend,
                                                            service=SERVICE_CHANGE_UNKNOWN, earlier="ACK")
                self.assertEqual((result, verdict), ("NAK", "=0"))
                self.assertNotIn("53", pairs)
                self.assert_no_credentials(lines)
            with self.subTest(os.path.basename(backend), phase="authentication"):
                result, pairs, verdict, lines = self.answer("49 AUTH\n8 pw\n", backend,
                                                            service=SERVICE_AUTH_UNKNOWN, earlier="ACK")
                if backend == PAMMAVIS_LEGACY:
                    self.assertEqual((result, verdict), ("ACK", "=16"))      # the request, unchanged
                else:
                    self.assertEqual((result, verdict), ("NAK", "=0"))
                    self.assert_no_credentials(lines)

    def test_missing_password_has_no_credentials(self):
        """A known user without a password: NAK without the credentials and MUSTCHANGE of the request."""
        mount_accounts(self)
        for backend in self.backends():
            for name, request in (("AUTH", "49 AUTH\n"), ("CHPW", "49 CHPW\n8 old\n"),
                                  ("CHPW new only", "49 CHPW\n50 new\n")):
                with self.subTest(os.path.basename(backend), request=name):
                    result, pairs, verdict, lines = self.answer(request + SEED_LINES + "53 1\n", backend,
                                                                earlier="ACK")
                    self.assertEqual((result, verdict), ("NAK", "=0"))
                    self.assertNotIn("53", pairs)
                    self.assert_no_credentials(lines)
                    self.assertFalse(os.path.exists(CHANGED_OK), "PAM changed the password")

    def test_expired_in_the_authentication(self):
        """pam_authenticate() itself gives PAM_AUTHTOK_EXPIRED: AUTH gets MUSTCHANGE, CHPW changes the password."""
        mount_accounts(self)
        service = self.service("tactest-auth-expired", "auth required pam_debug.so auth=authtok_expired\n"
                               "account required pam_permit.so\n"
                               f"password required pam_exec.so quiet {shutil.which('touch')} {CHANGED_OK}\n")
        for backend in self.backends():
            with self.subTest(os.path.basename(backend), request="AUTH"):
                result, pairs, verdict, _ = self.answer("49 AUTH\n8 old\n42 :chpw:\n", backend, service=service)
                self.assertEqual((result, pairs.get("53"), verdict), ("ACK", "1", "=0"), pairs)
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
            with self.subTest(os.path.basename(backend), request="CHPW"):
                if os.path.exists(CHANGED_OK):
                    os.unlink(CHANGED_OK)
                result, pairs, verdict, _ = self.answer("49 CHPW\n8 old\n50 new\n", backend, service=service)
                self.assertEqual((result, pairs.get("36"), verdict), ("ACK", "new", "=0"), pairs)
                self.assertTrue(os.path.exists(CHANGED_OK), "no password change")

    def test_mustchange_only_for_auth(self):
        """pammavis: INFO with a password has no PAM step; a request without TACTYPE gets no MUSTCHANGE."""
        if not os.path.exists(PAMMAVIS_LEGACY):
            self.skipTest("the build has no pammavis")
        mount_accounts(self)
        result, pairs, verdict, _ = self.answer("49 INFO\n8 old\n42 :chpw:\n", PAMMAVIS_LEGACY, service=SERVICE)
        self.assertEqual((result, pairs.get("53"), verdict), ("ACK", None, "=0"))
        self.assertEqual(pairs.get("9"), "4201", pairs)
        p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE], capture_output=True, timeout=60, check=False,
                           env=sanitizer_env(), input=b"4 tactesta\n8 old\n42 :chpw:\n=\n")
        lines = p.stdout.decode().splitlines()
        pairs = dict(line.split(" ", 1) for line in lines[:-1])
        self.assertEqual((pairs.get("6"), pairs.get("53"), lines[-1]), ("NAK", None, "=0"), lines)

    def test_concurrent_users_get_their_own_credentials(self):
        """Two AUTH requests at once in pammavis-mt, while PAM in the worker of one looks up a third user."""
        if not os.path.exists(PAMMAVIS):
            self.skipTest("the build has no pammavis-mt")
        mount_accounts(self)
        sync = os.path.join(self.tmp, "sync")
        os.mkdir(sync)
        module = compile_library(self, self.tmp, "pam_tactest_getpw.so", PAM_GETPW, "-lpam")
        service = self.service("tactest-sync", f"auth required {module} user=tactesta lookup=tactestc "
                                               f"wait={sync}/F1 post={sync}/F2\naccount required pam_permit.so\n")
        env = self.shim(TACTEST_SYNC_USER="tactestb", TACTEST_SYNC_DIR=sync)
        frames = b""
        for n, user in enumerate(("tactesta", "tactestb")):
            body = f"4 {user}\n8 pw\n21 s{n}\n49 AUTH\n0 TACPLUS\n\n".encode()
            frames += struct.pack("!III", 0x4d610001, len(body), 0) + body
        answers = {}
        with subprocess.Popen([PAMMAVIS, "-s", service], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env) as p:
            watchdog = threading.Timer(60, p.kill)
            watchdog.start()
            try:
                p.stdin.write(frames)
                p.stdin.flush()     # stdin stays open: at its end pammavis-mt exits at once
                for _ in range(2):
                    header = p.stdout.read(12)
                    self.assertEqual(len(header), 12, "no answer")
                    magic, length, result = struct.unpack("!III", header)
                    self.assertEqual((magic, result), (0x4d610001, 0))      # MAVIS_FINAL
                    body = p.stdout.read(length).decode()
                    pairs = dict(line.split(" ", 1) for line in body.splitlines() if " " in line)
                    answers[pairs.get("21")] = pairs
            finally:
                watchdog.cancel()
                p.kill()
        self.assertTrue(os.path.exists(os.path.join(sync, "F2")), "the PAM module of tactesta did not look up")
        for serial, user in (("s0", "tactesta"), ("s1", "tactestb")):
            with self.subTest(user):
                pairs = answers.get(serial, {})
                self.assertEqual((pairs.get("4"), pairs.get("6")), (user, "ACK"), pairs)
                self.assertEqual({k: pairs.get(k) for k in credentials_of(user)}, credentials_of(user))

    def test_pam_looks_up_another_user(self):
        """A PAM module that calls getpwnam() for another user does not change the credentials of the answer."""
        mount_accounts(self)
        module = compile_library(self, self.tmp, "pam_tactest_getpw.so", PAM_GETPW, "-lpam")
        service = self.service("tactest-getpw", f"auth required {module} lookup=tactestc\naccount required pam_permit.so\n")
        for backend in self.backends():
            with self.subTest(os.path.basename(backend)):
                result, pairs, verdict, _ = self.answer("49 AUTH\n8 pw\n", backend, service=service)
                self.assertEqual((result, verdict), ("ACK", "=0"))
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
        module = compile_library(self, self.tmp, "pam_tactest_getpw2.so", PAM_GETPW, "-lpam")
        other = self.service("tactest-getpw2", f"auth required {module} lookup=tactesta\naccount required pam_permit.so\n")
        for user, svc, chroot, home, root in (("tactesta", service, "yes", "/", "/home/tactesta"),
                                              ("tactesta", service, "no", "/home/tactesta", "/"),
                                              ("tactestc", other, "yes", "/tactestc", "/home"),
                                              ("tactestc", other, "no", "/home/./tactestc", "/")):
            with self.subTest("pam module", user=user, chroot=chroot):
                out = self.pam_module(user, "pw", svc, options=f"chroot = {chroot}",
                                      before="\tmavis module = auth { }\n")
                i = str(ACCOUNTS[user])
                self.assertEqual((out.get("RESULT"), out.get("UID"), out.get("GID"), out.get("GIDS"), out.get("SHELL")),
                                 ("ACK", i, i, f"{i},{ACCOUNTS[user] + 100}", f"/bin/sh-{user[-1]}"), out)
                self.assertEqual((out.get("HOME"), out.get("ROOT")), (home, root), out)

    def test_pam_changes_the_user(self):
        """PAM_USER changed by a PAM module: NAK without credentials, unless the name gives the same passwd entry."""
        mount_accounts(self)
        module = compile_library(self, self.tmp, "pam_tactest_setuser.so", PAM_GETPW, "-lpam")
        touch = f"password required pam_exec.so quiet {shutil.which('touch')} {CHANGED_OK}\n"
        other = self.service("tactest-setuser",
                             f"auth required {module} setuser=tactestb\naccount required pam_permit.so\n{touch}")
        expired = self.service("tactest-setuser-expired", f"auth required {module} setuser=tactestb\n"
                               f"account required pam_debug.so acct=authtok_expired\n{touch}")
        change = self.service("tactest-setuser-change", "auth required pam_debug.so auth=success\n"
                              f"account required pam_permit.so\npassword required {module} setuser=tactestb post={CHANGED_OK}\n")
        same = self.service("tactest-setuser-same", f"auth required {module} setuser=TACTESTA\naccount required pam_permit.so\n")
        restored = self.service("tactest-setuser-restored",
                                f"auth required {module} setuser=tactestb\naccount required {module} acctuser=tactesta\n")
        change_restored = self.service("tactest-setuser-change-restored", "auth required pam_debug.so auth=success\n"
                                       f"account required {module} acctuser=tactesta\n"
                                       f"password required {module} setuser=tactestb post={CHANGED_OK}\n")
        account_other = self.service("tactest-setuser-account", f"auth required {module}\n"
                                     f"account required {module} acctuser=tactestb\n{touch}")
        account_none = self.service("tactest-setuser-account-none", f"auth required {module}\n"
                                    f"account required {module} acctuser=-\n{touch}")
        expired_same = self.service("tactest-expired-same", f"auth required {module}\n"
                                    "account required pam_debug.so acct=authtok_expired\n")
        account_after_change = self.service("tactest-setuser-account-after-change",
                                            "auth required pam_debug.so auth=success\n"
                                            f"account required {module} acctuser=tactestb acctafter={CHANGED_OK}\n"
                                            f"password required {module} post={CHANGED_OK}\n")
        change_expired = self.service("tactest-setuser-change-expired", "auth required pam_debug.so auth=success\n"
                                      "account required pam_debug.so acct=authtok_expired\n"
                                      f"password required {module} setuser=tactestb post={CHANGED_OK}\n")
        alias = self.shim(TACTEST_PW_ALIAS="TACTESTA:tactesta")
        # TACTESTA gives tactesta (uid 4201); the name tactesta itself gives uid 4299
        direct = self.shim(TACTEST_PW_ALIAS="TACTESTA:tactesta", TACTEST_PW_DIRECT_UID="tactesta")
        lowercase = self.service("tactest-setuser-lower", f"auth required {module} setuser=tactesta\naccount required pam_permit.so\n")
        for backend in self.backends():
            for name, request, service, changed in (("AUTH", "49 AUTH\n8 pw\n", other, False),
                                                    ("AUTH, account step sets it back", "49 AUTH\n8 pw\n", restored, False),
                                                    ("AUTH, account step changes it", "49 AUTH\n8 pw\n", account_other, False),
                                                    ("CHPW, account step changes it", "49 CHPW\n8 old\n50 new\n",
                                                     account_other, False),
                                                    ("AUTH, account step removes it", "49 AUTH\n8 pw\n", account_none, False),
                                                    ("CHPW, account step sets it back after the change",
                                                     "49 CHPW\n8 old\n50 new\n", change_restored, True),
                                                    ("CHPW", "49 CHPW\n8 old\n50 new\n", other, False),
                                                    ("AUTH expired", "49 AUTH\n8 pw\n42 :chpw:\n", expired, False),
                                                    ("CHPW expired", "49 CHPW\n8 old\n50 new\n", expired, False),
                                                    ("CHPW, changed in the change", "49 CHPW\n8 old\n50 new\n", change, True),
                                                    ("CHPW, account step after the change changes it",
                                                     "49 CHPW\n8 old\n50 new\n", account_after_change, True)):
                with self.subTest(os.path.basename(backend), request=name):
                    if os.path.exists(CHANGED_OK):
                        os.unlink(CHANGED_OK)
                    result, pairs, verdict, lines = self.answer(request + SEED_LINES, backend, service=service,
                                                                earlier="ACK")
                    self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "PAM user changed", "=0"))
                    self.assertNotIn("53", pairs)
                    self.assert_no_credentials(lines)
                    self.assertEqual(os.path.exists(CHANGED_OK), changed)
            # the PAM text of an expired password, without a changed name
            reference = self.answer("49 AUTH\n8 pw\n", backend, service=expired_same)[1].get("17")
            self.assertTrue(reference)
            for name, request, service, changed in (("AUTH expired, no change dialog", "49 AUTH\n8 pw\n", expired, False),
                                                    ("CHPW, still expired after a change that changes it",
                                                     "49 CHPW\n8 old\n50 new\n", change_expired, True)):
                with self.subTest(os.path.basename(backend), request=name):
                    if os.path.exists(CHANGED_OK):
                        os.unlink(CHANGED_OK)
                    result, pairs, verdict, lines = self.answer(request + SEED_LINES, backend, service=service,
                                                                earlier="ACK")
                    self.assertEqual((result, pairs.get("17"), verdict), ("NAK", reference, "=0"))      # the PAM refusal
                    self.assertNotIn("53", pairs)
                    self.assert_no_credentials(lines)
                    self.assertEqual(os.path.exists(CHANGED_OK), changed)
            with self.subTest(os.path.basename(backend), request="another name of the same entry"):
                result, pairs, verdict, _ = self.answer("49 AUTH\n8 pw\n", backend, service=same, env=alias)
                self.assertEqual((result, verdict), ("ACK", "=0"))
                self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")}, credentials_of("tactesta"))
            with self.subTest(os.path.basename(backend), request="the passwd name of the entry, another uid"):
                result, pairs, verdict, lines = self.answer("49 AUTH\n8 pw\n", backend, "TACTESTA", service=lowercase,
                                                            env=direct)
                self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "PAM user changed", "=0"))
                self.assert_no_credentials(lines)
        for name, service in (("another user", other), ("account step sets it back", restored),
                              ("account step changes it", account_other), ("account step removes it", account_none)):
            with self.subTest("pam module", request=name):
                out = self.pam_module("tactesta", "pw", service, SEED_SCRIPT)
                self.assertEqual((out.get("RESULT"), out.get("COMMENT")), ("NAK", "PAM user changed"), out)
                self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)
        with self.subTest("pam module", request="another name of the same entry"):
            out = self.pam_module("tactesta", "pw", same, env=alias, before="\tmavis module = auth { }\n")
            self.assertEqual((out.get("RESULT"), out.get("UID")), ("ACK", "4201"), out)

    def test_accepting_answer_replaces_seeded_credentials(self):
        """An accepting answer has the credentials of the passwd entry, not those of an earlier module."""
        mount_accounts(self)
        fresh = credentials_of("tactesta")
        for backend in self.backends():
            for name, request in (("AUTH", "49 AUTH\n8 pw\n"), ("INFO", "49 INFO\n")):
                with self.subTest(os.path.basename(backend), request=name):
                    result, pairs, verdict, lines = self.answer(request + SEED_LINES + "53 1\n", backend, earlier="ACK")
                    self.assertEqual((result, verdict), ("ACK", "=0"))
                    self.assertEqual({k: pairs.get(k) for k in fresh}, fresh)
                    self.assertNotIn("20", pairs)      # ROOT
                    self.assertNotIn("53", pairs)      # PASSWORD_MUSTCHANGE
                    self.assertEqual(len([line for line in lines if line.split(" ", 1)[0] in CREDENTIALS]), len(fresh))
        if os.path.exists(PAMMAVIS):
            with self.subTest("pammavis-mt v1", request="INFO"):
                result, lines = self.v1_answer("0 TACPLUS\n3 ts1\n4 tactesta\n21 s1\n49 INFO\n6 ACK\n53 1\n" + SEED_LINES)
                pairs = dict(line.split(" ", 1) for line in lines)
                self.assertEqual((result, pairs.get("6")), (0, "ACK"))
                self.assert_request_fields(pairs, "INFO")
                self.assertEqual({k: pairs.get(k) for k in fresh}, fresh)
                self.assertFalse({"20", "53"} & set(pairs), lines)
        with self.subTest("pam module"):
            out = self.pam_module("tactesta", "pw", SERVICE_OK, SEED_SCRIPT, before="\tmavis module = auth { }\n",
                                  options="chroot = no")
            self.assertEqual((out.get("RESULT"), out.get("UID"), out.get("GID"), out.get("GIDS"), out.get("HOME"),
                              out.get("SHELL"), out.get("ROOT")),
                             ("ACK", "4201", "4201", "4201,4301", "/home/tactesta", "/bin/sh-a", "/"), out)

    def test_ftp_through_external_pammavis(self):
        """FTP through the external module and pammavis: ROOT of the request goes; the script out of the manual sets
        it, and keeps the ROOT of a later module."""
        if not os.path.exists(PAMMAVIS_LEGACY):
            self.skipTest("the build has no pammavis")
        mount_accounts(self)
        anonftp = "\tmavis module = anonftp {\n\t\tuserid = 4242\n\t\tgroupid = 4242\n\t\troot = /srv\n\t\thome = /\n\t}\n"
        manual = 'script out { if ($RESULT == ACK && undef($ROOT)) set $ROOT = "/" }'
        gone = self.shim(TACTEST_PW_USER="anonymous", TACTEST_PW_MODE="gone")      # also when the host has the name
        for name, out_script, user, service, env, expected in (
                ("no script out", "", "tactesta", SERVICE_OK, None, ("ACK", "4201", None)),
                ("script out", manual, "tactesta", SERVICE_OK, None, ("ACK", "4201", "/")),
                ("script out, wrong password", manual, "tactesta", SERVICE_DENY, None, ("NAK", None, None)),
                ("script out, a later module answers", manual, "anonymous", SERVICE_OK, gone, ("ACK", "4242", "/srv"))):
            with self.subTest(name):
                out = self.mavistest(f'\tmavis module = external {{\n\t\texec = "{PAMMAVIS_LEGACY}" "pammavis" "-s" '
                                     f'"{service}"\n\t\tscript in {{ set $ROOT = "/x" }}\n\t\t{out_script}\n\t}}\n'
                                     + anonftp, user, "pw", env)
                self.assertEqual((out.get("RESULT"), out.get("UID"), out.get("ROOT")), expected, out)

    def test_auth_module_before_pam(self):
        """With the auth module before the pam module, a NAK or ERR of the pam module ends as NFD."""
        mount_accounts(self)
        module = compile_library(self, self.tmp, "pam_tactest_setuser.so", PAM_GETPW, "-lpam")
        other = self.service("tactest-setuser", f"auth required {module} setuser=tactestb\naccount required pam_permit.so\n")
        auth = "\tmavis module = auth { }\n"
        for name, service, env in (("wrong password", SERVICE_DENY, None), ("PAM user changed", other, None),
                                   ("passwd error", SERVICE_OK, self.shim(TACTEST_PW_USER="tactesta", TACTEST_PW_MODE="eio"))):
            with self.subTest(name):
                out = self.pam_module("tactesta", "pw", service, SEED_SCRIPT, env=env, before=auth)
                self.assertEqual(out.get("RESULT"), "NFD", out)
                self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)

    def test_groups_of_the_passwd_name(self):
        """GIDS has the groups of the name in the passwd entry, also when the request name differs from it."""
        mount_accounts(self)
        env = self.shim(TACTEST_PW_ALIAS="TACTESTA:tactesta")
        for backend in self.backends():
            for name, request in (("INFO", "49 INFO\n"), ("AUTH", "49 AUTH\n8 pw\n")):
                with self.subTest(os.path.basename(backend), request=name):
                    result, pairs, verdict, _ = self.answer(request, backend, "TACTESTA", env=env)
                    self.assertEqual((result, pairs.get("24"), pairs.get("4"), verdict),
                                     ("ACK", "4201,4301", "TACTESTA", "=0"))
        with self.subTest("pam module"):
            self.assertEqual(self.pam_module("TACTESTA", "pw", env=env).get("GIDS"), "4201,4301")

    def ftp_users(self):
        """An asciiftp module block for after the pam module: it answers (UID 7) when pam gives the request on."""
        users = os.path.join(self.tmp, "users")
        with open(users, "w") as u:
            u.write("tactesta:pw:7:7::/:/\n")
        return f'\tmavis module = asciiftp {{\n\t\tfile = "{users}"\n\t}}\n'

    def test_passwd_entry_changes_during_pam(self):
        """The passwd entry is gone or has another uid after PAM accepted the password: NAK, no password change."""
        mount_accounts(self)
        service, after = self.marked_service(), self.ftp_users()
        for mode in ("gone", "enoent", "uid", "name"):
            env = self.shim(TACTEST_PW_USER="tactesta", TACTEST_PW_MODE=mode, TACTEST_PW_AFTER=self.mark)
            for backend in self.backends():
                for name, request in (("AUTH", "49 AUTH\n8 pw\n"), ("CHPW", "49 CHPW\n8 old\n50 new\n")):
                    with self.subTest(os.path.basename(backend), mode=mode, request=name):
                        self.unmark()
                        result, pairs, verdict, lines = self.answer(request, backend, service=service, env=env,
                                                                    earlier="ACK")
                        self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "passwd entry changed", "=0"))
                        self.assert_no_credentials(lines)
                        self.assertTrue(os.path.exists(self.mark), "no account check")
                        self.assertFalse(os.path.exists(CHANGED_OK), "PAM changed the password")
            with self.subTest("pam module", mode=mode):
                self.unmark()
                out = self.pam_module("tactesta", "pw", service, "set $RESULT = ACK", env=env, after=after)
                self.assertEqual((out.get("RESULT"), out.get("COMMENT")), ("NAK", "passwd entry changed"), out)
                self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)
                self.assertTrue(os.path.exists(self.mark), "no account check")

    def test_answer_has_the_entry_after_pam(self):
        """Same uid and name after PAM, but another gid, home and shell: the answer has the values after PAM."""
        mount_accounts(self)
        service = self.marked_service()
        env = self.shim(TACTEST_PW_USER="tactesta", TACTEST_PW_MODE="fresh", TACTEST_PW_AFTER=self.mark)
        fresh = {"9": "4201", "10": "4299", "24": "4299,4301", "19": "/fresh", "54": "/bin/fresh"}
        for backend in self.backends():
            for name, request in (("AUTH", "49 AUTH\n8 pw\n"), ("CHPW", "49 CHPW\n8 old\n50 new\n")):
                with self.subTest(os.path.basename(backend), request=name):
                    self.unmark()
                    result, pairs, verdict, _ = self.answer(request, backend, service=service, env=env)
                    self.assertEqual((result, verdict), ("ACK", "=0"))
                    self.assertEqual({k: pairs.get(k) for k in fresh}, fresh)
        with self.subTest("pam module"):
            self.unmark()
            out = self.pam_module("tactesta", "pw", service, env=env)
            self.assertEqual((out.get("UID"), out.get("GID"), out.get("GIDS"), out.get("SHELL"), out.get("HOME"),
                              out.get("ROOT")), ("4201", "4299", "4299,4301", "/bin/fresh", "/", "/fresh"), out)

    def test_second_pam_start_fails(self):
        """CHPW: when the PAM start for the change fails, the answer is NAK with its own comment."""
        mount_accounts(self)
        env = self.shim(TACTEST_PAM_START_FAIL="2")
        for backend in self.backends():
            with self.subTest(os.path.basename(backend)):
                result, pairs, verdict, lines = self.answer("49 CHPW\n8 old\n50 new\n17 earlier\n", backend, env=env)
                self.assertEqual((result, pairs.get("17"), verdict), ("NAK", "pam_start() failed", "=0"))
                self.assert_no_credentials(lines)
                self.assertFalse(os.path.exists(CHANGED_OK), "PAM changed the password")

    def test_passwd_lookup_errors(self):
        """Before and after PAM: a passwd database error is ERR, an error of the name or of one entry NAK.

        No entry at the first lookup (ENOENT, ESRCH, EBADF and EPERM too) gives the request to the next module with the
        earlier result; after PAM, it is NAK. EINTR three times is ERR.
        """
        mount_accounts(self)
        service, after = self.marked_service(), self.ftp_users()
        lib = compile_library(self, self.tmp, "pw_shim.so", PW_SHIM, "-ldl")
        cases = [(post, mode, result, comment) for post in (False, True)
                 for mode, result, comment in (("eio", "ERR", f"getpwnam_r(): error {errno.EIO}"),
                                               ("eagain", "ERR", f"getpwnam_r(): error {errno.EAGAIN}"),
                                               ("e2big", "ERR", f"getpwnam_r(): error {errno.E2BIG}"),
                                               ("eintr", "ERR", f"getpwnam_r(): error {errno.EINTR}"),
                                               ("eoverflow", "NAK", "passwd lookup failed"),
                                               ("einval", "NAK", "passwd lookup failed"),
                                               ("enametoolong", "NAK", "passwd lookup failed"))]
        # no passwd entry: before PAM the next module decides, after PAM the entry is gone
        cases += [(post, mode, "NAK" if post else None, "passwd entry changed" if post else None)
                  for post in (False, True) for mode in ("esrch", "ebadf", "eperm")]
        cases.append((False, "enoent", None, None))
        for post, mode, result, comment in cases:
            values = dict(TACTEST_PW_USER="tactesta", TACTEST_PW_MODE=mode)
            if post:
                values["TACTEST_PW_AFTER"] = self.mark
            env = preload_env(lib, **values)
            for backend in self.backends():
                for name, request in (("INFO", "49 INFO\n"), ("AUTH", "49 AUTH\n8 pw\n")):
                    if post and name == "INFO":
                        continue      # INFO has no PAM step
                    with self.subTest(os.path.basename(backend), after_pam=post, mode=mode, request=name):
                        self.unmark()
                        got, pairs, verdict, lines = self.answer(request + SEED_LINES, backend, service=service,
                                                                 env=env, earlier="ACK")
                        self.assertEqual(os.path.exists(self.mark), post)
                        if comment is None:      # the next module decides; the earlier result stays
                            self.assertEqual((got, verdict), ("ACK", "=16"))
                            self.assertEqual({k: pairs.get(k) for k in SEED}, SEED)
                            continue
                        self.assertEqual((got, verdict), (result, "=0"))
                        self.assertEqual(pairs.get("17"), comment, pairs)
                        self.assert_no_credentials(lines)
            with self.subTest("pam module", after_pam=post, mode=mode):
                self.unmark()
                out = self.pam_module("tactesta", "pw", service, "set $RESULT = ACK " + SEED_SCRIPT, env=env,
                                      after=after)
                self.assertEqual(os.path.exists(self.mark), post)
                if comment is None:      # asciiftp answered; the earlier result stays
                    self.assertEqual((out.get("UID"), out.get("RESULT")), ("7", "ACK"), out)
                else:
                    self.assertEqual(out.get("RESULT"), result, out)
                    self.assertEqual(out.get("COMMENT"), comment, out)
                    self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)

    def test_interrupted_passwd_lookup(self):
        """getpwnam_r() gives EINTR: the PAM back-ends and the pam module call it up to three times."""
        mount_accounts(self)
        lib = compile_library(self, self.tmp, "pw_shim.so", PW_SHIM, "-ldl")
        for count, expected in ((2, "ACK"), (3, "ERR")):
            env = preload_env(lib, TACTEST_PW_USER="tactesta", TACTEST_PW_MODE=f"eintr-{count}")
            for backend in self.backends():
                for name, request in (("INFO", "49 INFO\n"), ("AUTH", "49 AUTH\n8 pw\n")):
                    with self.subTest(os.path.basename(backend), interruptions=count, request=name):
                        result, pairs, verdict, lines = self.answer(request, backend, env=env)
                        self.assertEqual((result, verdict), (expected, "=0"), pairs)
                        if expected == "ACK":
                            self.assertEqual({k: pairs.get(k) for k in credentials_of("tactesta")},
                                             credentials_of("tactesta"))
                        else:
                            self.assertEqual(pairs.get("17"), f"getpwnam_r(): error {errno.EINTR}", pairs)
                            self.assert_no_credentials(lines)
            with self.subTest("pam module", interruptions=count):
                if expected == "ACK":      # the auth module compares DBPASSWORD
                    out = self.pam_module("tactesta", "pw", env=env, before="\tmavis module = auth { }\n")
                    self.assertEqual((out.get("RESULT"), out.get("UID")), ("ACK", "4201"), out)
                else:
                    out = self.pam_module("tactesta", "pw", env=env)
                    self.assertEqual((out.get("RESULT"), out.get("COMMENT")), ("ERR", f"getpwnam_r(): error {errno.EINTR}"),
                                     out)
                    self.assertFalse(set(out) & set(CREDENTIAL_NAMES), out)

    def test_v1_refusals(self):
        """pammavis-mt with the framed (v1) protocol: the refusals of the worker thread have no credentials; a user
        without a passwd entry gets DOWN with the request unchanged."""
        if not os.path.exists(PAMMAVIS):
            self.skipTest("the build has no pammavis-mt")
        mount_accounts(self)
        marked = self.marked_service()
        module = compile_library(self, self.tmp, "pam_tactest_setuser.so", PAM_GETPW, "-lpam")
        other = self.service("tactest-setuser", f"auth required {module} setuser=tactestb\naccount required pam_permit.so\n")
        lib = compile_library(self, self.tmp, "pw_shim.so", PW_SHIM, "-ldl")
        after = dict(TACTEST_PW_USER="tactesta", TACTEST_PW_AFTER=self.mark)
        for name, service, env, result, comment in (
                ("passwd entry gone after PAM", marked, preload_env(lib, TACTEST_PW_MODE="gone", **after), "NAK",
                 "passwd entry changed"),
                ("EIO after PAM", marked, preload_env(lib, TACTEST_PW_MODE="eio", **after), "ERR",
                 f"getpwnam_r(): error {errno.EIO}"),
                ("PAM user changed", other, None, "NAK", "PAM user changed")):
            with self.subTest(name):
                self.unmark()
                header, lines = self.v1_answer("0 TACPLUS\n3 ts1\n4 tactesta\n8 pw\n21 s1\n49 AUTH\n6 ACK\n53 1\n" + SEED_LINES,
                                               env=env, service=service)
                pairs = dict(line.split(" ", 1) for line in lines)
                self.assertEqual((header, pairs.get("6"), pairs.get("17")), (0, result, comment), lines)      # MAVIS_FINAL
                self.assert_request_fields(pairs, "AUTH")
                self.assertNotIn("53", pairs)
                self.assert_no_credentials(lines)
                self.assertEqual(os.path.exists(self.mark), service == marked)
        with self.subTest("no passwd entry"):
            request = "0 TACPLUS\n4 nosuchuser\n8 pw\n21 s1\n49 AUTH\n6 ACK\n53 1\n" + SEED_LINES
            header, lines = self.v1_answer(request, env=preload_env(lib, TACTEST_PW_USER="nosuchuser",
                                                                    TACTEST_PW_MODE="gone"))
            self.assertEqual(header, 16)      # MAVIS_DOWN
            self.assertEqual(sorted(lines), sorted(request.splitlines()))

    def test_thread_start_fails(self):
        """pammavis-mt cannot start the worker thread (RLIMIT_NPROC): ERR without credentials."""
        if not os.path.exists(PAMMAVIS):
            self.skipTest("the build has no pammavis-mt")
        mount_accounts(self)

        def no_new_process():
            resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))

        probe = subprocess.run([sys.executable, "-c", "import threading; threading.Thread(target=int).start()"],
                               preexec_fn=no_new_process, capture_output=True, timeout=60, check=False)
        if probe.returncode == 0:
            self.skipTest("RLIMIT_NPROC does not stop a new thread of this user")      # for example the real root user
        header, lines = self.v1_answer("0 TACPLUS\n3 ts1\n4 tactesta\n8 pw\n21 s1\n49 AUTH\n6 ACK\n53 1\n" + SEED_LINES,
                                       preexec_fn=no_new_process)
        pairs = dict(line.split(" ", 1) for line in lines)
        self.assertEqual((header, pairs.get("6")), (0, "ERR"), lines)
        self.assert_request_fields(pairs, "AUTH")
        self.assertRegex(pairs.get("17", ""), rf"^pthread_create\(\): .*\[{errno.EAGAIN}\]$")
        self.assertNotIn("53", pairs)
        self.assert_no_credentials(lines)

    def test_large_passwd_entry(self):
        """getpwnam_r() gets a larger buffer until the entry fits; an entry above 1 MiB is NAK."""
        mount_accounts(self)
        for minbuf, expected in ((str(1 << 20), "ACK"), (str((1 << 20) + 1), "NAK")):
            env = self.shim(TACTEST_PW_MINBUF=minbuf)
            for backend in self.backends():
                with self.subTest(os.path.basename(backend), minbuf=minbuf):
                    result, pairs, verdict, lines = self.answer("49 AUTH\n8 pw\n", backend, env=env)
                    self.assertEqual((result, verdict), (expected, "=0"))
                    if expected == "ACK":
                        self.assertEqual(pairs.get("9"), "4201", pairs)
                    else:
                        self.assertEqual(pairs.get("17"), "passwd entry too large", pairs)
                        self.assert_no_credentials(lines)
            with self.subTest("pam module", minbuf=minbuf):
                out = self.pam_module("tactesta", "pw", env=env)
                if expected == "ACK":
                    self.assertEqual(out.get("UID"), "4201", out)
                else:
                    self.assertEqual((out.get("RESULT"), out.get("COMMENT")), ("NAK", "passwd entry too large"), out)

    def test_legacy_long_attribute(self):
        """pammavis gives a long attribute of a request back unchanged, and reads the next request."""
        if not os.path.exists(PAMMAVIS_LEGACY):
            self.skipTest("the build has no pammavis")
        value = "v" * 10000
        p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=60, check=False,
                           env=sanitizer_env(), input=f"4 nosuchuser\n49 OTHER\n8 pw\n32 {value}\n=\n"
                           f"4 root\n49 INFO\n=\n".encode())
        self.assertEqual(p.returncode, 255, p)
        first, second = p.stdout.decode().split("\n=16\n")
        self.assertIn(f"32 {value}", first.splitlines())
        second = second.splitlines()
        self.assertIn("9 0", second)
        self.assertEqual([line for line in second if line.split(" ", 1)[0] in ("6", "8", "32")], ["6 ACK"])
        self.assertTrue(p.stdout.decode().endswith("\n=0\n"), p)

    def test_host_records_of_the_fixture(self):
        """The account fixture keeps host records as bytes and drops tactest* records and members."""
        passwd = b"root:x:0:0:r\xe9:/root:/bin/sh\ntactesta:x:1:1::/:/bin/sh\nlast:x:2:2::/:/bin/sh"
        self.assertEqual(host_records(passwd, "passwd"), b"root:x:0:0:r\xe9:/root:/bin/sh\nlast:x:2:2::/:/bin/sh\n")
        group = b"wheel:x:10:root,tactestb,adm\ntactestc:x:3:\n"
        self.assertEqual(host_records(group, "group"), b"wheel:x:10:root,adm\n")

    def test_legacy_attribute_number_format(self):
        """pammavis stops at a line that does not start with a decimal attribute number; an empty value is valid."""
        if not os.path.exists(PAMMAVIS_LEGACY):
            self.skipTest("the build has no pammavis")
        ignored = ("number out of range", "number above the attributes")
        baseline = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=60, check=False,
                                  env=sanitizer_env(), input=b"4 root\n49 INFO\n=\n").stdout
        self.assertTrue(baseline.endswith(b"\n=0\n"), baseline)
        for name, line in (("space", " 4 root"), ("plus", "+4 root"), ("minus", "-4 root"), ("tab", "\t4 root"),
                           ("NUL byte", "4 root\0x"), ("no space after the number", "4x root"),
                           ("no space", "4"), ("empty line", ""), ("empty value", "17 "),
                           ("number out of range", "99999999999999999999 x"), ("number above the attributes", "77 x")):
            with self.subTest(name):
                p = subprocess.run([PAMMAVIS_LEGACY, "-s", SERVICE_OK], capture_output=True, timeout=60, check=False,
                                   env=sanitizer_env(), input=f"4 root\n49 INFO\n{line}\n=\n".encode())
                self.assertEqual(p.returncode, 255, p)
                if name == "empty value":
                    self.assertTrue(p.stdout.decode().endswith("=0\n"), p)
                    self.assertIn(b"17 ", p.stdout.splitlines())
                elif name in ignored:      # no attribute: the line has no effect
                    self.assertEqual(p.stdout, baseline, p)
                else:
                    self.assertEqual((p.stdout, b"Protocol violation" in p.stderr), (b"", True), p)


class PasswdLookupError(DaemonTestCase):
    """A passwd database error is a back-end error: the daemon uses its authentication fallback."""

    namespace_runner = Namespace
    SHIM = os.path.join(PAM_DIR or "/nonexistent", "pw_shim.so")      # PAM_DIR goes at the end of the module

    CONFIG = f"""
	mavis module = external-mt {{
		exec = "{PAMMAVIS}" "pammavis-mt" "-s" "{SERVICE_OK}"
		setenv LD_PRELOAD = "{SHIM}"
		setenv ASAN_OPTIONS = "verify_asan_link_order=0"
		setenv TACTEST_PW_USER = root
		setenv TACTEST_PW_MODE = eio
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

    @classmethod
    def setUpClass(cls):
        if os.environ.get(PAMNS):
            compile_library(unittest.TestCase(), PAM_DIR, "pw_shim.so", PW_SHIM, "-ldl")
        super().setUpClass()

    def test_pap_with_fallback(self):
        with self.daemon.connect() as c:
            self.assertEqual(c.pap("root", "pw").status_name, "FAIL")
        with self.daemon.connect() as c:
            self.assertEqual(c.pap("rescue", "rescuepw").status_name, "PASS")


def load_tests(loader, tests, pattern):
    """The PAM tests only in the namespace; outside it, the test that runs the selected ones there."""
    classes = [ExpiredPassword, LockedAccount, GroupListIncomplete, LegacyRequests, Credentials, PasswdLookupError]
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
