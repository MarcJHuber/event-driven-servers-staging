"""MAVIS modules and scripts for FTP requests (ftpd, mavisd): mavistest gives the requests to the modules."""

import os
import pwd
import re
import shutil
import subprocess
import unittest

from tactest import GROUP_DB, LINUX, DaemonTestCase, run_in_namespace, run_with_group_db, sample, system_user
from tactest.crypto import crypt
from tactest.daemon import TOP, prefix, sanitizer_env

PERL = shutil.which("perl") or "/usr/bin/perl"


def password_hash(password):
    """A crypt(3) hash that the local crypt(3) checks: SHA-512, else bcrypt (OpenBSD)."""
    return crypt(password, "$6$tactest$", "$2b$08$" + "." * 22)


class MavisTestCase(DaemonTestCase):
    CONFIG = None

    def answers(self, modules, user="alice", password="alicepw", loops=1, env=None):
        """The answers of the modules to loops FTP requests of user: a dict of the attributes for each answer."""
        cfg = self.scratch_file("mavistest.cfg", f"id = test {{\n{modules}}}\n")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), "-l", str(loops), cfg, "test", "FTP", user,
                            password], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                           env={**sanitizer_env(), **(env or {})}, check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        blocks = re.findall(r"^Output attribute-value-pairs:\n(.*?)(?:\n\n|\Z)", stderr, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(blocks), loops, stderr)
        return [attributes(b) for b in blocks]


def attributes(block):
    """The attributes of an av_dump() block: a line that does not start with a name goes on the value before it."""
    out = {}
    for line in block.split("\n"):
        m = re.match(r"([A-Z][A-Z0-9_]*) +(.*)$", line)
        if m:
            name, out[m[1]] = m[1], m[2]
        else:
            out[name] += "\n" + line
    return out


# Gives getpwnam() the users of the passwd file of the test. With NULL_CRYPT set, crypt() returns undef for a
# setting that does not start with "$", as crypt(3) of OpenBSD returns NULL for a setting that it does not know.
PASSWD_FIXTURE = r"""package PasswdFixture;
BEGIN {
	*CORE::GLOBAL::getpwnam = sub ($) {
		local $/ = "\n";	# the script reads requests with another separator
		open(my $f, '<', $ENV{PASSWD_FILE}) or die "$ENV{PASSWD_FILE}: $!";
		while (<$f>) {
			chomp;
			my @e = split(/:/, $_, -1);
			# name, passwd, uid, gid, gcos, dir, shell; getpwnam() gives quota and comment before gcos
			return wantarray ? (@e[0 .. 3], "", "", @e[4 .. 6]) : $e[2] if $e[0] eq $_[0];
		}
		return;
	};
	*CORE::GLOBAL::crypt = sub ($$) {
		return undef if $ENV{NULL_CRYPT} && $_[1] !~ /^\$/;
		return CORE::crypt($_[0], $_[1]);
	};
}
1;
"""


class FtpPasswdScript(MavisTestCase):
    """mavis_ftp_passwd.pl: a password field that is empty, short or locked never matches."""

    def test_password_field(self):
        lib = os.path.dirname(self.scratch_file("PasswdFixture.pm", PASSWD_FIXTURE))
        alice = password_hash("alicepw")
        fields = {"alice": alice, "empty": "", "short": "ab", "bang": "!" + alice, "asterisk": "*"}
        passwd = self.scratch_file("passwd", "".join(f"{u}:{f}:4242:4242:{u}:/home/{u}:/bin/sh\n"
                                                     for u, f in fields.items()))
        script = os.path.join(prefix(), "lib", "mavis", "mavis_ftp_passwd.pl")
        logins = (("alice", "alicepw", True), ("alice", "wrong", False), ("empty", "", False),
                  ("empty", "wrong", False), ("short", "wrong", False), ("bang", "alicepw", False),
                  ("asterisk", "wrong", False))
        for crypt_name, extra in (("C library", ""), ("NULL for an unknown setting", '\t\tsetenv NULL_CRYPT = "1"\n')):
            modules = (f'\tmavis module = external {{\n\t\tsetenv PASSWD_FILE = "{passwd}"\n{extra}'
                       f'\t\texec = "{PERL}" "perl" "-I{lib}" "-MPasswdFixture" "{script}"\n\t}}\n')
            for user, password, ok in logins:
                with self.subTest(crypt=crypt_name, user=user, password=password):
                    (answer,) = self.answers(modules, user, password)
                    if ok:
                        self.assertEqual(answer.get("DBPASSWORD"), password, answer)
                        self.assertEqual(answer.get("UID"), "4242", answer)
                    else:
                        self.assertEqual(answer.get("RESULT"), "NAK", answer)     # AV_V_RESULT_FAIL
                        self.assertNotIn("DBPASSWORD", answer)


# LD_PRELOAD: crypt() returns NULL for a setting that does not start with "$", as crypt(3) of OpenBSD does for a
# setting that it does not know (an empty or locked password field)
NULL_CRYPT = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

char *crypt(const char *key, const char *setting)
{
    static char *(*next)(const char *, const char *);
    if (setting[0] != '$') {
	close(open(getenv("NULL_CRYPT_MARK"), O_CREAT | O_WRONLY, 0600));	// the test checks that it got here
	return NULL;
    }
    if (!next)
	next = (char *(*)(const char *, const char *)) dlsym(RTLD_NEXT, "crypt");
    return next(key, setting);
}
"""


class CryptNull(MavisTestCase):
    """system and userdb: a NULL result of crypt() is no match, and the module goes on."""

    def null_crypt_env(self):
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.skipTest("no C compiler for the LD_PRELOAD library")
        src = self.scratch_file("null_crypt.c", NULL_CRYPT)
        lib = os.path.join(os.path.dirname(src), "null_crypt.so")
        # dlsym() is in libc on OpenBSD and glibc 2.34 and later, else in libdl
        for libs in ([], ["-ldl"]):
            p = subprocess.run([cc, "-shared", "-fPIC", "-Wl,--no-undefined", "-o", lib, src, *libs], timeout=120,
                               stdin=subprocess.DEVNULL, capture_output=True, check=False)
            if not p.returncode:
                break
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        # a gcc build: the library comes before libasan
        return {"LD_PRELOAD": lib, "NULL_CRYPT_MARK": os.path.join(os.path.dirname(src), "null_crypt.called"),
                "ASAN_OPTIONS": ":".join(filter(None, (sanitizer_env().get("ASAN_OPTIONS"), "verify_asan_link_order=0")))}

    def check(self, modules, logins):
        """logins: (user, password, ok); each user but alice has a field without "$", so crypt() gives NULL."""
        null_env = self.null_crypt_env()
        mark = null_env["NULL_CRYPT_MARK"]
        for crypt_name, env in (("C library", None), ("NULL for an unknown setting", null_env)):
            for user, password, ok in logins:
                with self.subTest(crypt=crypt_name, user=user, password=password):
                    if os.path.exists(mark):
                        os.unlink(mark)
                    (answer,) = self.answers(modules, user, password, env=env)
                    if ok:
                        self.assertEqual(answer.get("DBPASSWORD"), password, answer)
                    else:
                        self.assertNotIn("DBPASSWORD", answer)
                    if env:
                        self.assertEqual(os.path.exists(mark), user != "alice", "the NULL result of crypt()")

    def test_system_passwd_file(self):
        alice = password_hash("alicepw")
        passwd = self.scratch_file("passwd", f"alice:{alice}:4242:4242::/:/bin/sh\nempty::4243:4243::/:/bin/sh\n"
                                             "locked:*:4244:4244::/:/bin/sh\n")
        self.check(f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n\t}}\n',
                   (("alice", "alicepw", True), ("alice", "wrong", False), ("empty", "x", False),
                    ("locked", "x", False)))

    def test_userdb_crypt(self):
        alice = password_hash("alicepw")
        self.check(f'\tmavis module = userdb {{\n\t\tuser = alice {{ password = crypt "{alice}" }}\n'
                   '\t\tuser = locked { password = crypt "*" }\n\t}\n',
                   (("alice", "alicepw", True), ("alice", "wrong", False), ("locked", "x", False)))


# set in the namespace where /etc/shadow is the file of SystemShadow
SHADOW_USER = "TACTEST_SHADOW_USER"


@unittest.skipUnless(LINUX and shutil.which("unshare"), "a user and mount namespace (Linux, unshare)")
class SystemShadow(MavisTestCase):
    """system without "passwd file" checks the password in the shadow password file."""

    def test_shadow(self):
        if not os.path.exists("/etc/shadow"):
            self.skipTest("no /etc/shadow to mount on")
        user = system_user()
        if not user:     # a name with "@" is a user and a virtual host for mavistest
            self.skipTest("the user that runs the tests has no passwd entry or an unusual name")
        shadow = self.scratch_file("shadow", f"{user}:{password_hash('alicepw')}:19000:0:99999:7:::\n")
        run_in_namespace(self, "test_ftp_mavis_modules.SystemShadowInNamespace", {SHADOW_USER: user},
                         (shadow, "/etc/shadow"))


@unittest.skipUnless(os.environ.get(SHADOW_USER), "runs in the namespace of SystemShadow")
class SystemShadowInNamespace(MavisTestCase):
    def test_login(self):
        user = os.environ[SHADOW_USER]
        modules = "\tmavis module = system { }\n"
        (answer,) = self.answers(modules, user, "alicepw")
        self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)
        self.assertEqual(answer.get("UID"), str(pwd.getpwnam(user).pw_uid), answer)
        (answer,) = self.answers(modules, user, "wrong")
        self.assertNotIn("DBPASSWORD", answer)
        self.assertEqual(answer.get("COMMENT"), "password mismatch", answer)


# more than the 100 entries that groups_getlist() gives getgrouplist() first, and a gid above 2^31
MANY_GIDS = (*range(5000, 5150), 4294967294)


@unittest.skipUnless(LINUX and shutil.which("unshare"), "a user and mount namespace (Linux, unshare)")
class ManyGroups(MavisTestCase):
    """system gives each supplementary group of a user in more than 100 groups, and no other value.

    A gid above 2^31 is unsigned in GIDS.
    """

    def test_more_than_100_groups(self):
        run_with_group_db(self, "".join(f"tactestmany{g}:x:{g}:tactestmany\n" for g in MANY_GIDS),
                          "test_ftp_mavis_modules.ManyGroupsInNamespace")


@unittest.skipUnless(os.environ.get(GROUP_DB), "runs in the namespace of ManyGroups")
class ManyGroupsInNamespace(MavisTestCase):
    def test_gids(self):
        passwd = self.scratch_file("passwd", f"tactestmany:{password_hash('pw')}:4242:4242::/:/bin/sh\n")
        (answer,) = self.answers(f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n\t}}\n',
                                 "tactestmany", "pw")
        self.assertEqual(answer.get("DBPASSWORD"), "pw", answer)
        self.assertEqual(answer.get("GIDS"), ",".join(map(str, (4242, *MANY_GIDS))), answer)


# the GIDS value of system has 1024 bytes: 200 entries of 7 bytes do not fit; with the primary gid 4242, FIT_GIDS
# give 1023 bytes, which fit with the NUL, and OVER_GIDS give 1024 bytes, which do not
LONG_GIDS = range(100000, 100200)
FIT_GIDS = (*range(10000, 10164), *range(9000, 9007))
OVER_GIDS = range(20000, 20170)


@unittest.skipUnless(LINUX and shutil.which("unshare"), "a user and mount namespace (Linux, unshare)")
class GroupListIncomplete(MavisTestCase):
    """system answers FAIL, and no GIDS, for a user whose group list does not fit, also after a password mismatch.

    A list that fits with no byte to spare is complete.
    """

    def test_group_list_does_not_fit(self):
        run_with_group_db(self, "".join(f"tactest{user}{g}:x:{g}:tactest{user}\n" for user, gids in
                                        (("long", LONG_GIDS), ("fit", FIT_GIDS), ("over", OVER_GIDS)) for g in gids),
                          "test_ftp_mavis_modules.GroupListIncompleteInNamespace")


@unittest.skipUnless(os.environ.get(GROUP_DB), "runs in the namespace of GroupListIncomplete")
class GroupListIncompleteInNamespace(MavisTestCase):
    def test_answer(self):
        passwd = self.scratch_file("passwd", f"tactestlong:{password_hash('pw')}:4242:4242::/:/bin/sh\n")
        # the asciiftp module after system would set GIDS if system did not end the request; the GIDS of the
        # request does not stay in the answer
        users = self.scratch_file("users", "tactestlong:pw:4242:4242::/:/\n")
        modules = (f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n'
                   '\t\tscript in { set $GIDS = "99" }\n\t}\n'
                   f'\tmavis module = asciiftp {{\n\t\tfile = "{users}"\n\t}}\n')
        for password in ("pw", "wrong"):
            with self.subTest(password=password):
                (answer,) = self.answers(modules, "tactestlong", password)
                self.assertEqual((answer.get("RESULT"), answer.get("COMMENT")), ("NAK", "group list incomplete"),
                                 answer)
                self.assertNotIn("GIDS", answer)
        # a GIDS value of 1023 bytes is complete; one of 1024 bytes does not fit
        expected = ",".join(map(str, (4242, *FIT_GIDS)))
        self.assertEqual(len(expected), 1023)
        self.assertEqual(len(",".join(map(str, (4242, *OVER_GIDS)))), 1024)
        for user in ("tactestfit", "tactestover"):
            with self.subTest(user=user):
                passwd = self.scratch_file("passwd", f"{user}:{password_hash('pw')}:4242:4242::/:/bin/sh\n")
                modules = f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n\t}}\n'
                (answer,) = self.answers(modules, user, "pw")
                if user == "tactestfit":
                    self.assertEqual((answer.get("DBPASSWORD"), answer.get("GIDS")), ("pw", expected), answer)
                else:
                    self.assertEqual((answer.get("RESULT"), answer.get("COMMENT")), ("NAK", "group list incomplete"),
                                     answer)


class LongLines(MavisTestCase):
    """system and asciiftp skip a line that does not fit into the read buffer, and read the lines after it."""

    LONG = "#" + "x" * 20000 + "\n"

    def system(self, files="", checks=""):
        alice = password_hash("alicepw")
        passwd = self.scratch_file("passwd", f"{self.LONG}alice:{alice}:4242:4242::/:/bin/sh\n")
        return f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n{files}{checks}\t}}\n'

    def test_passwd_file(self):
        (answer,) = self.answers(self.system())
        self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)

    def test_ftpusers(self):
        """A user after a long line of the ftpusers file is refused."""
        ftpusers = self.scratch_file("ftpusers", f"{self.LONG}alice\n")
        (answer,) = self.answers(self.system(f'\t\tftpusers file = "{ftpusers}"\n', "\t\tcheck ftpusers = yes\n"))
        self.assertEqual(answer.get("RESULT"), "NAK", answer)     # AV_V_RESULT_FAIL
        self.assertEqual(answer.get("COMMENT"), "user found in ftpusers file", answer)
        (answer,) = self.answers(self.system(f'\t\tftpusers file = "{ftpusers}"\n', "\t\tcheck ftpusers = yes\n"),
                                 "bob", "bobpw")
        self.assertNotEqual(answer.get("COMMENT"), "user found in ftpusers file", answer)

    def test_shells(self):
        shells = self.scratch_file("shells", f"{self.LONG}/bin/sh\n")
        (answer,) = self.answers(self.system(f'\t\tshells file = "{shells}"\n', "\t\tcheck shells = yes\n"))
        self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)
        self.assertNotEqual(answer.get("RESULT"), "NAK", answer)

    def test_sslusers(self):
        sslusers = self.scratch_file("ssl.users", f"{self.LONG}alice:/CN=alice\n")
        (answer,) = self.answers(self.system(f'\t\tsslusers file = "{sslusers}"\n', "\t\tcheck sslusers = yes\n"))
        self.assertEqual(answer.get("DBCERTSUBJ"), "/CN=alice", answer)

    def test_long_line_at_the_end_of_a_read(self):
        """The long line ends in a later read; the line after it is read, and no part of it is a record."""
        alice = password_hash("alicepw")
        bob = password_hash("bobpw")
        for size in (16300, 16382, 16383, 16384, 16385, 40000):
            with self.subTest(size=size):
                passwd = self.scratch_file("passwd", "#" + "x" * size + f"bob:{bob}:4243:4243::/:/bin/sh\n"
                                                     f"alice:{alice}:4242:4242::/:/bin/sh\n")
                modules = f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n\t}}\n'
                (answer,) = self.answers(modules)
                self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)
                (answer,) = self.answers(modules, "bob", "bobpw")
                self.assertNotIn("DBPASSWORD", answer)

    def test_nul_byte(self):
        """A line with a NUL byte is skipped: its part before the NUL does not match, and the next line is read."""
        for text, found in (("/bin/sh\0-old\n", False), ("/bin/sh\0-old\n/bin/sh\n", True)):
            with self.subTest(text=text):
                shells = self.scratch_file("shells", text)
                (answer,) = self.answers(self.system(f'\t\tshells file = "{shells}"\n', "\t\tcheck shells = yes\n"))
                if found:
                    self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)
                    self.assertNotEqual(answer.get("RESULT"), "NAK", answer)
                else:
                    self.assertEqual(answer.get("RESULT"), "NAK", answer)     # AV_V_RESULT_FAIL

    def test_asciiftp(self):
        users = self.scratch_file("users", f"{self.LONG}alice:alicepw:4242:4242::/:/\n")
        (answer,) = self.answers(f'\tmavis module = asciiftp {{\n\t\tfile = "{users}"\n\t}}\n')
        self.assertEqual(answer.get("DBPASSWORD"), "alicepw", answer)
        self.assertEqual(answer.get("UID"), "4242", answer)


class CertSubjectsFromCache(MavisTestCase):
    """auth finds each subject of a DBCERTSUBJ with more than one subject, also in an answer from the cache."""

    def test_second_subject(self):
        self.check_subjects("alice:/CN=first\nbob,alice:/CN=second\n")

    def test_crlf_line_ends(self):
        self.check_subjects("alice:/CN=first\r\nbob,alice:/CN=second\r\n")

    def check_subjects(self, lines):
        alice = password_hash("alicepw")
        passwd = self.scratch_file("passwd", f"alice:{alice}:4242:4242::/:/bin/sh\n")
        sslusers = self.scratch_file("ssl.users", lines)
        for subject in ("/CN=first", "/CN=second"):
            with self.subTest(subject=subject):
                modules = (f'\tmavis module = auth {{\n\t\tauthmode = cert required\n'
                           f'\t\tscript in {{ set $CERTSUBJ = "{subject}" }}\n\t}}\n'
                           "\tmavis module = cache { expire = 60 }\n"
                           f'\tmavis module = system {{\n\t\tpasswd file = "{passwd}"\n'
                           f'\t\tsslusers file = "{sslusers}"\n\t\tcheck sslusers = yes\n\t}}\n')
                first, second = self.answers(modules, loops=2)
                self.assertEqual(first.get("RESULT"), "ACK", first)
                self.assertEqual(first.get("DBCERTSUBJ"), "/CN=first\n/CN=second", first)
                self.assertEqual(second.get("COMMENT"), "cached", second)
                self.assertEqual(second.get("RESULT"), "ACK", second)


class CertSubjectsWithCr(MavisTestCase):
    """auth also splits a DBCERTSUBJ at CR, the separator of earlier versions, in a direct and in a cached answer."""

    def test_userdb(self):
        for subject in ("/CN=first", "/CN=second"):
            with self.subTest(subject=subject):
                modules = (f'\tmavis module = auth {{\n\t\tauthmode = cert required\n'
                           f'\t\tscript in {{ set $CERTSUBJ = "{subject}" }}\n\t}}\n'
                           "\tmavis module = cache { expire = 60 }\n"
                           "\tmavis module = userdb {\n\t\tuser = alice {\n\t\t\tpassword = clear alicepw\n"
                           '\t\t\tset DBCERTSUBJ = "/CN=first\\r/CN=second"\n\t\t}\n\t}\n')
                first, second = self.answers(modules, loops=2)
                self.assertEqual(first.get("RESULT"), "ACK", first)
                self.assertEqual(second.get("COMMENT"), "cached", second)
                self.assertEqual(second.get("RESULT"), "ACK", second)


class CacheKeepsNoFailure(MavisTestCase):
    """cache: only an answer with DBPASSWORD and no result is kept, so a later request gets the same answer."""

    @staticmethod
    def modules(result=None):
        script = f"\t\tscript out {{ set $RESULT = {result} }}\n" if result else ""
        return ("\tmavis module = auth { }\n\tmavis module = cache { expire = 60 }\n"
                f"\tmavis module = userdb {{\n\t\tuser = alice {{ password = clear alicepw }}\n{script}\t}}\n")

    def test_error(self):
        first, second = self.answers(self.modules("ERR"), loops=2)
        self.assertNotEqual(first.get("RESULT"), "ACK", first)
        self.assertEqual(second.get("RESULT"), first.get("RESULT"), second)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)

    def test_failure(self):
        first, second = self.answers(self.modules("NAK"), loops=2)     # NAK: AV_V_RESULT_FAIL
        self.assertNotEqual(first.get("RESULT"), "ACK", first)
        self.assertEqual(second.get("RESULT"), first.get("RESULT"), second)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)

    def test_acknowledgement(self):
        """An answer with ACK and DBPASSWORD is not kept: the cache would give it back without the ACK."""
        first, second = self.answers(self.modules("ACK"), loops=2)
        self.assertEqual(first.get("RESULT"), "NFD", first)     # auth: an answer with a result is not its to decide
        self.assertEqual(second.get("RESULT"), "NFD", second)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)

    def test_no_result_and_no_dbpassword(self):
        modules = self.modules().replace("password = clear alicepw }\n",
                                         "password = clear alicepw }\n\t\tscript out { unset $DBPASSWORD }\n")
        self.assertIn("unset", modules)
        first, second = self.answers(modules, loops=2)
        self.assertNotIn("DBPASSWORD", first)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)

    def test_answer_without_dbpassword(self):
        """anonftp answers ACK without DBPASSWORD; the cache cannot give it back, so it does not keep it."""
        modules = ("\tmavis module = cache { expire = 60 }\n\tmavis module = anonftp {\n"
                   "\t\tuserid = 4242\n\t\tgroupid = 4242\n\t\troot = /\n\t\thome = /\n\t}\n")
        first, second = self.answers(modules, "ftp", "guest@", loops=2)
        self.assertEqual(first.get("RESULT"), "ACK", first)
        self.assertEqual(second.get("RESULT"), "ACK", second)

    def test_success_is_cached(self):
        first, second = self.answers(self.modules(), loops=2)
        self.assertEqual(first.get("RESULT"), "ACK", first)
        self.assertEqual(second.get("RESULT"), "ACK", second)
        self.assertEqual(second.get("COMMENT"), "cached", second)

    def test_not_found(self):
        first, second = self.answers(self.modules("NFD"), loops=2)
        self.assertEqual(first.get("RESULT"), "NFD", first)
        self.assertEqual(first.get("DBPASSWORD"), "alicepw", first)
        self.assertEqual(second.get("RESULT"), "NFD", second)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)

    def test_cache_above_auth(self):
        """Each answer of the auth module has a result, so the cache module above it keeps none."""
        modules = self.modules().replace("\tmavis module = auth { }\n\tmavis module = cache { expire = 60 }\n",
                                         "\tmavis module = cache { expire = 60 }\n\tmavis module = auth { }\n")
        self.assertTrue(modules.startswith("\tmavis module = cache"), modules)
        for password, result in (("wrong", "NAK"), ("alicepw", "ACK")):
            with self.subTest(password=password):
                first, second = self.answers(modules, password=password, loops=2)
                self.assertEqual(first.get("RESULT"), result, first)
                self.assertEqual(second.get("RESULT"), result, second)
                self.assertNotEqual(second.get("COMMENT"), "cached", second)


class CacheAndLimitDirectives(MavisTestCase):
    """The directives of the cache and limit modules as the manual gives them."""

    def parse_only(self, modules):
        """Exit code and stderr of "mavistest -P" for the modules."""
        cfg = self.scratch_file("parse.cfg", f"id = test {{\n{modules}}}\n")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), "-P", cfg, "test", "FTP", "alice", "alicepw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        return p.returncode, p.stderr.decode(errors="replace")

    def test_expire_type(self):
        """FTP is the only type: the example of the manual keeps nothing, "expire TACPLUS = 60" is an error."""
        modules = CacheKeepsNoFailure.modules()
        example = sample.manual_screen("mavis", "Don't cache FTP requests")
        self.assertIn("\nexpire FTP = 0", example)
        _, second = self.answers(modules.replace("expire = 60", "\n" + example), loops=2)
        self.assertEqual(second.get("RESULT"), "ACK", second)
        self.assertNotEqual(second.get("COMMENT"), "cached", second)
        code, stderr = self.parse_only(modules.replace("expire = 60", "expire TACPLUS = 60"))
        self.assertEqual(code, 78, stderr)     # EX_CONFIG
        self.assertIn("but got 'TACPLUS'", stderr)

    def test_purge_period(self):
        """The garbage collection directive of the manual section of each module."""
        with open(os.path.join(TOP, "mavis", "doc", "manual.xml")) as f:
            manual = f.read()
        for module in ("cache", "limit"):
            with self.subTest(module=module):
                section = manual.split(f"<title>The <emphasis>{module}</emphasis> module</title>", 1)[1]
                section = section.split("<title>The <emphasis>", 1)[0]
                directive = re.findall(r"<literal>(purge[^<]*=)</literal>", section)
                self.assertEqual(len(directive), 1, directive)
                self.assertEqual(self.parse_only(f"\tmavis module = {module} {{ {directive[0]} 60 }}\n"), (0, ""))


if __name__ == "__main__":
    unittest.main()
