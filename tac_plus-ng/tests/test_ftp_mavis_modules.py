"""MAVIS modules and scripts for FTP requests (ftpd, mavisd): mavistest gives the requests to the modules."""

import os
import re
import shutil
import subprocess
import unittest

from tactest import DaemonTestCase
from tactest.daemon import prefix, sanitizer_env

PERL = shutil.which("perl") or "/usr/bin/perl"
SALT = "$6$tactest$"


def sha512(password):
    return subprocess.run([PERL, "-e", "print crypt($ARGV[0], $ARGV[1])", password, SALT], stdout=subprocess.PIPE,
                          check=True).stdout.decode()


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
        return [dict(re.match(r"(\S+)\s+(.*)$", line).groups() for line in b.splitlines()) for b in blocks]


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


@unittest.skipUnless(sha512("x").startswith(SALT), "the crypt() of the C library has no SHA-512")
class FtpPasswdScript(MavisTestCase):
    """mavis_ftp_passwd.pl: a password field that is empty, short or locked never matches."""

    def test_password_field(self):
        lib = os.path.dirname(self.scratch_file("PasswdFixture.pm", PASSWD_FIXTURE))
        alice = sha512("alicepw")
        fields = {"alice": alice, "empty": "", "short": "ab", "bang": "!" + alice, "asterisk": "*"}
        passwd = self.scratch_file("passwd", "".join(f"{u}:{f}:4242:4242:{u}:/home/{u}:/bin/sh\n"
                                                     for u, f in fields.items()))
        script = os.path.join(prefix(), "lib", "mavis", "mavis_ftp_passwd.pl")
        logins = (("alice", "alicepw", True), ("alice", "wrong", False), ("empty", "", False),
                  ("empty", "wrong", False), ("short", "wrong", False), ("bang", "alicepw", False),
                  ("asterisk", "wrong", False))
        for crypt, extra in (("C library", ""), ("NULL for an unknown setting", '\t\tsetenv NULL_CRYPT = "1"\n')):
            modules = (f'\tmavis module = external {{\n\t\tsetenv PASSWD_FILE = "{passwd}"\n{extra}'
                       f'\t\texec = "{PERL}" "perl" "-I{lib}" "-MPasswdFixture" "{script}"\n\t}}\n')
            for user, password, ok in logins:
                with self.subTest(crypt=crypt, user=user, password=password):
                    (answer,) = self.answers(modules, user, password)
                    if ok:
                        self.assertEqual(answer.get("DBPASSWORD"), password, answer)
                        self.assertEqual(answer.get("UID"), "4242", answer)
                    else:
                        self.assertEqual(answer.get("RESULT"), "NAK", answer)     # AV_V_RESULT_FAIL
                        self.assertNotIn("DBPASSWORD", answer)


if __name__ == "__main__":
    unittest.main()
