"""mavis_tacplus_passwd.pl and mavis_tacplus_opie.pl: a password field that is empty, short or locked never matches.

The scripts run with the external module. A Perl module, loaded with -M
before the script compiles, gives getpwnam() the users of a passwd file of
the test. With NULL_CRYPT set, its crypt() returns undef for a setting
that does not start with "$", as crypt(3) of OpenBSD returns NULL for a
setting that it does not know. An Authen::OPIE module of the test accepts
no one-time password.
"""

import os
import shutil
import subprocess
import unittest

from tactest import DaemonTestCase, prefix

PERL = shutil.which("perl") or "/usr/bin/perl"
PASSWD = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_passwd.pl")
OPIE = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_opie.pl")
SALT = "$6$tactest$"
# a gid without a group: the scripts give no TACMEMBER
GID = 4242424

FIXTURE = r"""package PasswdFixture;
BEGIN {
	*CORE::GLOBAL::getpwnam = sub ($) {
		local $/ = "\n";	# the scripts read requests with another separator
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

FAKE_OPIE = r"""package Authen::OPIE;
use Exporter 'import';
our @EXPORT_OK = qw(opie_challenge opie_verify);
sub opie_challenge { return "otp-md5 99 tactest" }
sub opie_verify { return 1 }
1;
"""

POLICY = """
	mavis module = external {
		setenv PASSWD_FILE = "%(passwd)s"
%(extra)s		exec = "%(perl)s" "perl" "-I%(lib)s" "-MPasswdFixture" "%(script)s"
	}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset { rule { script { permit } } }
"""


def sha512(password):
    return subprocess.run([PERL, "-e", "print crypt($ARGV[0], $ARGV[1])", password, SALT], stdout=subprocess.PIPE,
                          check=True).stdout.decode()


@unittest.skipUnless(sha512("x").startswith(SALT), "the crypt() of the C library has no SHA-512")
class PasswordField(DaemonTestCase):
    CONFIG = None

    def users(self):
        """The lines of the passwd file; the password of alice is alicepw."""
        alice = sha512("alicepw")
        fields = {"alice": alice, "empty": "", "short": "ab", "bang": "!" + alice, "asterisk": "*"}
        return "".join(f"{user}:{field}:{GID}:{GID}:{user}:/:/bin/sh\n" for user, field in fields.items())

    def check(self, script):
        lib = os.path.dirname(self.scratch_file("PasswdFixture.pm", FIXTURE))
        os.makedirs(os.path.join(lib, "Authen"), exist_ok=True)
        self.scratch_file(os.path.join("Authen", "OPIE.pm"), FAKE_OPIE)
        passwd = self.scratch_file("passwd", self.users())
        logins = (("alice", "alicepw", "PASS"), ("alice", "wrong", "FAIL"), ("empty", "", "FAIL"),
                  ("empty", "wrong", "FAIL"), ("short", "wrong", "FAIL"), ("bang", "alicepw", "FAIL"),
                  ("asterisk", "wrong", "FAIL"))
        for crypt, extra in (("C library", ""), ("NULL for an unknown setting", '\t\tsetenv NULL_CRYPT = "1"\n')):
            d = self.start_daemon(POLICY % dict(passwd=passwd, extra=extra, perl=PERL, lib=lib, script=script))
            for user, password, status in logins:
                with self.subTest(crypt=crypt, user=user, password=password), d.connect() as c:
                    self.assertEqual(c.pap(user, password).status_name, status)

    def test_passwd(self):
        self.check(PASSWD)

    def test_opie(self):
        self.check(OPIE)


if __name__ == "__main__":
    unittest.main()
