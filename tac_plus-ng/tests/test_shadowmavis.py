"""mavis_tacplus_shadow.pl: the back-end for an /etc/shadow-like file, with the external module.

The tests run the installed script with a crypt() that has neither MD5
nor bcrypt, and without Crypt::Passwd::XS, as on a C library that
supports neither (with bcrypt, as on OpenBSD, the script writes bcrypt). The script then uses MKPASSWD for new hashes. The mkpasswd of
the tests makes SHA-512 hashes with a fixed salt.
"""

import os
import shutil
import subprocess
import time
import unittest

from tactest import DaemonTestCase, prefix

SCRIPT = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_shadow.pl")
PERL = shutil.which("perl") or "/usr/bin/perl"
SALT = "$6$tactest$"

# loaded with -M before the script compiles
NO_MD5 = r"""package NoMd5;
BEGIN {
	*CORE::GLOBAL::crypt = sub ($$) { $_[1] =~ /^\$(1|2[aby])\$/ ? '*0' : CORE::crypt($_[0], $_[1]) };
	unshift @INC, sub { die "no Crypt::Passwd::XS\n" if $_[1] eq 'Crypt/Passwd/XS.pm'; return };
}
1;
"""

MKPASSWD = """#!%s
# mkpasswd --stdin
chomp(my $p = <STDIN>);
print crypt($p, q(%s)), "\\n";
"""
BCRYPT_SALT = "$2b$04$tactesttactesttactestu"

POLICY = """
	mavis module = external {
		setenv SHADOWFILE = "%(shadow)s"
		setenv CI = "true"
%(extra)s		exec = "%(perl)s" "perl" "-I%(lib)s" "-M%(crypt_module)s" "%(script)s"
	}
	user backend = mavis
	login backend = mavis chpass
	pap backend = mavis
	ruleset { rule { script { permit } } }
"""


def sha512(password, salt=SALT):
    return subprocess.run([PERL, "-e", "print crypt($ARGV[0], $ARGV[1])", password, salt], stdout=subprocess.PIPE,
                          check=True).stdout.decode()


@unittest.skipUnless(sha512("x").startswith(SALT), "the crypt() of the C library has no SHA-512")
class NoMd5Crypt(DaemonTestCase):
    CONFIG = None

    def setUp(self):
        super().setUp()
        self.lib = os.path.dirname(self.scratch_file("NoMd5.pm", NO_MD5))
        self.mkpasswd = self.scratch_file("mkpasswd", MKPASSWD % (PERL, SALT))
        os.chmod(self.mkpasswd, 0o755)

    def run_script(self, **env):
        """Start the script without requests; returns its standard error."""
        env = dict({k: v for k, v in os.environ.items() if k != "MKPASSWD"}, **env)
        return subprocess.run([PERL, "-I" + self.lib, "-MNoMd5", SCRIPT], stdin=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, env=env, timeout=30, check=True).stderr.decode()

    def test_warning_without_mkpasswd(self):
        warning = "Please install the mkpasswd utility."
        self.assertIn(warning, self.run_script())
        self.assertNotIn(warning, self.run_script(MKPASSWD=self.mkpasswd))

    def test_password_change_uses_mkpasswd(self):
        today = int(time.time()) // 86400
        shadow = self.scratch_file("shadow", "alice:%s:%d:0:99999:7:::\n" % (sha512("oldpw", "$6$old$"), today))
        d = self.start_daemon(POLICY % dict(shadow=shadow, extra='\t\tsetenv MKPASSWD = "%s"\n' % self.mkpasswd,
                                            perl=PERL, lib=self.lib, crypt_module="NoMd5", script=SCRIPT))
        with d.connect() as c:
            r = c.ascii_login("alice", "", data=["oldpw", "newpw", "newpw"])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        with open(shadow) as f:
            self.assertEqual(f.read().split(":")[1], sha512("newpw"))
        for password, status in (("newpw", "PASS"), ("oldpw", "FAIL")):
            with self.subTest(password=password), d.connect() as c:
                self.assertEqual(c.pap("alice", password).status_name, status)

    @unittest.skipUnless(sha512("x", BCRYPT_SALT).startswith(BCRYPT_SALT), "the crypt() of the C library has no bcrypt")
    def test_password_change_to_bcrypt_longer_than_72_bytes_is_refused(self):
        """bcrypt reads only the first 72 bytes: also an MKPASSWDMETHOD of bcrypt."""
        today = int(time.time()) // 86400
        old = "alice:%s:%d:0:99999:7:::\n" % (sha512("oldpw", "$6$old$"), today)
        shadow = self.scratch_file("shadow", old)
        mkpasswd = self.scratch_file("mkpasswd-bcrypt", MKPASSWD % (PERL, BCRYPT_SALT))
        os.chmod(mkpasswd, 0o755)
        d = self.start_daemon(POLICY % dict(shadow=shadow, extra='\t\tsetenv MKPASSWD = "%s"\n' % mkpasswd,
                                            perl=PERL, lib=self.lib, crypt_module="NoMd5", script=SCRIPT))
        new = "Newpass7" * 9 + "x"
        with d.connect() as c:
            r = c.ascii_login("alice", "", data=["oldpw", new, new])
        self.assertEqual((r.status_name, r.server_msg), ("FAIL", "Password must not be longer than 72 bytes.\n"))
        with open(shadow) as f:
            self.assertEqual(f.read(), old)

    @unittest.skipUnless(sha512("x", BCRYPT_SALT).startswith(BCRYPT_SALT), "the crypt() of the C library has no bcrypt")
    def test_hash_of_mkpasswd_that_the_script_cannot_check_is_refused(self):
        """MKPASSWD makes bcrypt, and the crypt() of the script (NoMd5) has no bcrypt: no one could log in."""
        today = int(time.time()) // 86400
        old = "alice:%s:%d:0:99999:7:::\n" % (sha512("oldpw", "$6$old$"), today)
        shadow = self.scratch_file("shadow", old)
        mkpasswd = self.scratch_file("mkpasswd-bcrypt", MKPASSWD % (PERL, BCRYPT_SALT))
        os.chmod(mkpasswd, 0o755)
        d = self.start_daemon(POLICY % dict(shadow=shadow, extra='\t\tsetenv MKPASSWD = "%s"\n' % mkpasswd,
                                            perl=PERL, lib=self.lib, crypt_module="NoMd5", script=SCRIPT))
        with d.connect() as c:
            r = c.ascii_login("alice", "", data=["oldpw", "newpw", "newpw"])
        self.assertEqual((r.status_name, r.server_msg), ("FAIL", "Password change failed.\n"))
        with open(shadow) as f:
            self.assertEqual(f.read(), old)


# Record calls for empty fields and lock markers. Leave the platform crypt implementation in place.
OBSERVE_LOCKED_CRYPT = r"""package ObserveLockedCrypt;
BEGIN {
    *CORE::GLOBAL::crypt = sub ($$) {
        if ($_[1] eq '' || $_[1] =~ /^[!*]/) {
            open(my $log, '>>', $ENV{LOCKED_CRYPT_LOG}) or die $!;
            print $log "locked field\n";
            close($log) or die $!;
        }
        return CORE::crypt($_[0], $_[1]);
    };
}
1;
"""


class ShadowLockedFields(DaemonTestCase):
    CONFIG = None

    def start_shadow(self, lines, generator=None):
        lib = os.path.dirname(self.scratch_file("ObserveLockedCrypt.pm", OBSERVE_LOCKED_CRYPT))
        shadow = self.scratch_file("shadow", lines)
        crypt_log = self.scratch_file("crypt.log", "")
        extra = f'\t\tsetenv LOCKED_CRYPT_LOG = "{crypt_log}"\n'
        if generator:
            mkpasswd = self.scratch_file("mkpasswd", generator)
            os.chmod(mkpasswd, 0o755)
            extra += f'\t\tsetenv MKPASSWD = "{mkpasswd}"\n'
        daemon = self.start_daemon(POLICY % {"shadow": shadow, "extra": extra, "perl": PERL, "lib": lib,
                                             "crypt_module": "ObserveLockedCrypt", "script": SCRIPT})
        return daemon, shadow, crypt_log

    def test_empty_and_locked_fields_do_not_call_crypt(self):
        fields = {"empty": "", "bang": "!", "asterisk": "*"}
        today = int(time.time()) // 86400
        lines = "".join(f"{user}:{field}:{today}:0:99999:7:::\n" for user, field in fields.items())
        daemon, _, crypt_log = self.start_shadow(lines)
        for user in fields:
            with self.subTest(user=user), daemon.connect() as client:
                self.assertEqual(client.pap(user, "unused").status_name, "FAIL")
        with open(crypt_log) as f:
            self.assertEqual(f.read(), "")

    def test_password_change_rejects_a_lock_marker_without_calling_crypt(self):
        for salt in (SALT, BCRYPT_SALT):
            field = sha512("oldpw", salt)
            if field.startswith(salt):
                break
        else:
            self.skipTest("the crypt() of the C library has no SHA-512 or bcrypt")
        today = int(time.time()) // 86400
        original = f"alice:{field}:{today}:0:99999:7:::\n"
        daemon, shadow, crypt_log = self.start_shadow(original, f'#!{PERL}\nprint "!\\n";\n')
        with daemon.connect() as client:
            reply = client.ascii_login("alice", "", data=["oldpw", "newpw", "newpw"])
        self.assertEqual((reply.status_name, reply.server_msg), ("FAIL", "Password change failed.\n"))
        with open(shadow) as f:
            self.assertEqual(f.read(), original)
        with open(crypt_log) as f:
            self.assertEqual(f.read(), "")


if __name__ == "__main__":
    unittest.main()
