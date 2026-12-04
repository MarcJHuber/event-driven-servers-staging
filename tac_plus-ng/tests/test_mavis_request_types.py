"""CHAP, MS-CHAP and MFA requests to back-ends that check only passwords.

mavis_tacplus_ldap.pl, mavis_tacplus_ldap.py, mavis_tacplus_passwd.pl,
mavis_tacplus_opie.pl and mavis_ldap_authonly.pl do not check CHAP,
MS-CHAP or MFA requests. They give them to the next MAVIS module
(MAVIS_DOWN) and keep the result of an earlier module, so the login fails
if no module checks them, and an ACK of an earlier module stays. The LDAP back-ends find their user in slapd (see test_ldapmavis),
the system password back-ends find the user that runs the tests.
"""

import os
import pwd
import re
import string
import unittest

import test_ldapmavis
from tactest import DaemonTestCase, Stub, features, prefix
from test_ldapmavis import (BASE, LDAP_PERL_AUTHONLY, LDAP_PERL_OLD, LDAP_PYTHON, PERL, PYTHON, READER, SLAPD,
                            LdapHarness, perl_ldap, python_ldap3)

PASSWD_PL = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_passwd.pl")
OPIE_PL = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_opie.pl")
# an earlier module that answers ACK and gives the request on (MAVIS_DOWN), as mavis_ldap_authonly.pl does for AUTH
ACK_BEFORE = "\t\tscript in {\n\t\t\tif ($$TACTYPE == MFA) set $$RESULT = ACK\n\t\t}\n"


class RequestTypes:
    """A subclass sets USER and backend(script), the "mavis module" block of the back-end with the script lines.

    PASSWORD is the password of the local MFA user; the back-end sees it in the MFA request.
    """

    CONFIG = None
    PASSWORD = "pw"

    def start(self, body, stub=False, script="", rule="permit"):
        """The daemon with the back-end; stub: the stub back-end is the next MAVIS module."""
        return self.start_daemon(self.backend(script) + (Stub.module(childs=(1, 1)) if stub else "") + body +
                                 f"\truleset {{ rule {{ script {{ {rule} }} }} }}\n")

    def mfa_user(self, user=None):
        return f'\tuser "{user or self.USER}" {{\n\t\tpassword pap = clear {self.PASSWORD}\n\t\tmfa = yes\n\t}}\n'

    def test_chap(self):
        """CHAP and MS-CHAP: the back-end cannot check the response, so the login fails, and the next module gets it."""
        user = f"\tuser \"{self.USER}\" {{\n\t\tpassword chap = mavis\n\t\tpassword ms-chap = mavis\n\t}}\n"
        logins = {"CHAP": lambda c: c.chap(self.USER, "anypw")}
        if "openssl" in features():
            logins.update({f"MSCH v{v}": lambda c, v=v: c.mschap(self.USER, "anypw", version=v) for v in (1, 2)})
        for stub in (False, True):
            d = self.start(user, stub=stub)
            for name, login in logins.items():
                with self.subTest(name, next_module=stub), d.connect() as c:
                    before = Stub(d).count(type=name[:4]) if stub else 0
                    self.assertEqual(login(c).status_name, "FAIL")
                    if stub:
                        self.assertEqual(Stub(d).count(type=name[:4]) - before, 1)

    def test_mfa(self):
        """The second factor: the next module answers it; without a next module the login fails."""
        with self.subTest("no next module"):
            d = self.start(self.mfa_user())
            with d.connect() as c:
                self.assertEqual(c.pap(self.USER, self.PASSWORD).status_name, "FAIL")
        d = self.start(self.mfa_user(), stub=True)
        for result, status in (("ACK", "PASS"), ("NAK", "FAIL")):
            with self.subTest(next_module=result):
                Stub(d).set(result={"MFA": result})
                with d.connect() as c:
                    self.assertEqual(c.pap(self.USER, self.PASSWORD).status_name, status)

    def test_mfa_after_an_ack(self):
        """The back-end keeps the ACK of an earlier module, which checked the request."""
        d = self.start(self.mfa_user(), script=ACK_BEFORE)
        with d.connect() as c:
            self.assertEqual(c.pap(self.USER, self.PASSWORD).status_name, "PASS")

    def test_authorization_mfa(self):
        """"mfa = yes" in the authorization script: the MFA request has no password, the result is the same."""
        body = (f"\tuser \"{self.USER}\" {{ password pap = clear {self.PASSWORD} }}\n"
                "\tprofile mfa { script { if (service == shell) { mfa = yes permit } } }\n")
        for stub, script, status in ((True, "", "PASS_ADD"), (False, ACK_BEFORE, "PASS_ADD")):
            with self.subTest(next_module=stub, ack_before=bool(script)):
                d = self.start(body, stub=stub, script=script, rule="profile = mfa permit")
                if stub:
                    Stub(d).set(result={"MFA": "ACK"})
                with d.connect() as c:
                    self.assertEqual(c.author(self.USER, ["service=shell", "cmd="]).status_name, status)


def ldap_env(url):
    return (f'\t\tsetenv LDAP_HOSTS = "{url}"\n\t\tsetenv LDAP_BASE = "{BASE}"\n'
            f'\t\tsetenv LDAP_USER = "{READER}"\n\t\tsetenv LDAP_PASSWD = "readerpw"\n')


@unittest.skipUnless(os.access(SLAPD, os.X_OK), "no OpenLDAP slapd")
@unittest.skipUnless(perl_ldap(), "no Net::LDAP or IO::Socket::SSL for Perl")
class PerlLdap(RequestTypes, DaemonTestCase):
    USER = "carol"

    def backend(self, script):
        return f"""
	mavis module = external {{
		setenv LDAP_SERVER_TYPE = "generic"
{ldap_env(LdapHarness.slapd(self).url)}		setenv LDAP_SKIP_STARTTLS = "1"
{script}		exec = "{PERL}" "perl" "{LDAP_PERL_OLD}"
	}}
"""

    def test_mfa_expired_account(self):
        """The password of heidi in LDAP expired: the back-end refuses the MFA request, the next module is not asked."""
        d = self.start(self.mfa_user("heidi"), stub=True)
        Stub(d).set(result={"MFA": "ACK"})
        with d.connect() as c:
            self.assertEqual(c.pap("heidi", self.PASSWORD).status_name, "FAIL")


@unittest.skipUnless(os.access(SLAPD, os.X_OK), "no OpenLDAP slapd")
@unittest.skipUnless(python_ldap3(), f"no ldap3 module for {PYTHON}")
class PythonLdap(RequestTypes, DaemonTestCase):
    USER = "ivan"  # its default filter needs the posixAccount class

    def backend(self, script):
        slapd = LdapHarness.slapd(self, string.Template(test_ldapmavis.LdapPythonServerName.ENTRY).substitute(base=BASE))
        return f"""
	mavis module = external {{
{ldap_env(slapd.url)}{script}		exec = "{PYTHON}" "python3" "{LDAP_PYTHON}"
	}}
"""


@unittest.skipUnless(os.access(SLAPD, os.X_OK), "no OpenLDAP slapd")
@unittest.skipUnless(perl_ldap(), "no Net::LDAP or IO::Socket::SSL for Perl")
class PerlLdapAuthOnly(RequestTypes, DaemonTestCase):
    """mavis_ldap_authonly.pl binds with the password of the request; the MFA request has the first password."""

    USER = "carol"
    PASSWORD = "carolpw"

    def backend(self, script):
        return f"""
	mavis module = external {{
{ldap_env(LdapHarness.slapd(self).url)}		setenv LDAP_SKIP_STARTTLS = "1"
{script}		exec = "{PERL}" "perl" "{LDAP_PERL_AUTHONLY}"
	}}
"""

    def test_password_change(self):
        """The back-end cannot change a password: the dialog fails, also with the right old password."""
        d = self.start("\tuser backend = mavis\n\tlogin backend = mavis chpass\n\tpap backend = mavis\n")
        with d.connect() as c:
            r = c.ascii_login("carol", "", data=["carolpw", "Newpw123", "Newpw123"])
        self.assertEqual(r.status_name, "FAIL", r)


class SystemUser(RequestTypes):
    """USER is the user that runs the tests."""

    def setUp(self):
        try:
            self.USER = pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            self.skipTest("the user that runs the tests has no passwd entry")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", self.USER):
            self.skipTest(f"the user name {self.USER!r} does not fit into the configuration")
        super().setUp()


class Passwd(SystemUser, DaemonTestCase):

    def backend(self, script):
        return (f'\tmavis module = external {{\n\t\tsetenv AUTHORIZE_ONLY = "0"\n{script}'
                f'\t\texec = "{PERL}" "perl" "{PASSWD_PL}"\n\t}}\n')


class Opie(SystemUser, DaemonTestCase):
    """The Authen::OPIE module is a fake: these requests do not use OPIE."""

    def backend(self, script):
        lib = os.path.join(os.path.dirname(self.scratch_file("opie-fake", "")), "perl5")
        os.makedirs(os.path.join(lib, "Authen"), exist_ok=True)
        with open(os.path.join(lib, "Authen", "OPIE.pm"), "w") as f:
            f.write("package Authen::OPIE;\nuse Exporter 'import';\nour @EXPORT_OK = qw(opie_challenge opie_verify);\n"
                    "sub opie_challenge { 'otp-md5 99 fake' }\nsub opie_verify { 1 }\n1;\n")
        return (f'\tmavis module = external {{\n\t\tsetenv PERL5LIB = "{lib}"\n'
                f'{script}\t\texec = "{PERL}" "perl" "{OPIE_PL}"\n\t}}\n')


if __name__ == "__main__":
    unittest.main()
