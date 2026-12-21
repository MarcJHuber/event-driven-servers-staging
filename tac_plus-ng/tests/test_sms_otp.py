"""mavis_tacplus_sms.pl: a one-time code from the SMS is good for one login only.

The script sends the code with the CHAL request (the challenge of an ASCII
login with "login backend = mavis chalresp") and checks it with the AUTH
request: the password is the code, then the password of the next module.
Here the stub back-end is the next module; the mail with the code goes
to a file (SENDMAIL), and the codes are in a directory of the test
(SMS_OTP_DIR).
"""

import os
import re
import shutil
import unittest

from tactest import DaemonTestCase, Stub, concurrently, prefix

SMS_PL = os.path.join(prefix(), "lib", "mavis", "mavis_tacplus_sms.pl")
PERL = shutil.which("perl") or "/usr/bin/perl"
PIN = "pin4711"


@unittest.skipUnless(os.path.isfile(SMS_PL), "the installation has no Perl back-ends")
class SmsOneTimePassword(DaemonTestCase):
    CONFIG = None

    def setUp(self):
        super().setUp()
        self.mail = self.scratch_file("mail", "")
        sendmail = self.scratch_file("sendmail.sh", f'#!/bin/sh\ncat >> "{self.mail}"\n', mode=0o755)
        otp_dir = os.path.join(os.path.dirname(self.mail), "otp")
        sms = ("\tmavis module = external {\n"
               f'\t\tsetenv SMS_OTP_DIR = "{otp_dir}"\n'
               f'\t\tsetenv SENDMAIL = "{sendmail}"\n'
               "\t\tchilds min = 2\n\t\tchilds max = 2\n"
               f'\t\texec = "{PERL}" "perl" "{SMS_PL}"\n\t}}\n')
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

    def first_code(self):
        """A login without a code: the challenge sends the code, the login fails."""
        r = self.login("x")
        self.assertEqual(r.status_name, "FAIL", r)
        (code,) = self.codes()
        return code

    def test_code_is_good_for_one_login(self):
        code = self.first_code()
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "PASS", r)
        r = self.login(code + PIN)
        self.assertEqual(r.status_name, "FAIL", "the same code passed a second login")
        # the challenge of that login sent a new code, and it passes
        codes = self.codes()
        self.assertEqual(len(codes), 2, "no new code after the code was used")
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
        self.assertEqual(r.status_name, "FAIL", "the code passed after it was used")

    def test_two_logins_with_one_code_at_the_same_time(self):
        code = self.first_code()
        results = concurrently(lambda _: self.login(code + PIN).status_name, range(2))
        self.assertEqual(sorted(results), ["FAIL", "PASS"])
