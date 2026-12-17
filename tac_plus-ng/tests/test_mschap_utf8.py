"""The MS-CHAP NT hash of a clear-text password of the configuration.

mschap_nthash() converts the password with utf8_to_utf16le() (misc/utf16.c)
and hashes the UTF-16LE bytes with MD4. A character above U+FFFF becomes a
surrogate pair. A password that is not valid UTF-8 gets FAIL for each
response, also for the response of an empty password, and the daemon logs it.
"""

import unittest

from tactest import DaemonTestCase, concurrently, features

# octal escapes of the configuration: the password bytes, then a name for the subtest
INVALID = (
    (r"\377abc", "byte 0xFF"),
    (r"abc\355\240\200", "surrogate U+D800"),
    (r"abc\364\220\200\200", "above U+10FFFF"),
    (r"abc\303", "2-byte sequence cut at the end"),
    (r"abc\360\237\230", "3 bytes of a 4-byte sequence at the end"),
    (r"abc\360", "4-byte sequence cut at the end"),
    (r"abc\300\257", "overlong"),
    (r"abc\200", "continuation byte without a lead byte"),
)

CONFIG = ("\tuser emoji { password ms-chap = clear \"Neu-\\360\\237\\230\\200\" }\n"
          + "".join(f"\tuser bad{i} {{ password ms-chap = clear \"{pw}\" }}\n" for i, (pw, _) in enumerate(INVALID))
          + "\truleset { rule { script { permit } } }\n")


@unittest.skipUnless("crypto" in features(), "MS-CHAP needs WITH_CRYPTO")
class MsChapPasswordUtf8(DaemonTestCase):
    CONFIG = CONFIG
    DEBUG_AUTHEN = 1 << 2      # report() writes the LOG_ERR line to stderr only with debug output

    def test_password_above_u_ffff(self):
        """U+1F600 is the surrogate pair D83D DE00 in UTF-16LE."""
        for version in (1, 2):
            for password, status in (("Neu-\U0001f600", "PASS"), ("Neu-", "FAIL")):
                with self.subTest(version=version, password=password):
                    self.assertEqual(self.connect().mschap("emoji", password, version=version).status_name, status)

    def test_password_not_utf8(self):
        d = self.start_daemon(CONFIG, debug=self.DEBUG_AUTHEN)
        requests = []
        for i, (password, case) in enumerate(INVALID):
            # the password as Latin-1, as UTF-8 with replacement characters, and empty
            raw = password.encode().decode("unicode_escape").encode("latin-1")
            requests += [(i, case, version, guess) for version in (1, 2)
                         for guess in (raw.decode("latin-1"), raw.decode("utf-8", "replace"), "")]

        def mschap(request):
            i, _, version, guess = request
            with d.connect() as c:
                return c.mschap(f"bad{i}", guess, version=version)

        replies = concurrently(mschap, requests)
        for (_, case, version, guess), r in zip(requests, replies):
            with self.subTest(case=case, version=version, guess=guess):
                self.assertEqual(r.status_name, "FAIL")
        with open(d.stderr_path, errors="replace") as f:
            log = f.read()
        for i, (_, case) in enumerate(INVALID):
            with self.subTest(case=case, log=True):
                self.assertIn(f"the MS-CHAP password of user bad{i} is not valid UTF-8", log)
