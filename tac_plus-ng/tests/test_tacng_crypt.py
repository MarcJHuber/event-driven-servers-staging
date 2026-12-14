"""tacng_crypt values: the tacng_crypt program and the decryption in the daemon."""

import base64
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest

from tactest import LINUX, DaemonError, DaemonTestCase, Stub, config, features, needs_loopback_net, sample
from tactest.daemon import READY_TIMEOUT, parse_only, prefix, sanitizer_env
from test_mavis import MT_BACKEND

# "alicepw", encrypted with the tacng-key "demo" (version 1, the fastest key derivation)
ALICEPW_TACNG = r"$tacng$1$n5gfQxJPujFjMeBHKMGVm6IQfOOU88ecl7V4g2ObwfxOL0RBU5ETcuhFo9+yZxe+7P2S"

# "alice", a NUL byte and "pw", encrypted with the tacng-key "demo" (made with the Python cryptography package)
NUL_TACNG = r"$tacng$1$we0mzDb9e9s1uFXK3u4hzkagMoqw8c6o9uJSWWg6cnI8k498l2Cs5eX78a7q+u9dCoV9uQ=="

# shorter than a value with data; "$tacng$" has no version character
SHORT_VALUES = ("$tacng$", "$tacng$1", "$tacng$1$")

PARSE = "id = spawnd { listen = { port = 4949 } }\nid = tac_plus-ng {\n%s}\n"

tacng_benchmark = unittest.skipUnless(os.environ.get("TACTEST_BENCHMARKS") == "1",
                                      "set TACTEST_BENCHMARKS=1 to run timing comparisons")


# the termios module of Python has no IUTF8 (Linux value)
IUTF8 = 0o40000


def tacng_crypt_tty(args, answers, iflag_off=0, timeout=60):
    """tacng_crypt with args on a pseudo-terminal: (exit code, output, local modes of the terminal at the end).

    Answer n goes to the program after prompt n; an int is a signal for the program instead.
    iflag_off: input modes to clear before the program starts.
    timeout: a program that has not ended then gets SIGKILL.
    """
    path = os.path.join(prefix(), "bin", "tacng_crypt")
    fd, slave = pty.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[0] &= ~iflag_off
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        p = subprocess.Popen([path] + list(args), stdin=slave, stdout=slave, stderr=slave, env=sanitizer_env())
    except BaseException:
        os.close(fd)
        raise
    finally:
        os.close(slave)  # the master reads EIO only when no copy of the slave is open
    out = b""
    deadline = time.monotonic() + timeout

    def read(timeout):
        """True: data, None: no data in timeout, False: the program has ended."""
        nonlocal out
        if not select.select([fd], [], [], timeout)[0]:
            return None
        try:
            data = os.read(fd, 65536)
        except OSError:  # EIO: the program has ended
            return False
        out += data
        return bool(data)

    ended = False
    try:
        for n, answer in enumerate(answers, 1):
            while out.count(b": ") < n and time.monotonic() < deadline and read(1) is not False:
                pass
            if isinstance(answer, int):
                p.send_signal(answer)
                break
            try:
                while answer and time.monotonic() < deadline:
                    if select.select([], [fd], [], 0.1)[1]:
                        answer = answer[os.write(fd, answer[:1024]):]
                    read(0)
            except OSError:
                break
        while not ended and time.monotonic() < deadline:
            ended = read(5) is False
    finally:
        if not ended:
            p.kill()
        p.wait()
        try:
            lflag = termios.tcgetattr(fd)[3]
        finally:
            os.close(fd)
    return p.returncode, out.decode("utf-8", "replace").replace("\r\n", "\n"), lflag


def tacng_crypt(*args):
    """tacng_crypt with args: (exit code, stdout, stderr)."""
    path = os.path.join(prefix(), "bin", "tacng_crypt")
    p = subprocess.run([path] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       stdin=subprocess.DEVNULL, timeout=60, env=sanitizer_env())
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


@unittest.skipUnless("openssl" in features(), "tacng_crypt needs a build with OpenSSL")
class TacngCryptProgram(unittest.TestCase):

    def test_decrypt(self):
        self.assertEqual(tacng_crypt("-d", "demo", ALICEPW_TACNG), (0, "alicepw\n", ""))

    def test_default_version_is_4(self):
        code, out, err = tacng_crypt("-e", "demo", "secret")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("$tacng$4$"), out)
        self.assertEqual(tacng_crypt("-d", "demo", out.strip()), (0, "secret\n", ""))

    def test_encrypt_and_decrypt(self):
        code, out, err = tacng_crypt("-v", "1", "-e", "demo", "secret")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("$tacng$1$"), out)
        self.assertEqual(tacng_crypt("-d", "demo", out.strip()), (0, "secret\n", ""))

    def test_examples_of_the_manual(self):
        screen = sample.manual_screen("tac_plus-ng", "tacng_crypt -e demoMaster").replace("$$", "$")
        secret, encrypted, value, plain = re.search(r"# tacng_crypt -e demoMaster (\S+)\n(\S+)\n"
                                                    r"# tacng_crypt -d demoMaster '([^']*)'\n(.*)\n", screen).groups()
        self.assertEqual((value, plain), (encrypted, secret))
        self.assertTrue(encrypted.startswith("$tacng$4$"), "the example has no -v, so its output is of version 4")
        self.assertEqual(tacng_crypt("-d", "demoMaster", value), (0, secret + "\n", ""))
        screen = sample.manual_screen("tac_plus-ng", "tls psk id = myid").replace("$$", "$")
        value = re.search(r"tls psk key = tacng '([^']*)'", screen).group(1)
        plain = re.search(r"tls psk key = clear (\S+)", screen).group(1)
        self.assertEqual(tacng_crypt("-d", "demo", value), (0, plain + "\n", ""))

    def test_usage_of_the_manual(self):
        screen = sample.manual_screen("tac_plus-ng", "tacng_crypt -e demoMaster").replace("$$", "$")
        usage = screen.split("# tacng_crypt\n", 1)[1].split("# tacng_crypt -e", 1)[0]
        code, out, err = tacng_crypt()
        path = os.path.join(prefix(), "bin", "tacng_crypt")
        self.assertEqual((code, out, err.replace(path, "tacng_crypt", 1)), (1, "", usage))

    def test_version_out_of_range_is_refused(self):
        for version in ("0", "5", "10", "1x", ""):
            with self.subTest(version=version):
                code, out, err = tacng_crypt("-v", version, "-e", "demo", "secret")
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.startswith("Usage: "), err)

    def test_short_value_does_not_decrypt(self):
        for value in SHORT_VALUES:
            with self.subTest(value=value):
                self.assertEqual(tacng_crypt("-d", "demo", value), (1, "", "Operation failed\n"))

    def test_terminal_input_is_not_cut(self):
        """The line limit of the terminal (4095 bytes on Linux) must not cut a pasted secret; no echo of the input."""
        secret = "s" * 6000
        code, out, lflag = tacng_crypt_tty(("-v", "1", "-e"), (b"masterkey\n", secret.encode() + b"\n"))
        self.assertEqual(code, 0, out[-300:])
        # base64 can hold "sss" by chance, not 40 times "s"
        self.assertNotIn("masterkey", out)
        self.assertNotIn("s" * 40, out)
        self.assertTrue(lflag & termios.ECHO and lflag & termios.ICANON, "the terminal settings are not restored")
        value = out.rstrip("\n").rsplit("\n", 1)[-1]
        self.assertEqual(tacng_crypt("-d", "masterkey", value), (0, secret + "\n", ""))

    def test_input_above_the_limit_fails(self):
        code, out, _ = tacng_crypt_tty(("-v", "1", "-e"), (b"demo\n", b"s" * 16385 + b"\n"))
        self.assertEqual(code, 1, out[-300:])
        self.assertIn("Input too long", out)
        self.assertNotIn("$tacng$", out)
        # the command line has the same limit, so each value can also be typed
        self.assertEqual(tacng_crypt("-v", "1", "-e", "m" * 16385, "secret"), (1, "", "Input too long\n"))

    def test_end_of_input_at_a_prompt_fails(self):
        for answers in ((b"\x04",), (b"demo\n", b"\x04")):
            with self.subTest(answers=answers):
                code, out, _ = tacng_crypt_tty(("-v", "1", "-e"), answers)
                self.assertEqual(code, 1, out)
                self.assertNotIn("$tacng$", out)

    def test_signal_at_a_prompt_restores_the_terminal(self):
        code, out, lflag = tacng_crypt_tty(("-v", "1", "-e"), (b"demo\n", signal.SIGTERM))
        self.assertEqual(code, -signal.SIGTERM, out)
        self.assertTrue(lflag & termios.ECHO and lflag & termios.ICANON, "the terminal settings are not restored")

    def test_prompt_to_a_closed_stderr_restores_the_terminal(self):
        """The write of the prompt raises SIGPIPE while the terminal has no echo."""
        path = os.path.join(prefix(), "bin", "tacng_crypt")
        master, slave = pty.openpty()
        r, w = os.pipe()
        os.close(r)
        try:
            p = subprocess.run([path, "-e"], stdin=slave, stdout=subprocess.PIPE, stderr=w, timeout=30, env=sanitizer_env())
            lflag = termios.tcgetattr(slave)[3]
        finally:
            for fd in (w, master, slave):
                os.close(fd)
        self.assertEqual(p.returncode, -signal.SIGPIPE)
        self.assertTrue(lflag & termios.ECHO and lflag & termios.ICANON, "the terminal settings are not restored")

    def test_program_that_waits_at_the_deadline_is_killed(self):
        code, out, _ = tacng_crypt_tty(("-e",), (), timeout=2)
        self.assertEqual(code, -signal.SIGKILL, out)
        self.assertIn("Master key: ", out)

    def test_empty_line_is_an_empty_secret(self):
        code, out, _ = tacng_crypt_tty(("-v", "1", "-e"), (b"demo\n", b"\n"))
        self.assertEqual(code, 0, out)
        value = out.rstrip("\n").rsplit("\n", 1)[-1]
        self.assertEqual(tacng_crypt("-d", "demo", value), (0, "\n", ""))

    def test_terminal_erase_and_decrypt(self):
        """The erase character removes the last character, as in a normal terminal line; -d reads the value."""
        code, out, _ = tacng_crypt_tty(("-d",), (b"demx\x7fo\n", ALICEPW_TACNG.encode() + b"\n"))
        self.assertEqual((code, out.rstrip("\n").rsplit("\n", 1)[-1]), (0, "alicepw"), out)

    def test_secret_is_typed_as_given(self):
        """Word erase stops at a tab; erase removes one byte without IUTF8; ^Q stays in the secret."""
        cases = [(b"alpha\tbeta\x17z", 0, "alpha\tz"), (b"a\x11b", 0, "a\x11b")]
        if LINUX:
            cases.append((b"a\xa3\x7fz", IUTF8, "az"))
        for typed, iflag_off, secret in cases:
            with self.subTest(typed=typed):
                code, out, _ = tacng_crypt_tty(("-v", "1", "-e"), (b"demo\n", typed + b"\n"), iflag_off)
                self.assertEqual(code, 0, out)
                value = out.rstrip("\n").rsplit("\n", 1)[-1]
                self.assertEqual(tacng_crypt("-d", "demo", value), (0, secret + "\n", ""))

    def test_changed_value_does_not_decrypt(self):
        """A change of one byte in the salt, the nonce, the encrypted text or the tag."""
        head, data = ALICEPW_TACNG[:9], bytearray(base64.b64decode(ALICEPW_TACNG[9:]))
        for name, offset in (("salt", 0), ("nonce", 16), ("encrypted text", 28), ("tag", len(data) - 1)):
            with self.subTest(part=name):
                changed = bytearray(data)
                changed[offset] ^= 1
                value = head + base64.b64encode(bytes(changed)).decode()
                self.assertEqual(tacng_crypt("-d", "demo", value), (1, "", "Operation failed\n"))
        self.assertEqual(tacng_crypt("-d", "demo", ALICEPW_TACNG.replace("$1$", "$2$")), (1, "", "Operation failed\n"))

    def test_noncanonical_base64_does_not_decrypt(self):
        """Another spelling of the same bytes: unused bits set, a line break, no padding."""
        self.assertEqual(tacng_crypt("-d", "demo", ENABLEPW_TACNG), (0, "enablepw\n", ""))
        for value in (ENABLEPW_TACNG.replace("5g==", "5h=="), ENABLEPW_TACNG[:40] + "\n" + ENABLEPW_TACNG[40:],
                      ENABLEPW_TACNG.rstrip("=")):
            with self.subTest(value=value):
                self.assertEqual(tacng_crypt("-d", "demo", value), (1, "", "Operation failed\n"))

    def test_secret_with_a_nul_byte_does_not_decrypt(self):
        """The value decrypts and its tag is right, but a C string cannot hold the NUL byte."""
        self.assertEqual(tacng_crypt("-d", "demo", NUL_TACNG), (1, "", "Operation failed\n"))

    def test_longest_secret(self):
        code, out, err = tacng_crypt("-v", "1", "-e", "demo", "x" * 16384)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(tacng_crypt("-d", "demo", out.strip()), (0, "x" * 16384 + "\n", ""))
        self.assertEqual(tacng_crypt("-v", "1", "-e", "demo", "x" * 16385), (1, "", "Input too long\n"))

    @unittest.skipUnless(os.path.exists("/dev/full"), "the system has no /dev/full")
    def test_output_that_cannot_be_written_fails(self):
        path = os.path.join(prefix(), "bin", "tacng_crypt")
        with open("/dev/full", "w") as full:
            p = subprocess.run([path, "-v", "1", "-e", "demo", "secret"], stdout=full, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL, timeout=60, env=sanitizer_env())
        self.assertEqual((p.returncode, p.stderr.decode()), (1, "Cannot write the result\n"))


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class TacngCryptConfiguration(DaemonTestCase):
    """The daemon decrypts a tacng value after it has read the whole configuration."""

    CONFIG = """
	tacng-key = demo
	user alice {
		password login = tacng '%s'
	}
	ruleset {
		rule { script { permit } }
	}
""" % ALICEPW_TACNG.replace("$", "$$")  # CONFIG is a string.Template

    def test_login(self):
        self.assertEqual(self.connect().ascii_login("alice", "alicepw").status_name, "PASS")


# "enablepw" (version 2) and "naskey" (version 3), encrypted with the tacng-key "demo"
ENABLEPW_TACNG = r"$tacng$2$ZlhmcuG7JjrFmmhKtykNtQ37K6NOnoxs25AKhJUQUfhpFD8zvaa0VmXdf8j4I7IRMWQw5g=="
NASKEY_TACNG = r"$tacng$3$6koQjYVlP+LLQJJplQM4H5hwho3XjrIiLQCOh1gIU3sn+3fycBCo4wq1Pu9TZp/d8Mo="
# "otherpw", encrypted with the tacng-key "demo"
OTHERPW_TACNG = r"$tacng$1$j3dJ82Pn0vpLRkqXD+n4GFLhBkhJrUpjXG7W5K0vCxeXzHKHFwFrNxoxjRVPsXI82Cna"
# "alicepw", encrypted with the tacng-key "other"
ALICEPW_TACNG_OTHER = r"$tacng$1$pfweH4TWYbTFuWq1BD99bQ90D0hLu5Vny9nYHHzKmfj0i1EMXNK8TuWfY8m6UGvLeOnf"
# "alicepw", encrypted with the type6-key "demo"
ALICEPW_6 = r"g^^PIBaDAZOHeG^fIU^eY_RUPZ`^]X"


def literal(value):
    """value in a configuration body, which the harness renders as a string.Template."""
    return value.replace("$", "$$")


def tacng_alice(login="tacng '%s'" % literal(ALICEPW_TACNG), enable="tacng '%s'" % literal(ENABLEPW_TACNG)):
    return """
	user alice {
		password login = %s
		password pap = clear alicepw
		enable 15 = %s
	}
""" % (login, enable)


TACNG_NAS = """
	device nas_tacng {
		address = 127.0.0.6
		key = tacng '%s'
	}
""" % literal(NASKEY_TACNG)

PERMIT = """
	ruleset {
		rule { script { permit } }
	}
"""

BACKEND = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
"""


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class Tacng(DaemonTestCase):
    """tacng-crypt passwords and keys, decrypted with the tacng-key of the realm or of a parent realm.

    The tacng-key comes last: the daemon decrypts after it has read the whole configuration.
    """

    LISTEN = {"lab": "realm = lab"}
    CONFIG = tacng_alice() + TACNG_NAS + PERMIT + """
	realm lab {
		user bob {
			password login = tacng '%s'
		}
	}
	tacng-key = demo
""" % literal(ALICEPW_TACNG)

    def test_tacng_login(self):
        self.assertEqual(self.connect().ascii_login("alice", "alicepw").status_name, "PASS")

    def test_tacng_login_with_the_encrypted_text_fails(self):
        self.assertEqual(self.connect().ascii_login("alice", ALICEPW_TACNG).status_name, "FAIL")

    def test_tacng_enable(self):
        self.assertEqual(self.connect().enable("enablepw", user="alice").status_name, "PASS")

    def test_tacng_enable_with_the_encrypted_text_fails(self):
        self.assertEqual(self.connect().enable(ENABLEPW_TACNG, user="alice").status_name, "FAIL")

    @needs_loopback_net
    def test_tacng_device_key(self):
        self.assertTrue(self.connect(source="127.0.0.6", key="naskey").pap("alice", "alicepw").ok)

    def test_tacng_key_of_the_parent_realm(self):
        self.assertEqual(self.connect(listener="lab").ascii_login("bob", "alicepw").status_name, "PASS")


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class TacngUndecryptable(DaemonTestCase):
    """A value that its keyword ("tacng" or "6") cannot decrypt is a configuration error, for -P and for the start."""

    CONFIG = None
    NO_KEY = "tacng-crypt value without a tacng-key"
    WRONG_KEY = "tacng-crypt value cannot be decrypted with the tacng-key"
    NO_PREFIX = "tacng-crypt value does not start with \"$tacng$\""
    TACNG_AFTER_6 = "type 6 value has the form of a tacng-crypt value, use the keyword tacng"

    def assert_rejected(self, body, error):
        code, out = parse_only(self.scratch_file("tacng.cfg", config.render(body=body)))
        self.assertEqual(code, 78, out)
        self.assertRegex(out, r"tacng\.cfg:\d+: " + re.escape(error))
        try:
            d = self.start_daemon(body, check=False)
        except DaemonError as e:
            self.assertIn("exited with code 78 ", str(e))
        else:
            # the worker reads the configuration after spawnd listens, so the exit can come later
            try:
                self.assertEqual(d.proc.wait(READY_TIMEOUT), 78, d.stderr_tail())
            except subprocess.TimeoutExpired:
                self.fail("the daemon runs; login with alicepw: %s"
                          % self.connect(daemon=d).ascii_login("alice", "alicepw").status_name)

    def test_password_without_a_tacng_key(self):
        self.assert_rejected(tacng_alice(enable="clear enablepw") + PERMIT, self.NO_KEY)

    def test_password_with_a_type6_key_only(self):
        self.assert_rejected(tacng_alice(enable="clear enablepw") + PERMIT + "type6-key = demo\n", self.NO_KEY)

    def test_password_with_a_wrong_tacng_key(self):
        self.assert_rejected(tacng_alice(enable="clear enablepw") + PERMIT + "tacng-key = other\n", self.WRONG_KEY)

    def test_device_key_without_a_tacng_key(self):
        self.assert_rejected(TACNG_NAS + tacng_alice("clear alicepw", "clear enablepw") + PERMIT, self.NO_KEY)

    def test_wrong_tacng_key_after_the_right_one_for_the_same_value(self):
        """The derived key of the first copy must not decrypt the second copy under another tacng-key."""
        users = "".join("\trealm %s {\n\t\ttacng-key = %s\n\t\tuser %s {\n\t\t\tpassword login = tacng '%s'\n\t\t}\n\t}\n"
                        % (realm, key, user, literal(ALICEPW_TACNG)) for realm, key, user in (("a", "demo", "carol"), ("b", "other", "dave")))
        self.assert_rejected(users + PERMIT, self.WRONG_KEY)

    def test_tacng_value_after_the_keyword_6(self):
        login = "6 '%s'" % literal(ALICEPW_TACNG)
        self.assert_rejected(tacng_alice(login, "clear enablepw") + PERMIT + "tacng-key = demo\ntype6-key = demo\n",
                             self.TACNG_AFTER_6)

    def test_type6_value_after_the_keyword_tacng(self):
        login = "tacng '%s'" % ALICEPW_6
        self.assert_rejected(tacng_alice(login, "clear enablepw") + PERMIT + "tacng-key = demo\ntype6-key = demo\n",
                             self.NO_PREFIX)

    def test_type6_device_key_after_the_keyword_tacng(self):
        nas = TACNG_NAS.replace(literal(NASKEY_TACNG), ALICEPW_6)
        self.assert_rejected(nas + tacng_alice("clear alicepw", "clear enablepw") + PERMIT
                             + "tacng-key = demo\ntype6-key = demo\n", self.NO_PREFIX)


# the startup messages for a setenv value that has the form of a tacng-crypt value but does not decrypt
SETENV_WRONG_KEY = ("the value has the form of a tacng-crypt value, but it does not decrypt with the tacng-key. "
                    "The value is used as written.")
SETENV_NO_KEY = "the value has the form of a tacng-crypt value, but no tacng-key applies. The value is used as written."
# the messages of the start go to syslog, and with a debug mask also to stderr
DEBUG_MAVIS = 1 << 19


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class SetenvTacng(DaemonTestCase):
    """"setenv" of the external module: the realm's final tacng-key decrypts a tacng-crypt value when the module starts."""

    CONFIG = None

    def module(self, value, plain=None):
        setenv = {"TACTEST_SECRET": "'%s'" % value}
        if plain is not None:
            setenv["TACTEST_PLAIN"] = "'%s'" % plain
        return Stub.module(childs=(1, 1), setenv=setenv) + BACKEND + PERMIT

    def child_env(self, d, listener=None):
        stub = Stub(d)
        stub.set(users={"alice": {"password": "pw"}}, env=["TACTEST_SECRET", "TACTEST_PLAIN"])
        with d.connect(listener=listener) as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        return stub.requests(type="AUTH")[-1]["env"]

    def reports(self, d):
        """The startup messages about TACTEST_SECRET, each with the file and line of its setenv."""
        with open(d.cfg) as f:
            line = next(n for n, text in enumerate(f, 1) if "setenv TACTEST_SECRET" in text)
        with open(d.stderr_path) as f:
            log = f.read()
        prefix = "%s:%d: setenv TACTEST_SECRET: " % (d.cfg, line)
        return [text.split(prefix, 1)[1] for text in log.splitlines() if prefix in text]

    def test_key_after_the_module(self):
        d = self.start_daemon(self.module(literal(ALICEPW_TACNG)) + "\ttacng-key = demo\n", debug=DEBUG_MAVIS)
        self.assertEqual(self.child_env(d)["TACTEST_SECRET"], "alicepw")
        self.assertEqual(self.reports(d), [])

    def test_key_before_the_module(self):
        d = self.start_daemon("\ttacng-key = demo\n" + self.module(literal(ALICEPW_TACNG), "next"))
        self.assertEqual(self.child_env(d), {"TACTEST_SECRET": "alicepw", "TACTEST_PLAIN": "next"})

    def test_key_of_the_parent_realm(self):
        d = self.start_daemon("\ttacng-key = demo\n\trealm lab {\n" + self.module(literal(ALICEPW_TACNG)) + "\t}\n",
                              listen={"lab": "realm = lab"})
        self.assertEqual(self.child_env(d, "lab")["TACTEST_SECRET"], "alicepw")

    def first_reply(self, realms):
        """Check login and decryption. Return seconds to the first reply."""
        names = ["r%d" % n for n in range(realms)]
        start = time.monotonic()
        d = self.start_daemon("\ttacng-key = demo\n" + "".join("\trealm %s {\n%s\t}\n" % (name, self.module(literal(NASKEY_TACNG_4)))
                                                               for name in names)
                              + "\tuser carol {\n\t\tpassword pap = clear pw\n\t}\n" + PERMIT,
                              listen={name: "realm = %s" % name for name in (names[0], names[-1])})
        with d.connect(timeout=60) as c:
            self.assertEqual(c.pap("carol", "pw").status_name, "PASS")
        seconds = time.monotonic() - start
        for name in (names[0], names[-1]):
            with self.subTest(realms=realms, realm=name):
                self.assertEqual(self.child_env(d, name)["TACTEST_SECRET"], "naskey")
        return seconds

    def test_copies_in_sibling_realms(self):
        self.assertEqual(tacng_crypt("-d", "demo", NASKEY_TACNG_4), (0, "naskey\n", ""))
        self.first_reply(1)
        self.first_reply(10)

    @tacng_benchmark
    def test_benchmark_copies_in_sibling_realms(self):
        start = time.monotonic()
        self.assertEqual(tacng_crypt("-d", "demo", NASKEY_TACNG_4), (0, "naskey\n", ""))
        derivation = time.monotonic() - start
        one, ten = self.first_reply(1), self.first_reply(10)
        # a derivation in each realm adds 9 derivations
        self.assertLess(ten - one, 4 * derivation, "1 realm: %.2f s, 10 realms: %.2f s, 1 derivation: %.2f s" % (one, ten, derivation))

    def test_wrong_key_is_reported(self):
        d = self.start_daemon("\ttacng-key = other\n" + self.module(literal(ALICEPW_TACNG)), debug=DEBUG_MAVIS)
        self.assertEqual(self.child_env(d)["TACTEST_SECRET"], ALICEPW_TACNG)
        self.assertEqual(set(self.reports(d)), {SETENV_WRONG_KEY})

    def test_no_key_is_reported(self):
        d = self.start_daemon(self.module(literal(ALICEPW_TACNG)), debug=DEBUG_MAVIS)
        self.assertEqual(self.child_env(d)["TACTEST_SECRET"], ALICEPW_TACNG)
        self.assertEqual(set(self.reports(d)), {SETENV_NO_KEY})


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class TacngUserProfile(DaemonTestCase):
    """The tacng-key of the realm decrypts a tacng-crypt value of a MAVIS user profile, at each answer."""

    CONFIG = Stub.module(childs=(1, 1)) + BACKEND + PERMIT + "\ttacng-key = demo\n"

    def setUp(self):
        super().setUp()
        Stub(self.daemon).set(users={"alice": {"password": "alicepw", "profile": "{ enable 15 = tacng '%s' }" % ENABLEPW_TACNG}})

    def test_tacng_enable(self):
        self.assertEqual(self.connect().enable("enablepw", user="alice").status_name, "PASS")

    def test_each_answer_is_decrypted(self):
        self.assertEqual(self.connect().enable("enablepw", user="alice").status_name, "PASS")
        Stub(self.daemon).set(users={"alice": {"password": "alicepw", "profile": "{ enable 15 = tacng '%s' }" % OTHERPW_TACNG}})
        self.assertEqual(self.connect().enable("otherpw", user="alice").status_name, "PASS")
        self.assertEqual(self.connect().enable("enablepw", user="alice").status_name, "FAIL")

    def test_tacng_enable_with_the_encrypted_text_fails(self):
        self.assertEqual(self.connect().enable(ENABLEPW_TACNG, user="alice").status_name, "FAIL")

    def test_valid_answer_after_one_that_does_not_decrypt(self):
        """The values of the failed parse must not stay for the next parse."""
        Stub(self.daemon).set(users={"alice": {"password": "alicepw", "profile": "{ enable 15 = tacng '%s' }"
                                               % ALICEPW_TACNG_OTHER}})
        self.assertEqual(self.connect().enable("alicepw", user="alice").status_name, "FAIL")
        Stub(self.daemon).set(users={"alice": {"password": "alicepw", "profile": "{ enable 15 = tacng '%s' }" % OTHERPW_TACNG}})
        self.assertEqual(self.connect().enable("otherpw", user="alice").status_name, "PASS")


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
@needs_loopback_net
class TacngHostProfile(DaemonTestCase):
    """The tacng-key of a MAVIS host profile decrypts the tacng-crypt values of that profile, also the earlier ones."""

    CONFIG = Stub.module(childs=(1, 1)) + """
	device mavis6 {
		address = 127.0.0.6
		mavis backend = yes
	}
	device mavis7 {
		address = 127.0.0.7
		mavis backend = yes
	}
	user alice {
		password pap = clear alicepw
	}
	tacng-key = wrong
""" + PERMIT

    def setUp(self):
        super().setUp()
        Stub(self.daemon).set(hosts={
            "127.0.0.6": "{ key = tacng '%s' tacng-key = demo }" % NASKEY_TACNG,
            "127.0.0.7": "{ key = tacng '%s' tacng-key = other }" % NASKEY_TACNG,
        })

    def test_tacng_key_after_the_value(self):
        self.assertEqual(self.connect(source="127.0.0.6", key="naskey").pap("alice", "alicepw").status_name, "PASS")

    def test_value_the_profile_key_cannot_decrypt_rejects_the_host(self):
        # with a debug mask, the parse error of the profile goes to stderr too
        d = self.start_daemon(self.CONFIG, debug=DEBUG_MAVIS)
        stub = Stub(d)
        stub.set(hosts={"127.0.0.7": "{ key = tacng '%s' tacng-key = other }" % NASKEY_TACNG})
        self.assertRejected(daemon=d, source="127.0.0.7", msg="the daemon accepted the host")
        self.assertEqual([e["result"] for e in stub.requests(type="HOST", user="127.0.0.7")], ["ACK"])
        with open(d.stderr_path) as f:
            self.assertIn("tacng-crypt value cannot be decrypted with the tacng-key", f.read())


# "naskey" and "secret1", encrypted with the tacng-key "demo" (version 4, 600000 iterations)
NASKEY_TACNG_4 = r"$tacng$4$UbX+U+wZzh+P91iBCl4yWFBU0h+P0XXZ5DuM9yj/khl2Rur5zNSP0UxtySQNYQWlXYE="
SECRET1_TACNG_4 = r"$tacng$4$EgfkCI68h5p/5YSZwOCemN94eF+/72FPis3M2p4JVYYPW4LAd43wvrcEoXl9eRou8dSx"


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class TacngSharedValue(unittest.TestCase):
    """Copies of one tacng-crypt value have one salt: the daemon derives their key once in a parse."""

    COPIES = 20

    def parse_seconds(self, values):
        devices = "".join("\tdevice nas%d {\n\t\taddress = 127.0.1.%d\n\t\tkey = tacng '%s'\n\t}\n"
                          % (n, n + 1, value) for n, value in enumerate(values))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tacng.cfg")
            with open(path, "w") as f:
                f.write(PARSE % ("\ttacng-key = demo\n" + devices))
            start = time.monotonic()
            code, out = parse_only(path, timeout=300)
            seconds = time.monotonic() - start
        self.assertEqual(code, 0, out)
        return seconds

    def test_copies_of_two_values(self):
        self.parse_seconds((NASKEY_TACNG_4, SECRET1_TACNG_4))
        self.parse_seconds((NASKEY_TACNG_4, SECRET1_TACNG_4) * self.COPIES)

    @tacng_benchmark
    def test_benchmark_copies_of_two_values(self):
        two = self.parse_seconds((NASKEY_TACNG_4, SECRET1_TACNG_4))
        # one value after the other: a list of one key would derive each copy again
        many = self.parse_seconds((NASKEY_TACNG_4, SECRET1_TACNG_4) * self.COPIES)
        # each copy with a key derivation of its own takes about COPIES times as long as two values
        self.assertLess(many, 3 * two, "2 values: %.2f s, %d copies of each: %.2f s" % (two, self.COPIES, many))

    def test_more_values_than_the_list_of_derived_keys(self):
        """66 different values (the list keeps 64 keys), then a copy of the first one, then that copy with another tacng-key."""
        values = [ALICEPW_TACNG]
        for n in range(65):
            code, out, err = tacng_crypt("-v", "1", "-e", "demo", "secret%d" % n)
            self.assertEqual((code, err), (0, ""))
            values.append(out.strip())
        devices = "".join("\tdevice nas%d {\n\t\taddress = 127.0.2.%d\n\t\tkey = tacng '%s'\n\t}\n" % (n, n + 1, value)
                          for n, value in enumerate(values + [ALICEPW_TACNG]))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tacng.cfg")
            for other, expected in (("", 0), ("\trealm b {\n\t\ttacng-key = other\n\t\tdevice last {\n\t\t\t"
                                               "address = 127.0.3.1\n\t\t\tkey = tacng '%s'\n\t\t}\n\t}\n" % ALICEPW_TACNG, 78)):
                with self.subTest(other_realm=bool(other)):
                    with open(path, "w") as f:
                        f.write(PARSE % ("\ttacng-key = demo\n" + devices + other))
                    code, out = parse_only(path, timeout=300)
                    self.assertEqual(code, expected, out[-500:])
                    if expected:
                        self.assertIn("tacng-crypt value cannot be decrypted with the tacng-key", out)


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
@unittest.skipUnless(os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_external-mt.so")),
                     "configure builds external-mt only if it finds pthread")
class SetenvTacngMt(DaemonTestCase):
    """"setenv" of the external-mt module: the final tacng-key of the realm decrypts a tacng-crypt value."""

    CONFIG = None

    def child_env(self, value, key):
        profile = self.scratch_file("profile", "{ }")
        dump = profile + ".env"
        backend = self.scratch_file("backend.py", "import json, os, sys\nwith open(sys.argv[2], 'w') as f:\n"
                                    "    json.dump({k: v for k, v in os.environ.items() if k.startswith('TACTEST_')}, f)\n"
                                    + MT_BACKEND)
        d = self.start_daemon("""
	mavis module = external-mt {
		exec = "%s" "%s" "-u" "%s" "%s" "%s"
		setenv TACTEST_SECRET = '%s'
		setenv TACTEST_PLAIN = 'next'
	}
""" % (sys.executable, sys.executable, backend, profile, dump, literal(value)) + "\ttacng-key = %s\n" % key + BACKEND + PERMIT)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        with open(dump) as f:
            return json.load(f)

    def test_key_after_the_module(self):
        self.assertEqual(self.child_env(ALICEPW_TACNG, "demo"), {"TACTEST_SECRET": "alicepw", "TACTEST_PLAIN": "next"})

    def test_wrong_key_gives_the_value_as_written(self):
        self.assertEqual(self.child_env(ALICEPW_TACNG, "other"), {"TACTEST_SECRET": ALICEPW_TACNG, "TACTEST_PLAIN": "next"})
