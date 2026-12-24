"""The messages of report() escape the user name as the log formats do.

report() wrote the user name of a request as it came: a line feed in the name started a new line in the
syslog message and in the debug output. Now report() escapes its message as the log formats escape a
field (mavis/libmavis.c ememcpy()): a control character becomes \\ooo (octal) and a backslash becomes \\\\.
The colors of the debug output to a terminal come from the rows without client data (report_escaped()) only.
"""

import os
import pty
import threading
import time
import unittest

from tactest import DaemonTestCase, Stub, Syslog, needs_loopback_net, needs_syslog, syslog_outside
from test_radius import DICTIONARY, NAS, SECRET

USER = "eve\\x\nforged row"
ESCAPED = "eve\\\\x\\012forged row"
RED = "\x1b[1;31m"   # a color sequence of the daemon


class Terminal:
    """A pty for the stderr of a daemon: Daemon(preexec_fn=terminal.attach); text holds what the daemon wrote."""

    def __init__(self, test):
        self.master, self.slave = pty.openpty()
        self.chunks = []
        self.reader = threading.Thread(target=self._read)
        self.reader.start()
        test.addCleanup(os.close, self.master)
        test.addCleanup(self.reader.join)
        test.addCleanup(self.started)     # also when the test fails before started(): the reading must end

    def attach(self):
        os.dup2(self.slave, 2)

    def started(self):
        """After the start: the daemon has the only descriptors of the pty, so the reading ends with the daemon."""
        if self.slave is not None:
            os.close(self.slave)
            self.slave = None

    def _read(self):
        while True:
            try:
                chunk = os.read(self.master, 1 << 16)
            except OSError:     # EIO: no process has the pty open any more
                return
            if not chunk:
                return
            self.chunks.append(chunk)

    def wait(self, text, timeout=5.0):
        deadline = time.monotonic() + timeout
        while text not in self.text and time.monotonic() < deadline:
            time.sleep(0.05)
        return self.text

    @property
    def text(self):
        return b"".join(self.chunks).decode("utf-8", "replace")

MAVIS = Stub.module(childs=(1, 1)) + f"""
	include = "{DICTIONARY}"
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {{ rule {{ script {{ permit }} }} }}
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
	}}
"""


class SyslogMessage(DaemonTestCase):
    """The login row and the MAVIS lookup of a TACACS+ or RADIUS login log what the client sent to syslog."""

    CONFIG = None

    def check(self, log, prefix, row):
        """Wait for row in a message; no message with prefix has a line feed."""
        deadline = time.monotonic() + 5
        while not any(row in m for m in log.messages) and time.monotonic() < deadline:
            time.sleep(0.05)
        rows = [m for m in log.messages if prefix in m]
        self.assertTrue(rows, log.messages)
        self.assertFalse([m for m in rows if b"\n" in m], rows)
        self.assertTrue(any(row in m for m in rows), rows)

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_login_row(self):
        """The user name, the remote address text and the port of a TACACS+ login."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon()
        with d.connect() as c:
            self.assertEqual(c.pap(USER, "pw", port="tty\n1", rem_addr="nac\n2").status_name, "FAIL")
        self.check(log, b"login for 'eve", b"pap login for '%s' from nac\\0122 on tty\\0121 failed" % ESCAPED.encode())

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_tacacs_mavis_lookup(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(MAVIS)
        Stub(d).set(users={"alice": {"password": "pw"}})
        with d.connect() as c:
            self.assertEqual(c.pap(USER, "pw").status_name, "FAIL")
        self.check(log, b"looking for user eve", b"looking for user %s in MAVIS backend" % ESCAPED.encode())

    @needs_syslog
    @needs_loopback_net
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_radius_mavis_lookup(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(MAVIS)
        Stub(d).set(users={"alice": {"password": "pw"}})
        with d.radius(SECRET, source=NAS, tcp=True) as c:
            self.assertEqual(c.access_request(USER, "pw", message_authenticator=True).code_name, "Access-Reject")
        self.check(log, b"looking for user eve", b"looking for user %s in MAVIS backend" % ESCAPED.encode())
        self.check(log, b"login for 'eve", b"login for '%s'" % ESCAPED.encode())


class DebugOutput(DaemonTestCase):
    """The debug output to a file ("debug redirect") and to stderr ("-d ... -D") has one line for each message."""

    CONFIG = None

    def wait_text(self, path, text):
        deadline = time.monotonic() + 5
        while True:
            with open(path, errors="replace") as f:
                content = f.read()
            if text in content or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertIn(text, content)
        return content

    def check(self, path):
        content = self.wait_text(path, "looking for user %s realm default" % ESCAPED)
        self.assertFalse([line for line in content.splitlines() if line.startswith("forged row")], content)

    def login(self, d):
        with d.connect() as c:
            self.assertEqual(c.pap(USER, "pw").status_name, "FAIL")

    def test_debug_redirect(self):
        d = self.start_daemon('\tdebug redirect = "$tmp/report.log"\n\tdebug = AUTHEN\n')
        self.login(d)
        self.check(os.path.join(d.tmp, "report.log"))

    def test_packet_dump_octal(self):
        """The packet dump (escape_string()) gives the octal value of a byte above 0x7f: a C1 control and U+2028 in UTF-8."""
        d = self.start_daemon('\tdebug redirect = "$tmp/report.log"\n\tdebug = PACKET\n')
        with d.connect() as c:
            self.assertEqual(c.pap("eve\u009bx\u2028y", "pw").status_name, "FAIL")
        self.wait_text(os.path.join(d.tmp, "report.log"), "user (len: 10): eve\\302\\233x\\342\\200\\250y")

    @needs_loopback_net
    def test_radius_packet_dump(self):
        """The RADIUS packet dump escapes a string attribute as the log formats do (ememcpy()), not with C escapes."""
        d = self.start_daemon(MAVIS + '\tdebug redirect = "$tmp/report.log"\n\tdebug = PACKET\n')
        Stub(d).set(users={"alice": {"password": "pw"}})
        with d.radius(SECRET, source=NAS, tcp=True) as c:
            self.assertEqual(c.access_request(USER, "pw", message_authenticator=True).code_name, "Access-Reject")
        content = self.wait_text(os.path.join(d.tmp, "report.log"), "User-Name=%s" % ESCAPED)
        self.assertNotIn("eve\\\\x\\nforged", content)
        self.assertFalse([line for line in content.splitlines() if line.startswith("forged row")], content)

    def test_debug_stderr(self):
        d = self.start_daemon(debug=4)
        self.login(d)
        self.check(d.stderr_path)

    def test_terminal(self):
        """On a terminal, the packet dump keeps its colors, and a color sequence in the user name is escaped."""
        terminal = Terminal(self)
        d = self.start_daemon(debug=4 | 32, preexec_fn=terminal.attach)
        terminal.started()
        with d.connect() as c:
            self.assertEqual(c.pap(RED + USER, "pw").status_name, "FAIL")
        row = "looking for user \\033[1;31m%s realm default" % ESCAPED
        text = terminal.wait(row)
        self.assertIn(row, text)
        self.assertIn("\x1b[1;32m---<start packet>---\x1b[1;0m", text)
        # report_string() escapes the value as before (escape_string()), and only once
        self.assertIn("\x1b[1;31muser\x1b[1;0m (len: %d): \x1b[1;34m\\033[1;31meve\\\\x\\nforged row\x1b[1;0m" % len((RED + USER).encode()), text)
        self.assertNotIn(RED + "eve", text)
        self.assertFalse([line for line in text.splitlines() if line.startswith("forged row")], text)
