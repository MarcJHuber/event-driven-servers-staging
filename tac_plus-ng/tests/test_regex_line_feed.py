"""A regex matches the whole value, also a value with a line feed; an authorization argument with a LF or CR fails.

The rule regexes were compiled with PCRE2_MULTILINE and REG_NEWLINE. Then ^
and $ match at each line, and a value with a line feed matches an anchored
rule through another line of the value.
"""

import os
import time
import unittest

from tactest import DaemonTestCase, Stub, Syslog, needs_syslog, syslog_outside

SHELL = """
	profile shell {
		script {
			if (service == shell) {
				if (cmd == "") {
					if (port =~ /^console$$/) { set priv-lvl = 15 permit }
					if (port =~ "^aux$$") { set priv-lvl = 14 permit }
					set priv-lvl = 1
					permit
				}
				if (cmd =~ /^show version$$/) permit
				if (cmd =~ "^show clock$$") permit
				if (cmd =~ /^ping /) permit
				deny
			}
		}
	}
	user alice {
		password login = clear alicepw
	}
	ruleset {
		rule { script { profile = shell permit } }
	}
"""


class CommandWithLineFeed(DaemonTestCase):
    """A cmd or cmd-arg value with a LF or CR fails; before, a LF let an anchored rule match the next line."""

    CONFIG = SHELL

    def author(self, *args):
        return self.connect().author("alice", ["service=shell", *args]).status_name

    def test_pcre2_rule_does_not_match_the_second_line(self):
        self.assertEqual(self.author("cmd=configure", "cmd-arg=terminal\nshow version"), "FAIL")

    def test_posix_rule_does_not_match_the_second_line(self):
        self.assertEqual(self.author("cmd=configure", "cmd-arg=terminal\nshow clock"), "FAIL")

    def test_line_feed_after_a_permitted_prefix(self):
        """/^ping / matches the first line; only the refusal of the LF stops the second one."""
        self.assertEqual(self.author("cmd=ping", "cmd-arg=x\nreload"), "FAIL")

    def test_carriage_return_after_a_permitted_prefix(self):
        self.assertEqual(self.author("cmd=ping", "cmd-arg=x\rreload"), "FAIL")

    def test_line_feed_in_the_cmd_value(self):
        self.assertEqual(self.author("cmd=ping x\nreload"), "FAIL")

    def test_line_feed_in_another_argument(self):
        """MAVIS gets the arguments as lines of ARGS: a LF in any argument is refused."""
        self.assertEqual(self.author("cmd=ping", "cmd-arg=x", "x=1\ncmd=reload"), "FAIL")

    def test_commands_without_line_feed_match_as_before(self):
        self.assertEqual(self.author("cmd=show", "cmd-arg=version"), "PASS_ADD")
        self.assertEqual(self.author("cmd=show", "cmd-arg=clock"), "PASS_ADD")
        self.assertEqual(self.author("cmd=ping", "cmd-arg=x"), "PASS_ADD")
        self.assertEqual(self.author("cmd=show", "cmd-arg=version", "cmd-arg=x"), "FAIL")
        self.assertEqual(self.author("cmd=configure", "cmd-arg=terminal"), "FAIL")

    @needs_syslog
    @unittest.skipIf(os.environ.get("TACTEST_DEBUG"), "with a debug mask, the worker logs to stderr")
    def test_refusal_is_logged(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(self.CONFIG)
        with d.connect() as c:
            self.assertEqual(c.author("alice", ["service=shell", "cmd=ping", "cmd-arg=x\nreload"]).status_name, "FAIL")
        text = b" Error: Illegal arg from NAS: argument 3 has a line feed or carriage return"
        # the daemon logs before it sends the reply
        deadline = time.monotonic() + 5
        while not any(text in m for m in log.messages) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(any(text in m for m in log.messages), log.messages)


class PortWithLineFeed(DaemonTestCase):
    """^ and $ anchor the whole value: also the port, which can have a line feed."""

    CONFIG = SHELL

    def priv_lvl(self, port):
        r = self.connect().author("alice", ["service=shell", "cmd="], port=port)
        self.assertEqual(r.status_name, "PASS_ADD", r)
        return r.args

    def test_pcre2_rule_does_not_match_the_second_line(self):
        self.assertEqual(self.priv_lvl("tty1\nconsole"), ["priv-lvl=1"])

    def test_posix_rule_does_not_match_the_second_line(self):
        self.assertEqual(self.priv_lvl("tty1\naux"), ["priv-lvl=1"])

    def test_pcre2_dollar_does_not_match_before_a_last_line_feed(self):
        self.assertEqual(self.priv_lvl("console\n"), ["priv-lvl=1"])

    def test_posix_dollar_does_not_match_before_a_last_line_feed(self):
        self.assertEqual(self.priv_lvl("aux\n"), ["priv-lvl=1"])

    def test_ports_without_line_feed_match_as_before(self):
        self.assertEqual(self.priv_lvl("console"), ["priv-lvl=15"])
        self.assertEqual(self.priv_lvl("aux"), ["priv-lvl=14"])
        self.assertEqual(self.priv_lvl("tty1"), ["priv-lvl=1"])


class MavisConditionWithLineFeed(DaemonTestCase):
    """A MAVIS script condition with an anchored regex does not match a user name through its second line."""

    CONFIG = Stub.module(childs=(1, 1), script="""		script in {
			if ($$USER =~ /^admin$$/) set $$CUSTOM_0 = "pcre2"
			if ($$USER =~ "^admin$$") set $$CUSTOM_1 = "posix"
			if ($$USER =~ /(?m)^admin$$/) set $$CUSTOM_2 = "lines"
			if ($$USER =~ "(^|\\n)admin(\\n|$$)") set $$CUSTOM_3 = "posix lines"
		}""") + """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
"""

    def matched(self, user):
        stub = Stub(self.daemon)
        before = stub.count()
        self.connect().pap(user, "pw")
        entries = stub.requests()[before:]
        self.assertEqual(len(entries), 1, entries)
        return entries[0]["custom"]

    def test_user_with_a_line_feed(self):
        """(?m), or a LF in a POSIX regex, matches at each line again."""
        self.assertEqual(self.matched("guest\nadmin"), [None, None, "lines", "posix lines"])

    def test_user_with_a_last_line_feed(self):
        self.assertEqual(self.matched("admin\n"), [None, None, "lines", "posix lines"])

    def test_user_without_line_feed_matches_as_before(self):
        self.assertEqual(self.matched("admin"), ["pcre2", "posix", "lines", "posix lines"])
        self.assertEqual(self.matched("guest"), [None, None, None, None])


class MavisArgsLines(DaemonTestCase):
    """MAVIS gets the authorization arguments as the lines of ARGS; (?m) or a LF in a POSIX regex matches one line."""

    CONFIG = Stub.module(childs=(1, 1), script="""		script in {
			if ($$ARGS =~ /(?m)^cmd-arg=clock$$/) set $$CUSTOM_0 = "pcre2 lines"
			if ($$ARGS =~ "(^|\\n)cmd-arg=clock(\\n|$$)") set $$CUSTOM_1 = "posix lines"
			if ($$ARGS =~ /^cmd-arg=clock$$/) set $$CUSTOM_2 = "pcre2"
			if ($$ARGS =~ "^cmd-arg=clock$$") set $$CUSTOM_3 = "posix"
		}""") + """
	user backend = mavis
"""

    def test_args_lines(self):
        stub = Stub(self.daemon)
        stub.set(users={"alice": {"password": "pw"}})
        self.connect().author("alice", ["service=shell", "cmd=show", "cmd-arg=clock"])
        entries = stub.requests(type="INFO")
        self.assertEqual(len(entries), 1, entries)
        self.assertEqual(entries[0]["custom"], ["pcre2 lines", "posix lines", None, None])
