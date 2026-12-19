"""A multi-line attribute value gives one attribute per line, each with only its own line."""

import os
import unittest

from tactest import SOURCE, DaemonTestCase, Stub, needs_loopback_net, radius

SHELL = ["service=shell", "cmd="]


class ConfigMultiLine(DaemonTestCase):
    """A "set" or "add" value with "\\n" in the configuration."""

    CONFIG = r"""
	profile mandatory { script { set route = "192.168.100.0/24 10.0.0.1\n10.1.0.0/16\n\n1" permit } }
	profile additional { script { add route = "192.168.100.0/24 10.0.0.1\n10.1.0.0/16" permit } }
	profile numbered { script { set "route#%%d" = "192.168.100.0/24 10.0.0.1\n10.1.0.0/16" permit } }
	profile numberedadd { script { add "route#%%d" = "192.168.100.0/24 10.0.0.1\n10.1.0.0/16" permit } }
	profile fromzero { script { set "route#%%n" = "192.168.100.0/24 10.0.0.1\n10.1.0.0/16\n" permit } }
	user mandatory { password login = clear pw }
	user additional { password login = clear pw }
	user numbered { password login = clear pw }
	user numberedadd { password login = clear pw }
	user fromzero { password login = clear pw }
	ruleset {
		rule { script {
			if (user == mandatory) { profile = mandatory permit }
			if (user == additional) { profile = additional permit }
			if (user == numbered) { profile = numbered permit }
			if (user == numberedadd) { profile = numberedadd permit }
			if (user == fromzero) { profile = fromzero permit }
		} }
	}
"""

    def test_set(self):
        r = self.connect().author("mandatory", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            (
                "PASS_ADD",
                [
                    "route=192.168.100.0/24 10.0.0.1",
                    "route=10.1.0.0/16",
                    "route=",
                    "route=1",
                ],
            ),
            r,
        )

    def test_add(self):
        r = self.connect().author("additional", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            ("PASS_ADD", ["route*192.168.100.0/24 10.0.0.1", "route*10.1.0.0/16"]),
            r,
        )

    def test_numbered(self):
        r = self.connect().author("numbered", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            ("PASS_ADD", ["route#1=192.168.100.0/24 10.0.0.1", "route#2=10.1.0.0/16"]),
            r,
        )

    def test_numbered_add(self):
        r = self.connect().author("numberedadd", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            ("PASS_ADD", ["route#1*192.168.100.0/24 10.0.0.1", "route#2*10.1.0.0/16"]),
            r,
        )

    def test_numbered_from_zero(self):
        r = self.connect().author("fromzero", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            ("PASS_ADD", ["route#0=192.168.100.0/24 10.0.0.1", "route#1=10.1.0.0/16"]),
            r,
        )


class BackendMultiLine(DaemonTestCase):
    """Each line of the RARGS of the back-end is one attribute."""

    CONFIG = (
        Stub.module(
            childs=(1, 1),
            script=r"""
		script out {
			if ($$TACTYPE == INFO) {
				set $$VERDICT = "TRUE"
				set $$RARGS = "route=192.168.100.0/24 10.0.0.1\nidletime=5\nacl+7\nacl+8"
			}
		}""",
        )
        + """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {
		rule { script { permit } }
	}
"""
    )

    def setUp(self):
        super().setUp()
        Stub(self.daemon).set(users={"bob": {"password": "bobpw"}})

    def test_rargs(self):
        r = self.connect().author("bob", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            (
                "PASS_ADD",
                ["route=192.168.100.0/24 10.0.0.1", "idletime=5", "acl*7", "acl*8"],
            ),
            r,
        )


class Autonumber(DaemonTestCase):
    """Each numbered attribute name has its own counter."""

    CONFIG = r"""
	profile numbered { script {
		set "aa#%%d" = "x"
		set "bb#%%d" = "y"
		set "bb#%%d" = "z"
		set "aa#%%d" = "w"
		permit
	} }
	profile lengths { script {
		set "a#%%d" = "x"
		set "attribute-with-a-long-name#%%d" = "y"
		set "cc#%%d-tail#%%d" = "z"
		set "cc#%%d" = "w"
		set "a#%%n" = "v"
		permit
	} }
	user alice { password login = clear pw }
	user bob { password login = clear pw }
	ruleset {
		rule { script {
			if (user == bob) { profile = lengths permit }
			profile = numbered permit
		} }
	}
"""

    def test_names_of_other_length(self):
        r = self.connect().author("bob", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            (
                "PASS_ADD",
                [
                    "a#1=x",
                    "attribute-with-a-long-name#1=y",
                    "cc#%d-tail#1=z",
                    "cc#1=w",
                    "a#0=v",
                ],
            ),
            r,
        )

    def test_separate_counters(self):
        r = self.connect().author("alice", SHELL)
        self.assertEqual(
            (r.status_name, r.args),
            ("PASS_ADD", ["aa#1=x", "bb#1=y", "bb#2=z", "aa#2=w"]),
            r,
        )


@needs_loopback_net
class RadiusAutonumber(DaemonTestCase):
    """RADIUS: two numbered attributes with names of the same length count separately."""

    CONFIG = (
        '\tinclude = "'
        + os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg")
        + '"\n'
        + r"""
	device radius-nas {
		address = 127.0.0.6
		key = tactest
		radius.key = radsecret
	}
	user alice {
		password login = clear alicepw
		password pap = login
	}
	profile numbered { script {
		set radius[Reply-Message] = "aa#%%d=x"
		set radius[Reply-Message] = "bb#%%d=y"
		set radius[Reply-Message] = "bb#%%d=z"
		permit
	} }
	ruleset {
		rule { script { profile = numbered permit } }
	}
"""
    )
    UDP = True

    def test_separate_counters(self):
        r = self.radius("radsecret", source="127.0.0.6").access_request(
            "alice", "alicepw", message_authenticator=True
        )
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"aa#1=x", b"bb#1=y", b"bb#2=z"])


if __name__ == "__main__":
    unittest.main()
