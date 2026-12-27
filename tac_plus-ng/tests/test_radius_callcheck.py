"""RADIUS: Access-Request with Service-Type = Call-Check (10).

A NAS sends Call-Check for MAC authentication bypass (MAB) and for
caller ID checks. The daemon handles these requests as other PAP
requests: it checks User-Name and User-Password against the user, and it
does not need a Calling-Station-Id.

In a realm with endpoints, a Call-Check request with a MAC address in
Calling-Station-Id is a MAB request: the daemon looks for the endpoint
of that MAC address, locally or in the MAVIS backend.
"""

import glob
import html
import os
import re
import shutil
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from tactest import SOURCE, DaemonTestCase, Stub, needs_loopback_net, radius
from tactest.daemon import parse_only, scratch_dir
from test_radius import DICTIONARY, NAS, SECRET

SERVICE_TYPE = 6
CALL_CHECK = struct.pack("!I", 10)
CALLING_STATION_ID = 31
MAB_USER = "112233445566"

DEVICE = f"""
	include = "{DICTIONARY}"
	device radius-nas {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
	}}
"""

POLICY = """
	profile radius {
		script {
			if (aaa.protocol == radius) {
				set radius[Reply-Message] = "welcome"
				permit
			}
			if (service == shell) permit
		}
	}
	ruleset {
		rule { script { profile = radius permit } }
	}
"""


def call_check(client, user, password, calling_station_id=None):
    attributes = [(SERVICE_TYPE, CALL_CHECK)]
    if calling_station_id is not None:
        attributes.append((CALLING_STATION_ID, calling_station_id))
    return client.access_request(user, password, attributes=attributes, message_authenticator=True)


class CallCheckCase(DaemonTestCase):
    """RADIUS/TCP from the NAS address."""

    CONFIG = None

    def radius(self, secret, **kw):
        kw.setdefault("source", NAS)
        kw.setdefault("tcp", True)
        return super().radius(secret, **kw)


MAC = "11:22:33:44:55:66"
AGGREGATE = "\taggregate endpoint = 11:22:33:00:00:00/FF:FF:FF:00:00:00\n"
TUNNEL_TYPE = 64
TUNNEL_MEDIUM_TYPE = 65
TUNNEL_PRIVATE_GROUP_ID = 81

BACKEND = """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
"""

PERMIT = """
	ruleset {
		rule { script { permit } }
	}
"""


def vlan_profile(vlan):
    return """profile {
		script {
			set radius[Tunnel-Type] = VLAN
			set radius[Tunnel-Medium-Type] = IEEE-802
			set radius[Tunnel-Private-Group-ID] = "%s"
			permit
		}
	}""" % vlan


def mab(client, mac=MAC, user=None):
    """MAB as a NAS sends it: User-Name = User-Password = the MAC without separators."""
    if user is None:
        user = mac.replace(":", "")
    return call_check(client, user, user, mac)


@needs_loopback_net
class LocalUsers(CallCheckCase):
    CONFIG = DEVICE + f"""
	user alice {{
		password login = clear alicepw
		password pap = login
	}}
	user {MAB_USER} {{
		password login = clear {MAB_USER}
		password pap = login
	}}
""" + POLICY

    def test_call_check_without_calling_station_id(self):
        """A Call-Check request without a Calling-Station-Id gets the reply of the PAP check.

        The worker must stay alive. The harness checks the worker after the test.
        """
        r = call_check(self.radius(SECRET), "alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])
        r = call_check(self.radius(SECRET), "alice", "wrong")
        self.assertEqual(r.code_name, "Access-Reject", r)

    def test_mab_user_configured_as_user(self):
        """MAB for a MAC that is configured as a user gets Access-Accept.

        The NAS sends User-Name = User-Password = the MAC address, and the
        MAC address in the Cisco format in Calling-Station-Id.
        """
        r = call_check(self.radius(SECRET), MAB_USER, MAB_USER, "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])

    def test_call_check_with_a_telephone_number(self):
        """A Call-Check request with a telephone number in Calling-Station-Id gets the reply of the PAP check."""
        r = call_check(self.radius(SECRET), "alice", "alicepw", "+1 555 0100")
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = call_check(self.radius(SECRET), "alice", "wrong", "+1 555 0100")
        self.assertEqual(r.code_name, "Access-Reject", r)


@needs_loopback_net
class MavisUsers(CallCheckCase):
    CONFIG = Stub.module() + DEVICE + """
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	mavis cache timeout = 60
""" + POLICY

    def test_mab_user_in_the_backend(self):
        """MAB for a MAC that the backend knows as a user gets Access-Accept after a backend AUTH request."""
        stub = Stub(self.daemon)
        stub.set(users={MAB_USER: {"password": MAB_USER}})
        r = call_check(self.radius(SECRET), MAB_USER, MAB_USER, "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests(user=MAB_USER)], [("AUTH", "ACK")])

    def test_rejected_call_check_adds_no_cached_user(self):
        """A Call-Check request that the backend rejects adds no user to the cache.

        The backend rejects AUTH and INFO for alice and accepts all other
        requests. A later TACACS+ authorization for alice must ask the
        backend again and fail.
        """
        stub = Stub(self.daemon)
        stub.set(result={"alice:AUTH": "NAK", "alice:INFO": "NOTFOUND", "*": "ACK"})
        r = call_check(self.radius(SECRET), "alice", "alicepw", "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Reject", r)
        before = stub.count(type="INFO", user="alice")
        a = self.connect().author("alice", ["service=shell", "cmd="])
        self.assertEqual(a.status_name, "FAIL", a)
        self.assertEqual(stub.count(type="INFO", user="alice"), before + 1)


@needs_loopback_net
class MabWithTheDefaultEndpointBackend(CallCheckCase):
    """A realm with "user backend = mavis" and an endpoint, but no "endpoint backend": the manual gives local."""

    CONFIG = Stub.module() + DEVICE + """
	user backend = mavis
	endpoint 00:00:00:00:00:09 { }
""" + PERMIT

    def test_mab_for_an_unknown_mac_asks_no_backend(self):
        """MAB for an unknown MAC gets Access-Reject without a backend request, and the worker stays alive."""
        stub = Stub(self.daemon)
        stub.set(result={"MAB": "ACK"})
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Reject", r)
        self.assertEqual(stub.requests(type="MAB"), [])


@needs_loopback_net
class EndpointAndGroupList(CallCheckCase):
    """The same MAC in an endpoint block without "member" and in the endpoint list of a group."""

    CONFIG = DEVICE + f"""
	endpoint {MAC} {{
		{vlan_profile(1234)}
	}}
	group g {{ endpoint = {MAC} }}
	profile group-profile {{ script {{ set radius[Tunnel-Private-Group-ID] = "999" permit }} }}
	ruleset {{
		rule {{ script {{ if (group == g) {{ profile = group-profile permit }} }} }}
	}}
"""

    def test_endpoint_without_member_in_a_group_list(self):
        """Each Call-Check for the MAC gets Access-Accept with the VLAN of the endpoint block."""
        for i in range(2):
            with self.subTest(request=i):
                r = mab(self.radius(SECRET))
                self.assertEqual(r.code_name, "Access-Accept", r)
                self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])


@needs_loopback_net
class MavisUsersWithLocalEndpoints(CallCheckCase):
    """MAVIS users in a realm with local endpoints."""

    CONFIG = Stub.module() + DEVICE + BACKEND + """
	endpoint backend = local
	endpoint 00:00:00:00:00:09 { }
""" + POLICY

    def test_call_check_without_a_mac_gets_the_pap_check(self):
        """A Call-Check request without a MAC in Calling-Station-Id gets the reply of the PAP check of the backend."""
        stub = Stub(self.daemon)
        stub.set(users={"alice": {"password": "alicepw"}})
        for csid in (None, "+1 555 0100"):
            with self.subTest(calling_station_id=csid):
                r = call_check(self.radius(SECRET), "alice", "alicepw", csid)
                self.assertEqual(r.code_name, "Access-Accept", r)
                self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK")] * 2)


@needs_loopback_net
class GroupEndpointListOnly(CallCheckCase):
    """Endpoints only in the endpoint list of a group, the second way of the manual."""

    CONFIG = DEVICE + f"""
	group g {{ endpoint = {MAC} }}
	profile group-profile {{ script {{ set radius[Tunnel-Private-Group-ID] = "77" permit }} }}
	ruleset {{
		rule {{ script {{ if (group == g) {{ profile = group-profile permit }} }} }}
	}}
"""

    def test_mab_for_a_mac_in_a_group_list(self):
        """MAB for a MAC in the endpoint list of a group gets Access-Accept with the profile of the group rule."""
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"77"])


@needs_loopback_net
class TaggedAttributes(CallCheckCase):
    """RADIUS attributes with a tag suffix (RFC 2868) in an endpoint profile."""

    CONFIG = DEVICE + f"""
	endpoint {MAC} {{
		profile {{
			script {{
				set radius[Tunnel-Type:1] = VLAN
				set radius[Tunnel-Medium-Type:1] = IEEE-802
				set radius[Tunnel-Private-Group-ID:1] = "1234"
				permit
			}}
		}}
	}}
""" + PERMIT

    def test_tag_is_sent(self):
        """The tag is the first byte of a string attribute and the high byte of an integer attribute."""
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_TYPE), [b"\x01\x00\x00\x0d"])
        self.assertEqual(r.get(TUNNEL_MEDIUM_TYPE), [b"\x01\x00\x00\x06"])
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"\x01" + b"1234"])


@needs_loopback_net
class TaggedAttributeDebug(CallCheckCase):
    """The ACL debug output gives the tag of a string attribute once escaped, as rad_attr_val_dump() does."""

    CONFIG = '\tdebug redirect = "$tmp/report.log"\n\tdebug = ACL\n' + TaggedAttributes.CONFIG

    def test_tag_in_the_debug_output(self):
        self.assertEqual(mab(self.radius(SECRET)).code_name, "Access-Accept")
        path = os.path.join(self.daemon.tmp, "report.log")
        deadline = time.monotonic() + 5
        while True:
            with open(path, errors="replace") as f:
                content = f.read()
            if "Tunnel-Private-Group-ID" in content or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertIn("set 'Tunnel-Private-Group-ID=\\0011234'", content)


@needs_loopback_net
class CallCheckLog(CallCheckCase):
    """The authentication log gives the result of a MAB request: the answer of the backend or the deny of the profile."""

    CONFIG = Stub.module() + DEVICE + """
	radius.access log = authentication
	log result {
		destination = "$tmp/result.log"
		radius.access format = "$${user} $${result}"
	}
	radius.access log = result
	endpoint backend = mavis
	endpoint 00:00:00:00:00:09 {
		profile { script { deny } }
	}
""" + PERMIT

    def logged(self, result, mac, reply=3):
        """The text of the log line of a MAB request for mac, from the Calling-Station-Id on."""
        stub = Stub(self.daemon)
        stub.set(result={"MAB": result})
        r = mab(self.radius(SECRET), mac)
        self.assertEqual(r.code, reply, r)
        key = "\t%s\t\tradius call check " % mac
        log = self.wait_log("authentication", key)
        return log[log.index(key) + len(key):].split("\t")[0]

    def test_backend_nak(self):
        """A NAK of the backend is logged as "failed", not as "no such user"."""
        self.assertEqual(self.logged("NAK", "00:00:00:00:00:01"), "failed")

    def test_backend_error(self):
        """An ERROR of the backend is logged as a backend error, and the reply is Protocol-Error (52)."""
        self.assertEqual(self.logged("ERROR", "00:00:00:00:00:02", 52), "failed (backend error)")

    def test_result_of_a_backend_error(self):
        """The result of a backend ERROR in the log is "error", as for other RADIUS requests."""
        self.logged("ERROR", "00:00:00:00:00:04", 52)
        log = self.wait_log("result", "000000000004 ")
        self.assertIn("000000000004 error\n", log)

    def test_backend_notfound(self):
        """A MAC that the backend does not know is logged as "no such user"."""
        self.assertEqual(self.logged("NOTFOUND", "00:00:00:00:00:03"), "failed (no such user)")

    def test_profile_deny(self):
        """The deny of the endpoint profile is logged as a deny, not with the hint of the access check."""
        self.assertEqual(self.logged("ACK", "00:00:00:00:00:09"), "denied by ACL")


def _crc32_table():
    """The table of crc32_update() (misc/crc32.c): CRC-32 with polynomial 0x04C11DB7, highest bit first."""
    table = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ (0x04C11DB7 if c & 0x80000000 else 0)) & 0xFFFFFFFF
        table.append(c)
    return table


CRC32_TABLE = _crc32_table()


def same_crc32(name):
    """A printable name of the same length as name whose crc32_update() bytes differ, but give the same CRC.

    crc32_update() is linear: for two strings of the same length, the CRC after the same bytes before and
    after them is the same if the CRC of their XOR, from 0, is 0. The last 4 bytes of the XOR set that CRC
    to 0 (each step back, the low byte of the value gives the table entry).
    """
    low = {t & 0xFF: k for k, t in enumerate(CRC32_TABLE)}
    for n in range(256 ** 3):
        head = bytes(b ^ ((n >> (8 * i)) & 0xFF) for i, b in enumerate(name.encode()[:-4]))
        r = 0
        for b in bytes(x ^ y for x, y in zip(head, name.encode())):
            r = ((r << 8) ^ CRC32_TABLE[((r >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
        ks, t = [], 0
        for _ in range(4):
            k = low[t & 0xFF]
            ks.insert(0, k)
            t = (t ^ CRC32_TABLE[k]) >> 8
        tail = []
        for k in ks:
            tail.append(k ^ (r >> 24))
            r = ((r << 8) ^ CRC32_TABLE[k]) & 0xFFFFFFFF
        assert r == 0
        other = head + bytes(d ^ b for d, b in zip(tail, name.encode()[-4:]))
        if other != name.encode() and all(0x21 <= b < 0x7F for b in other):
            return other.decode()
    raise AssertionError("no printable name")


@needs_loopback_net
class RuleOnTheOriginalUserName(CallCheckCase):
    """A rule on "user.original" for MAB requests with other User-Names from one MAC on one connection."""

    CONFIG = DEVICE + f"""
	endpoint {MAC} {{ }}
	ruleset {{
		rule {{ script {{ if (user.original == allowed) permit deny }} }}
	}}
"""

    def test_each_user_name_gets_its_own_result(self):
        """The ruleset result of User-Name "allowed" is not the result of User-Name "other" with the same MAC."""
        client = self.radius(SECRET)
        r = call_check(client, "allowed", "allowed", MAC)
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = call_check(client, "other", "other", MAC)
        self.assertEqual(r.code_name, "Access-Reject", r)
        r = call_check(client, "allowed", "allowed", MAC)
        self.assertEqual(r.code_name, "Access-Accept", r)

    def test_same_crc32(self):
        """Two User-Names with the same CRC32 of the key fields get their own results."""
        other = same_crc32("allowed")
        self.assertNotEqual(other, "allowed")
        client = self.radius(SECRET)
        r = call_check(client, "allowed", "allowed", MAC)
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = call_check(client, other, other, MAC)
        self.assertEqual(r.code_name, "Access-Reject", (other, r))

    def test_field_boundaries(self):
        """User-Name "allowed-" with "11:22..." and User-Name "allowed" with "-11:22..." are two keys: the same bytes in a row."""
        client = self.radius(SECRET)
        r = call_check(client, "allowed-", "allowed-", MAC)
        self.assertEqual(r.code_name, "Access-Reject", r)
        r = call_check(client, "allowed", "allowed", "-" + MAC)
        self.assertEqual(r.code_name, "Access-Accept", r)


@needs_loopback_net
class RuleOnTheUserNameOfAnAlias(CallCheckCase):
    """A rule on "user" for PAP requests as a user and as its alias on one connection."""

    CONFIG = DEVICE + """
	user alice {
		alias = bob
		password login = clear pw
		password pap = login
	}
	profile ok { script { permit } }
	ruleset {
		rule { script { if (user == alice) { profile = ok permit } deny } }
	}
"""

    def test_alias_and_user_get_their_own_results(self):
        client = self.radius(SECRET)
        r = client.access_request("bob", "pw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Reject", r)
        r = client.access_request("alice", "pw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)


@needs_loopback_net
class RewriteInTheRuleset(CallCheckCase):
    """A rewrite in the ruleset sets user.original: the result cache still finds the result of the same PAP request."""

    CONFIG = None

    def test_second_request_gets_the_cached_result(self):
        d = self.start_daemon(DEVICE + """
	rewrite other { rewrite /^nomatch$$/ x }
	user alice {
		password login = clear pw
		password pap = login
	}
	profile ok { script { permit } }
	ruleset {
		rule { script { rewrite user = other profile = ok permit } }
	}
""", debug=512)
        client = self.radius(SECRET, daemon=d)
        for i in range(2):
            with self.subTest(request=i):
                r = client.access_request("alice", "pw", message_authenticator=True)
                self.assertEqual(r.code_name, "Access-Accept", r)
        with open(d.stderr_path, errors="replace") as f:
            self.assertIn("cached: permit (profile: ok)", f.read())


# the backend authorizes a MAC itself
MAB_VERDICT = r"""
		script out {
			if ($$TACTYPE == MAB) {
				set $$VERDICT = "TRUE"
			}
		}"""


@needs_loopback_net
class MabInTheTacinfoCache(CallCheckCase):
    """tacinfo_cache above the backend, "endpoint backend = mavis", and no endpoint cache in the daemon."""

    CONFIG = None

    def start(self, script="", ruleset=PERMIT, profile=vlan_profile(1234), options=""):
        cache = scratch_dir("tacinfo-mab")
        self.addCleanup(shutil.rmtree, cache)
        d = self.start_daemon('\tmavis module = tacinfo_cache { directory = "%s" %s }\n' % (cache, options)
                              + Stub.module(childs=(1, 1), script=script)
                              + DEVICE + "\tendpoint backend = mavis\n" + ruleset)
        stub = Stub(d)
        user = MAC.replace(":", "")
        stub.set(users={user: {"profile": "{ %s }" % profile} if profile else {}}, result={"MAB": "ACK"})
        return d, stub, cache

    def test_second_mab_is_answered_from_the_cache(self):
        """The second MAB for the MAC gets the same Access-Accept from the cache file, without a backend request."""
        d, stub, _ = self.start()
        for source in ("backend", "cache"):
            with self.subTest(source=source):
                r = mab(self.radius(SECRET, daemon=d))
                self.assertEqual(r.code_name, "Access-Accept", r)
                self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("MAB", "ACK")])

    def test_endpoint_cache_timeout(self):
        """A cache file older than "endpoint cache timeout" is not an answer: the backend gets the MAB request (manual)."""
        d, stub, cache = self.start(options="endpoint cache timeout = 30")
        r = mab(self.radius(SECRET, daemon=d))
        self.assertEqual(r.code_name, "Access-Accept", r)
        (path,) = glob.glob(os.path.join(cache, "*", "*"))
        for age, requests in ((20, 1), (40, 2)):
            with self.subTest(age=age):
                t = time.time() - age
                os.utime(path, (t, t))
                r = mab(self.radius(SECRET, daemon=d))
                self.assertEqual(r.code_name, "Access-Accept", r)
                self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
                self.assertEqual(stub.count(), requests)

    def test_answer_with_a_verdict(self):
        """A MAC that the backend authorizes with VERDICT gets Access-Accept for each MAB, also if the ruleset denies.

        The endpoint has no profile, so the ruleset decides when there is no VERDICT.
        """
        d, stub, _ = self.start(MAB_VERDICT, """
	ruleset {
		rule { script { deny } }
	}
""", None)
        for i in range(2):
            with self.subTest(request=i):
                r = mab(self.radius(SECRET, daemon=d))
                self.assertEqual(r.code_name, "Access-Accept", r)
        # the cache file has no VERDICT: the answer is not kept
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("MAB", "ACK")] * 2)


@needs_loopback_net
class EndpointStatementTurnsOnMab(CallCheckCase):
    """The configuration of LocalUsers and one endpoint block: Call-Check with a MAC is MAB now (manual)."""

    CONFIG = DEVICE + f"""
	user {MAB_USER} {{
		password login = clear {MAB_USER}
		password pap = login
	}}
	endpoint 00:00:00:00:00:09 {{ }}
""" + POLICY

    def test_mac_configured_as_a_user(self):
        """MAB for a MAC that is configured as a user, but not as an endpoint, gets Access-Reject."""
        r = call_check(self.radius(SECRET), MAB_USER, MAB_USER, "11-22-33-44-55-66")
        self.assertEqual(r.code_name, "Access-Reject", r)


@needs_loopback_net
class AggregateCoversItsEndpoints(CallCheckCase):
    """An endpoint block for a MAC in the range of an aggregate does not apply (manual)."""

    CONFIG = DEVICE + AGGREGATE + f"""
	endpoint 11:22:33:00:00:00 {{
		{vlan_profile(9)}
	}}
	endpoint {MAC} {{
		{vlan_profile(1234)}
	}}
""" + PERMIT

    def test_mac_in_the_range_gets_the_base_endpoint(self):
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"9"])


class MacFormat(DaemonTestCase):
    """The MAC address formats of the manual, in the endpoint list of a group."""

    CONFIG = None

    def parse(self, mac):
        path = self.scratch_file("mac.cfg", f"""id = spawnd {{ listen = {{ port = 4949 }} }}
id = tac_plus-ng {{
	group g {{ endpoint = "{mac}" }}
}}
""")
        return parse_only(path)

    def test_formats(self):
        for mac in ("112233445566", "11:22:33:44:55:66", "11-22-33-44-55-66", "1122.3344.5566", "AABB:ccdd:EEFF", "11::22-33.4455:66"):
            with self.subTest(mac=mac):
                code, out = self.parse(mac)
                self.assertEqual(code, 0, out)
        for mac in ("11:22:33:44:55:66:", "11:22:33:44:55", "11:22:33:44:55:66:77", "11_22_33_44_55_66", "1122334455gg"):
            with self.subTest(mac=mac):
                code, out = self.parse(mac)
                self.assertGreater(code, 0, out)
                self.assertIn("Expected a mac address", out)


VENDOR_SPECIFIC = 26
JUNIPER = 2636
JUNIPER_LOCAL_USER_NAME = 1


@needs_loopback_net
class TaggedVendorAttribute(CallCheckCase):
    """A tag on a string attribute of a vendor dictionary (1-byte type and length), then a standard attribute."""

    CONFIG = DEVICE + f"""
	endpoint {MAC} {{
		profile {{
			script {{
				set radius[Juniper:Juniper-Local-User-Name:1] = "ops"
				set radius[Reply-Message] = "after"
				permit
			}}
		}}
	}}
""" + PERMIT

    def test_vendor_specific_length(self):
        """The client parses the reply: Vendor-Specific holds vendor id, sub-type, sub-length, tag and value, and Reply-Message follows."""
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual([(t, v) for t, v in r.attributes if t in (VENDOR_SPECIFIC, radius.REPLY_MESSAGE)],
                         [(VENDOR_SPECIFIC, struct.pack("!I", JUNIPER) + bytes([JUNIPER_LOCAL_USER_NAME, 6, 1]) + b"ops"),
                          (radius.REPLY_MESSAGE, b"after")])


class TagRange(DaemonTestCase):
    """Parse checks of the tag suffix."""

    CONFIG = None

    def parse(self, tag, attribute="Tunnel-Private-Group-ID", value='"1234"'):
        path = self.scratch_file("tag-%s-%s.cfg" % (attribute, tag), f"""id = spawnd {{ listen = {{ port = 4949 }} }}
id = tac_plus-ng {{
	include = "{DICTIONARY}"
	profile p {{ script {{ set radius[{attribute}:{tag}] = {value} permit }} }}
}}
""")
        return parse_only(path)

    def test_tagged_integer_above_24_bits_is_a_parse_error(self):
        """A tagged integer has 24 bits for the value (RFC 2868): a larger value is a parse error, not a value without its high byte."""
        code, out = self.parse(1, "Tunnel-Type", 0xffffff)
        self.assertEqual(code, 0, out)
        code, out = self.parse(1, "Tunnel-Type", 0x1000000)
        self.assertGreater(code, 0, out)
        self.assertIn("RADIUS value 16777216 too large for tagged attribute Tunnel-Type", out)

    def test_tag_on_an_attribute_without_tags_is_a_parse_error(self):
        """A tag on an address or time attribute is a parse error: the reply cannot hold it."""
        for attribute, value in (("Framed-IP-Address", "10.0.0.1"), ("Framed-IPv6-Address", "2001:db8::1"), ("Event-Timestamp", "1")):
            with self.subTest(attribute=attribute):
                code, out = self.parse(3, attribute, value)
                self.assertGreater(code, 0, out)
                self.assertIn("RADIUS attribute %s cannot have a tag" % attribute, out)

    def test_tag_out_of_range_is_a_parse_error(self):
        """A tag of 0 or above 31 is a parse error; a tag from 1 to 31 is accepted."""
        for tag in (1, 31):
            with self.subTest(tag=tag):
                code, out = self.parse(tag)
                self.assertEqual(code, 0, out)
        for tag in (0, 32, 40):
            with self.subTest(tag=tag):
                code, out = self.parse(tag)
                self.assertGreater(code, 0, out)

    def test_manual_example(self):
        """The first example of the section "RADIUS Call-Check" in the manual parses."""
        with open(os.path.join(SOURCE, "tac_plus-ng", "doc", "manual.xml")) as f:
            manual = f.read()
        section = manual[manual.index("<title>RADIUS Call-Check</title>"):]
        example = html.unescape(re.search(r"<screen[^>]*>(.*?)</screen>", section, re.S).group(1))
        self.assertIn("set radius[Tunnel-Type:", example)
        path = self.scratch_file("manual.cfg", f"""id = spawnd {{ listen = {{ port = 4949 }} }}
id = tac_plus-ng {{
	include = "{DICTIONARY}"
{example}
}}
""")
        code, out = parse_only(path)
        self.assertEqual(code, 0, out)


@needs_loopback_net
class MabAnswerAndStaticEndpoint(CallCheckCase):
    """A MAB answer of the backend and a static endpoint whose name is the User-Name of the request."""

    CONFIG = Stub.module() + DEVICE + """
	user backend = mavis
	endpoint backend = mavis
	endpoint 00:00:00:00:00:09 {
		%s
	}
""" % vlan_profile(9) + PERMIT

    def test_mab_answer_keeps_the_static_endpoint(self):
        """A MAB answer for User-Name 000000000009 from another MAC does not replace the static endpoint 00:00:00:00:00:09."""
        stub = Stub(self.daemon)
        stub.set(result={"MAB": "ACK"})
        r = mab(self.radius(SECRET), "00:00:00:00:00:09")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"9"])
        mab(self.radius(SECRET), "00:00:00:00:00:01", user="000000000009")
        r = mab(self.radius(SECRET), "00:00:00:00:00:09")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"9"])


@needs_loopback_net
class NulInAttributes(CallCheckCase):
    """A NUL in a string attribute: RFC 2865 section 5 gives strings no terminator."""

    CONFIG = DEVICE + f"""
	endpoint {MAC} {{
		{vlan_profile(1234)}
	}}
""" + POLICY

    def test_calling_station_id_with_a_nul_is_not_a_mac(self):
        """A Calling-Station-Id with a NUL after the 12 hex digits of an endpoint gets Access-Reject."""
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        user = MAC.replace(":", "")
        r = call_check(self.radius(SECRET), user, user, (user + "\0trailing").encode())
        self.assertEqual(r.code_name, "Access-Reject", r)


@needs_loopback_net
class MabWithoutUserName(CallCheckCase):
    """Call-Check without User-Name, with MAVIS for endpoints."""

    CONFIG = Stub.module() + DEVICE + """
	user backend = mavis
	endpoint backend = mavis
	endpoint 00:00:00:00:00:09 { }
""" + PERMIT

    def test_call_check_without_user_name_gets_a_reply(self):
        """A Call-Check request without User-Name for a MAC that is not local gets a reply."""
        stub = Stub(self.daemon)
        stub.set(result={"MAB": "ACK"})
        req = radius.Packet(radius.ACCESS_REQUEST)
        req.attributes = [(SERVICE_TYPE, CALL_CHECK), (CALLING_STATION_ID, MAC.encode())]
        r = self.radius(SECRET, timeout=3.0).exchange(req, message_authenticator=True)
        self.assertIn(r.code_name, ("Access-Accept", "Access-Reject"), r)


def wait_until(fn, timeout=10.0):
    """fn() once it is true, else None after timeout: a wait for an event, not a pause."""
    deadline = time.monotonic() + timeout
    while not (value := fn()) and time.monotonic() < deadline:
        time.sleep(0.02)
    return value


@needs_loopback_net
class MabFailAndTheAckOfAnotherSession(CallCheckCase):
    """Two Call-Check sessions for the same MAC wait for MAB answers; the first one gets FAIL after the second got ACK."""

    # two children: the held answer of session A does not stop the answer of session B
    CONFIG = Stub.module(childs=(2, 2)) + DEVICE + """
	user backend = mavis
	endpoint backend = mavis
	mavis cache timeout = 60
	endpoint 00:00:00:00:00:09 { }
""" + PERMIT

    def test_mab_fail_is_not_replaced_by_the_cached_ack(self):
        """Session A gets Access-Reject for its FAIL, also when the ACK of session B put the MAC in the cache before."""
        stub = Stub(self.daemon)
        user = MAC.replace(":", "")
        profile = {user: {"profile": "{ %s }" % vlan_profile(1234)}}
        stub.set(users=profile, result={"MAB": "NAK"}, hold=1)
        with ThreadPoolExecutor(1) as pool:
            a = pool.submit(mab, self.radius(SECRET))
            self.assertTrue(wait_until(lambda: stub.requests()), "the backend did not get the MAB request of A")
            # the answer of B: ACK, not held; the child of A keeps the FAIL until the release
            stub.set(users=profile, result={"MAB": "ACK"})
            b = mab(self.radius(SECRET))
            self.assertEqual(b.code_name, "Access-Accept", b)
            self.assertEqual(b.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
            self.assertFalse(a.done(), "A got a reply before the backend answered A")
            stub.release(1)
            r = a.result()
        journal = stub.requests()
        self.assertEqual([(e["type"], e["result"]) for e in journal], [("MAB", "NAK"), ("MAB", "ACK")])
        self.assertNotEqual(journal[0]["pid"], journal[1]["pid"])
        self.assertEqual(r.code_name, "Access-Reject",
                         "A got %s with the profile of B (Tunnel-Private-Group-ID %r) after the backend answered FAIL"
                         % (r.code_name, r.get(TUNNEL_PRIVATE_GROUP_ID)))
        # the endpoint of B was in the cache while A went on: a new Call-Check gets it without a backend request
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual(stub.count(), 2)


def child_realm(statements):
    """A child realm "lab" with the RADIUS device and statements; the MAVIS module stays in the top realm."""
    return f"""
	include = "{DICTIONARY}"
	realm lab {{
{statements}
		device radius-nas {{
			address = {NAS}
			key = tactest
			radius.key = {SECRET}
		}}
	}}
	device radius-lab {{
		address = {NAS}
		key = tactest
		radius.key = {SECRET}
		target-realm = lab
	}}
"""


@needs_loopback_net
class UserBackendInAChildRealm(CallCheckCase):
    """The top realm has the MAVIS module and no backend statement; the child realm has "user backend = mavis"."""

    CONFIG = Stub.module() + child_realm("""
		user backend = mavis
		login backend = mavis
""") + POLICY

    def test_pap_asks_the_backend(self):
        """PAP for a user of the backend sends the AUTH request and gets Access-Accept."""
        stub = Stub(self.daemon)
        stub.set(users={"backend-only": {"password": "backendpw"}})
        r = self.radius(SECRET).access_request("backend-only", "backendpw", message_authenticator=True)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK")])
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"welcome"])


@needs_loopback_net
class EndpointBackendInAChildRealm(CallCheckCase):
    """The top realm has the MAVIS module and no backend statement; the child realm has "endpoint backend = mavis"."""

    CONFIG = Stub.module() + child_realm("""
		endpoint backend = mavis
""") + PERMIT

    def test_mab_asks_the_backend(self):
        """MAB for an unknown MAC sends the MAB request and gets Access-Accept with the profile of the backend."""
        stub = Stub(self.daemon)
        user = MAC.replace(":", "")
        stub.set(users={user: {"profile": "{ %s }" % vlan_profile(1234)}}, result={"MAB": "ACK"})
        r = mab(self.radius(SECRET))
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("MAB", "ACK")])
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])


# the shortest MAVIS cache period of a realm: a shorter value turns the cache off
CACHE_PERIOD = 11


def wait_until_expired(answered):
    """Wait until an endpoint that the daemon cached before time.time() == answered is expired.

    The daemon uses the entry while its clock in whole seconds is not later
    than the second of the answer plus CACHE_PERIOD. The cache period has a
    minimum of 11 s, and the daemon gives no signal for the expiry. Thus
    the test waits on the clock.
    """
    deadline = int(answered) + CACHE_PERIOD + 1 + 0.1
    time.sleep(max(0.0, deadline - time.time()))


@needs_loopback_net
class ExpiredEndpointInARealmWithoutUsers(CallCheckCase):
    """A cached MAB endpoint expires before the cleanup run, in a child realm without users.

    The harness adds a user to the top realm, so the device is in a child
    realm. "cleanup interval" is long, so only the request finds the
    expired entry.
    """

    CONFIG = Stub.module() + f"""
	cleanup interval = 600
	endpoint backend = mavis
	mavis cache timeout = {CACHE_PERIOD}
""" + child_realm("""
		ruleset {
			rule { script { permit } }
		}
""") + PERMIT

    def test_expired_endpoint_asks_the_backend_again(self):
        """MAB after the expiry gets Access-Accept from a new backend request, and the worker stays alive."""
        stub = Stub(self.daemon)
        user = MAC.replace(":", "")
        stub.set(users={user: {"profile": "{ %s }" % vlan_profile(1234)}}, result={"MAB": "ACK"})
        r = mab(self.radius(SECRET))
        answered = time.time()
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(stub.count(), 1, "the second MAB did not use the cached endpoint")
        wait_until_expired(answered)
        r = mab(self.radius(SECRET))
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual(stub.count(), 2)


@needs_loopback_net
class AggregateWithTheMavisBackend(CallCheckCase):
    """An endpoint aggregate and "endpoint backend = mavis": the backend gets the MAC of the station."""

    CONFIG = Stub.module() + DEVICE + AGGREGATE + """
	endpoint backend = mavis
	mavis cache timeout = 60
""" + PERMIT

    def test_mab_ack_for_a_mac_in_the_range(self):
        """The ACK for the station MAC gives Access-Accept, and the next MAC of the range gets the cached endpoint of the aggregate."""
        stub = Stub(self.daemon)
        stub.set(users={"112233445566": {"profile": "{ %s }" % vlan_profile(1234)}}, result={"MAB": "ACK"})
        r = mab(self.radius(SECRET), "11:22:33:44:55:66")
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()], [("MAB", "112233445566", "ACK")])
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        r = mab(self.radius(SECRET), "11:22:33:00:00:77")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual(stub.count(), 1, "the second MAC of the range did not use the cached endpoint of the aggregate")


@needs_loopback_net
class AggregateBaseMacWithTheMavisBackend(CallCheckCase):
    """The same configuration, with a new daemon: no endpoint in the cache."""

    CONFIG = AggregateWithTheMavisBackend.CONFIG

    def test_mab_ack_for_the_base_mac(self):
        """The base MAC of the aggregate gets Access-Accept too."""
        stub = Stub(self.daemon)
        stub.set(users={"112233000000": {"profile": "{ %s }" % vlan_profile(1234)}}, result={"MAB": "ACK"})
        r = mab(self.radius(SECRET), "11:22:33:00:00:00")
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()], [("MAB", "112233000000", "ACK")])
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])


ENDPOINT_CONDITIONS = [
    ("eq-colons", "endpoint == 11:22:33:44:55:66"),
    ("eq-plain", "endpoint == 112233445566"),
    ("eq-other", "endpoint == 11:22:33:44:55:77"),
    ("ne-colons", "endpoint != 11:22:33:44:55:66"),
    ("ne-plain", "endpoint != 112233445566"),
    ("ne-other", "endpoint != 11:22:33:44:55:77"),
    ("re-prefix", "endpoint =~ /^112233/"),
]


@needs_loopback_net
class EndpointCondition(CallCheckCase):
    """"endpoint ==", "endpoint !=" and "endpoint =~" in a script compare the normalized MAC of a Call-Check request."""

    CONFIG = DEVICE + """
	endpoint 11:22:33:44:55:66 { }
	endpoint 11:22:33:44:55:88 { }
	user 112233445566 {
		password login = clear userpw
	}
	profile marks {
		script {
%s			permit
		}
	}
	ruleset {
		rule { script { profile = marks permit } }
	}
""" % "".join('\t\t\tif (%s) set radius[Reply-Message] = "%s"\n' % (c, n) for n, c in ENDPOINT_CONDITIONS)

    def holds(self, mac):
        return self.reply_messages(mab(self.radius(SECRET), mac))

    def reply_messages(self, r):
        self.assertEqual(r.code_name, "Access-Accept", r)
        return sorted(v.decode() for v in r.get(radius.REPLY_MESSAGE))

    def test_the_mac_of_the_condition(self):
        self.assertEqual(self.holds("11:22:33:44:55:66"), ["eq-colons", "eq-plain", "ne-other", "re-prefix"])

    def test_another_mac(self):
        self.assertEqual(self.holds("11:22:33:44:55:88"), ["ne-colons", "ne-other", "ne-plain", "re-prefix"])

    def test_login_of_a_user_named_as_the_mac(self):
        """A PAP request that is not Call-Check has no endpoint, also for a user name of 12 hex digits."""
        r = self.radius(SECRET).access_request("112233445566", "userpw", message_authenticator=True)
        self.assertEqual(self.reply_messages(r), ["ne-colons", "ne-other", "ne-plain"])


@needs_loopback_net
class MabAnswerWithPasswordMustChange(CallCheckCase):
    """A MAB ACK with PASSWORD_MUSTCHANGE: an endpoint has no password, so the flag does not change the answer."""

    CONFIG = Stub.module() + DEVICE + """
	endpoint backend = mavis
	mavis cache timeout = 60
	endpoint 00:00:00:00:00:09 { }
""" + PERMIT

    def test_endpoint_is_cached(self):
        """Two MAB requests for the MAC get Access-Accept with one backend request."""
        stub = Stub(self.daemon)
        user = MAC.replace(":", "")
        stub.set(users={user: {"profile": "{ %s }" % vlan_profile(1234), "mustchange": True}}, result={"MAB": "ACK"})
        for i in range(2):
            with self.subTest(request=i):
                r = mab(self.radius(SECRET))
                self.assertEqual(r.code_name, "Access-Accept", r)
                self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual(stub.count(), 1, "the second MAB did not use the cached endpoint")


def rewrite_device(expression):
    """The RADIUS device with a script that rewrites the user name."""
    return """
	rewrite mac { rewrite %s }
""" % expression + DEVICE.replace("radius.key", "script { rewrite user = mac }\n\t\tradius.key")


@needs_loopback_net
class DeviceRewriteToAShortName(CallCheckCase):
    """A device script rewrites the MAC of a MAB request to a shorter name, with "endpoint backend = mavis"."""

    CONFIG = Stub.module() + rewrite_device("/^.*$$/ x") + AGGREGATE + """
	endpoint backend = mavis
	endpoint 00:00:00:00:00:09 { }
""" + PERMIT

    def test_backend_answer_for_the_rewritten_name(self):
        """The ACK of the backend for the rewritten name gives Access-Accept (an ASan build shows a read past the name)."""
        stub = Stub(self.daemon)
        stub.set(result={"MAB": "ACK"})
        r = mab(self.radius(SECRET))
        self.assertEqual([(e["type"], e["user"]) for e in stub.requests()], [("MAB", "x")])
        self.assertEqual(r.code_name, "Access-Accept", r)


@needs_loopback_net
class DeviceRewriteToANameThatIsNotAMac(CallCheckCase):
    """A device script rewrites one MAC of an aggregate range to 12 characters that are not all hex digits.

    hexbyte() reads "xx" as 0x88: the group list has that MAC.
    """

    CONFIG = Stub.module() + rewrite_device("/^112233445566$$/ 112233xxxxxx") + AGGREGATE + """
	endpoint backend = mavis
	mavis cache timeout = 60
	group g { endpoint = 11:22:33:88:88:88 }
""" + PERMIT

    def test_answer_is_not_the_endpoint_of_the_aggregate(self):
        """The rewritten name is no MAC of a group list, and its ACK is cached for this name only, not for the range."""
        stub = Stub(self.daemon)
        stub.set(users={"112233xxxxxx": {"profile": "{ %s }" % vlan_profile(1234)}}, result={"112233xxxxxx:MAB": "ACK"})
        r = mab(self.radius(SECRET), "11:22:33:44:55:66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        r = mab(self.radius(SECRET), "11:22:33:00:00:77")
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("MAB", "112233xxxxxx", "ACK"), ("MAB", "112233000077", "NOTFOUND")])
        self.assertEqual(r.code_name, "Access-Reject", r)
        r = mab(self.radius(SECRET), "11:22:33:44:55:66")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(TUNNEL_PRIVATE_GROUP_ID), [b"1234"])
        self.assertEqual(stub.count(), 2, "the rewritten name did not use its cached endpoint")
