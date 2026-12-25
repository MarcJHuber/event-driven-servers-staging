# Copyright (C) 2026 TaranacLabs
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in
#    the documentation and/or other materials provided with the
#    distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESSED OR IMPLIED
# WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
# IN NO EVENT SHALL ITS AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.


"""PROXY protocol: the device address from a load balancer's header (haproxy.org proxy-protocol.txt).

tac_plus-ng reads version 2 (the binary header) only. A device with
"haproxy auto-detect = yes" is a trusted proxy: a connection from its
address can start with the header. A spawnd listener with "haproxy = yes"
takes connections from trusted proxies only, and rejects each other peer.
The devices here sit on addresses no test connection really comes from
(10.1.2.0/24, 2001:db8::/64), with keys of their own, so a reply proves the
daemon took the address from the header.
"""

import re
import time
import unittest

from tactest import LINUX, DaemonTestCase, config, cpu_seconds, ipv6_available, needs_loopback_net, tacacs

# the harness device "localhost" without ::1, so that ::1 can be a device of its own
TEMPLATE = config.BASE.replace("\t\taddress = ::1/128\n", "")
assert TEMPLATE != config.BASE

POLICY = """
	device proxied {
		address = 10.1.2.0/24
		key = proxykey
	}
	device proxied6 {
		address = 2001:db8::/64
		key = proxykey6
	}
	user alice {
		password login = clear alicepw
		password pap = login
	}
	profile shell {
		script {
			if (service == shell) {
				if (device.name == proxied) set tactest-device = proxied
				if (device.name == proxied6) set tactest-device = proxied6
				if (device.name == localhost) set tactest-device = localhost
				set tactest-address = "$${device.address}"
				permit
			}
		}
	}
	ruleset {
		rule { script { profile = shell permit } }
	}
"""

CONNECTION_LOG = """
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid} $${peer.address} $${device.address} $${hint}"
	}
	connection log = connection
"""

# the reject hint for a peer that is not a trusted proxy (tac_plus-ng/main.c, accept_control_common())
UNTRUSTED = "peer without haproxy auto-detect = yes"


def trusted(name, address):
    """A trusted proxy: a device with "haproxy auto-detect = yes"."""
    return f"""
	device {name} {{
		address = {address}
		key = tactest
		haproxy auto-detect = yes
	}}
"""


CLOSE_TIMEOUT = 10.0    # waiting for the daemon to close a connection: generous, it does come

HEADER = tacacs.proxy_v2("10.1.2.3", "10.0.0.1", 40000, 49)
HEADER6 = tacacs.proxy_v2("2001:db8::5", "2001:db8::1", 40000, 49)

# what an AWS network load balancer adds after the addresses (#88): a CRC32C and padding
AWS_TLVS = (tacacs.proxy_tlv(tacacs.PP2_TYPE_CRC32C, bytes.fromhex("a6b09ed3"))
            + tacacs.proxy_tlv(tacacs.PP2_TYPE_NOOP, bytes(62)))


class ProxyTestCase(DaemonTestCase):
    TEMPLATE = TEMPLATE
    CONFIG = POLICY

    def proxied(self, header, key="proxykey", listener="proxy", **kw):
        return self.connect(listener=listener, key=key, proxy=header, **kw)

    def device(self, conn):
        r = conn.author("alice", ["service=shell", "cmd="])
        self.assertTrue(r.ok, r)
        return dict(a.split("=", 1) for a in r.args if a.startswith("tactest-"))

    def assertProxied(self, header=HEADER, key="proxykey", device="proxied", address="10.1.2.3", **kw):
        """The daemon takes the header: the device and its key come from the address in it."""
        c = self.proxied(header, key=key, **kw)
        self.assertTrue(c.pap("alice", "alicepw").ok)
        expect = {"tactest-address": address}
        if device:      # None: a device of another realm, which the script of the top realm can't name
            expect["tactest-device"] = device
        self.assertEqual(self.device(c), expect)

    def assertUntrusted(self, peer, header=HEADER, listener="proxy", daemon=None, **kw):
        """The daemon rejects the connection, and the connection log has the address of the peer itself."""
        self.assertRejected(daemon=daemon, listener=listener, proxy=header, timeout=CLOSE_TIMEOUT,
                            request=tacacs.Packet.authen_start(user="alice"), **kw)
        self.wait_log("connection", f"CONN-REJECT {peer} {peer} {UNTRUSTED}\n", daemon=daemon)


class HaproxyListener(ProxyTestCase):
    """127.0.0.1 is a trusted proxy; the rest of 127.0.0.0/8 is the device "localhost", not a proxy."""

    LISTEN = {"proxy": "haproxy = yes"}
    CONFIG = trusted("proxy4", "127.0.0.1") + CONNECTION_LOG + POLICY

    def test_proxy_v2_ipv4(self):
        self.assertProxied()

    def test_proxy_v2_ipv6(self):
        self.assertProxied(HEADER6, key="proxykey6", device="proxied6", address="2001:db8::5")

    def test_issue88_proxy_v2_with_tlvs(self):
        """#88: an AWS NLB pads the header with TLVs; a length other than exactly 12 was refused."""
        c = self.proxied(tacacs.proxy_v2("10.1.2.3", "10.0.0.1", 40000, 49, tlvs=AWS_TLVS))
        self.assertTrue(c.pap("alice", "alicepw").ok)
        self.assertEqual(self.device(c)["tactest-device"], "proxied")

    def test_issue88_proxy_v2_ipv6_with_tlvs(self):
        c = self.proxied(tacacs.proxy_v2("2001:db8::5", "2001:db8::1", 40000, 49, tlvs=AWS_TLVS),
                         key="proxykey6")
        self.assertTrue(c.pap("alice", "alicepw").ok)

    def test_proxy_v2_local_is_the_peer_itself(self):
        """A LOCAL header (health checks) carries no addresses: the connection's own address counts."""
        c = self.proxied(tacacs.proxy_v2(command=tacacs.PROXY_LOCAL), key="tactest")
        self.assertEqual(self.device(c), {"tactest-address": "127.0.0.1"})

    def test_key_of_the_proxy_does_not_work_for_a_proxied_device(self):
        c = self.proxied(HEADER, key="tactest", timeout=2.0)
        with self.assertRaises((tacacs.Closed, tacacs.ProtocolError, TimeoutError)):
            c.pap("alice", "alicepw")

    def test_trusted_proxy_without_header_is_its_own_device(self):
        """As with "haproxy auto-detect = yes" on any listener, the header of a trusted proxy is optional."""
        self.assertEqual(self.device(self.connect(listener="proxy")), {"tactest-address": "127.0.0.1"})

    @needs_loopback_net
    def test_header_only_from_the_trusted_proxy(self):
        self.assertProxied()
        self.assertUntrusted("127.0.0.2", source="127.0.0.2")

    @needs_loopback_net
    def test_ipv6_header_of_an_untrusted_peer_is_rejected(self):
        self.assertUntrusted("127.0.0.2", HEADER6, source="127.0.0.2")

    @needs_loopback_net
    def test_local_header_of_an_untrusted_peer_is_rejected(self):
        self.assertUntrusted("127.0.0.2", tacacs.proxy_v2(command=tacacs.PROXY_LOCAL), source="127.0.0.2")

    @needs_loopback_net
    def test_proxy_v1_of_an_untrusted_peer_is_rejected(self):
        self.assertUntrusted("127.0.0.2", tacacs.proxy_v1("10.1.2.3", "10.0.0.1"), source="127.0.0.2")

    @needs_loopback_net
    def test_untrusted_peer_without_header_is_rejected(self):
        self.assertUntrusted("127.0.0.2", None, source="127.0.0.2")

    def test_proxy_v1_is_refused(self):
        """Only version 2 is implemented; the text header of version 1 ends the connection."""
        c = self.proxied(tacacs.proxy_v1("10.1.2.3", "10.0.0.1"), timeout=CLOSE_TIMEOUT)
        with self.assertRaises((tacacs.Closed, ConnectionError)):
            c.pap("alice", "alicepw")

    @unittest.skipUnless(LINUX, "CPU time from /proc")
    def test_peer_closes_after_the_header(self):
        """PR 201-204 (see test_tls.PeerCloses), behind a PROXY header."""
        (worker,) = self.daemon.workers()
        c = self.proxied(HEADER)
        c.send_raw(tacacs.Packet.authen_start(user="alice").encode("proxykey")[:20])
        c.close()
        time.sleep(0.2)
        before = cpu_seconds(worker)
        time.sleep(1.5)
        self.assertLess(cpu_seconds(worker) - before, 0.5, "the worker is busy after the peer closed")


# ::1 as a device that is not a trusted proxy
UNTRUSTED6 = """
	device lo6 {
		address = ::1
		key = tactest
	}
"""


@unittest.skipUnless(ipv6_available(), "no ::1 on this host")
class HaproxyListenerIPv6(ProxyTestCase):
    """The proxy connects over IPv6."""

    ADDRESS = "::1"
    LISTEN = {"proxy": "haproxy = yes"}
    CONFIG = trusted("proxy6", "::1") + CONNECTION_LOG + POLICY

    def test_trusted_ipv6_proxy(self):
        self.assertProxied(HEADER6, key="proxykey6", device="proxied6", address="2001:db8::5")
        self.assertProxied()
        d = self.start_daemon(UNTRUSTED6 + CONNECTION_LOG + POLICY, address="::1", listen=self.LISTEN)
        self.assertUntrusted("::1", HEADER6, daemon=d)

    def test_untrusted_ipv6_peer_is_rejected(self):
        d = self.start_daemon(UNTRUSTED6 + CONNECTION_LOG + POLICY, address="::1", listen=self.LISTEN)
        self.assertUntrusted("::1", HEADER, daemon=d)


class NoTrustedProxy(ProxyTestCase):
    """The default: no device is a trusted proxy, so a "haproxy = yes" listener rejects each peer."""

    LISTEN = {"proxy": "haproxy = yes"}
    CONFIG = CONNECTION_LOG + POLICY

    def test_header_is_rejected_and_the_log_names_the_setting(self):
        self.assertUntrusted("127.0.0.1")

    def test_ipv6_header_is_rejected(self):
        self.assertUntrusted("127.0.0.1", HEADER6)


class RealmInheritance(ProxyTestCase):
    """The flag follows the device tree: realm defaults, parent devices, the host tree of a parent realm."""

    CONFIG = None

    @needs_loopback_net
    def test_device_of_the_parent_realm(self):
        """The realm of the listener has no devices: the devices of its parent realm count."""
        d = self.start_daemon(trusted("proxy4", "127.0.0.1") + CONNECTION_LOG + POLICY + "\trealm inner {\n\t}\n",
                              listen={"proxy": "realm = inner haproxy = yes"})
        self.assertProxied(daemon=d)
        self.assertUntrusted("127.0.0.2", source="127.0.0.2", daemon=d)

    def test_setting_of_the_parent_realm(self):
        """A device takes the setting of its realm, and the realm that of its parent realm."""
        devices = """
		device proxied {
			address = 10.1.2.0/24
			key = proxykey
		}
		device lo {
			address = 127.0.0.0/8
			key = tactest
		}
"""
        d = self.start_daemon("\thaproxy auto-detect = yes\n" + CONNECTION_LOG + POLICY
                              + "\trealm inner {\n" + devices + "\t}\n"
                              + "\trealm other {\n\t\thaproxy auto-detect = no\n" + devices + "\t}\n",
                              listen={"proxy": "realm = inner haproxy = yes", "other": "realm = other haproxy = yes"})
        self.assertProxied(daemon=d, device=None)
        self.assertUntrusted("127.0.0.1", listener="other", daemon=d)

    @needs_loopback_net
    def test_rejected_peer_stays_in_the_realm_of_the_listener(self):
        """The device of the peer has a target realm: the reject record goes to the log of the realm of the listener."""
        # inbound has no devices of its own: the device of the top realm sends the peer to its sibling routed
        d = self.start_daemon(POLICY + """
	realm routed {
	}
	device lo2 {
		address = 127.0.0.2
		key = tactest
		target-realm = routed
	}
	realm inbound {
""" + CONNECTION_LOG + """
	}
""", listen={"proxy": "realm = inbound haproxy = yes"})
        self.assertUntrusted("127.0.0.2", source="127.0.0.2", daemon=d)

    @needs_loopback_net
    def test_setting_of_the_parent_device(self):
        d = self.start_daemon("""
	device proxies {
		haproxy auto-detect = yes
		key = tactest
		device proxy4 {
			address = 127.0.0.1
		}
		device notproxy {
			address = 127.0.0.3
			haproxy auto-detect = no
		}
	}
""" + CONNECTION_LOG + POLICY, listen={"proxy": "haproxy = yes"})
        self.assertProxied(daemon=d)
        self.assertUntrusted("127.0.0.3", source="127.0.0.3", daemon=d)


class AutoDetect(ProxyTestCase):
    """"haproxy auto-detect = yes" in the realm: the header is optional on every listener."""

    CONFIG = "\thaproxy auto-detect = yes\n" + POLICY

    def test_with_header(self):
        c = self.proxied(tacacs.proxy_v2("10.1.2.3", "10.0.0.1", 40000, 49), listener=None)
        self.assertEqual(self.device(c)["tactest-device"], "proxied")

    def test_issue88_with_tlvs(self):
        c = self.proxied(tacacs.proxy_v2("10.1.2.3", "10.0.0.1", 40000, 49, tlvs=AWS_TLVS), listener=None)
        self.assertEqual(self.device(c)["tactest-device"], "proxied")

    def test_without_header(self):
        self.assertEqual(self.device(self.connect())["tactest-device"], "localhost")


class RealmWithoutDevices(ProxyTestCase):
    """No device in the realm or in a parent realm: "haproxy auto-detect" of the realm decides.

    haproxy_autodetect() returned 1 for a realm without a host tree. The
    worker read a PROXY header from any peer, and the reject record showed
    the address from that header. The device of the harness is in the child
    realm "probe" of its own listener, so the top realm has no host tree.
    """

    TEMPLATE = re.sub(r"(\tdevice localhost \{.*?\n\t\}\n)", r"\trealm probe {\n\1\t}\n",
                      config.BASE.replace("port = $port }", "port = $port realm = probe }"), flags=re.S)
    LISTEN = {"top": ""}
    CONFIG = """
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid} $${device.address}"
	}
	connection log = connection
"""

    def rejected(self, **kw):
        self.assertRejected(listener="top", proxy=tacacs.proxy_v2("10.1.2.3", "10.0.0.1", 40000, 49),
                            timeout=CLOSE_TIMEOUT, request=tacacs.Packet.authen_start(user="alice"), **kw)

    def test_header_of_any_peer_is_not_read(self):
        self.rejected()
        self.wait_log("connection", "CONN-REJECT 127.0.0.1\n")

    def test_auto_detect_of_the_realm_reads_the_header(self):
        d = self.start_daemon("\thaproxy auto-detect = yes\n" + self.CONFIG, template=self.TEMPLATE, listen=self.LISTEN)
        self.rejected(daemon=d)
        self.wait_log("connection", "CONN-REJECT 10.1.2.3\n", daemon=d)


if __name__ == "__main__":
    unittest.main()
