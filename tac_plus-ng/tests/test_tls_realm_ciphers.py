"""The realm inheritance of "tls ciphers" and "tls cipher-suites" (upstream PR 815).

PARENT_* and OTHER_* are parts of the built-in lists, so both work with the
test certificates. TLS 1.2 goes through RADIUS over TLS (TACACS+ over TLS
needs TLS 1.3), TLS 1.3 through TACACS+ and "openssl s_client".
"""

import os
import ssl
import tempfile
import unittest
from unittest import mock

from tactest import LINUX, radius, tls
from tactest.daemon import parse_only, sanitizers
from test_eap import EAP_CHILD_REALM_POLICY, EapTlsPeer, EapTlsTestCase
from test_tls import DEVICES, RADIUS_DEVICES, RADSEC, TLS_REALM, TlsTestCase, parse_realm

PARENT_CIPHER, OTHER_CIPHER = "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384"
PARENT_SUITE, OTHER_SUITE = "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"
REALMS = ("child", "grandchild", "own")


def lists(cipher, suite=None, indent="\t"):
    return indent + 'tls ciphers = "%s"\n' % cipher + (indent + 'tls cipher-suites = "%s"\n' % suite if suite else "")


class CipherLogins:
    """Logins with one offered cipher (TLS 1.2), suite (TLS 1.3) or DTLS 1.2 cipher: True if the daemon accepts it."""

    def tls12(self, listener, cipher):
        ctx = self.context("certnas", minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2, ciphers=cipher)
        r = self.radius("radsec", listener=listener, tls=ctx, timeout=5.0).access_request("alice", "alicepw")
        return r.code_name == "Access-Accept"

    def tls13(self, listener, suite):
        crt, key = self.certs["certnas"]
        sock = tls.SClientSocket((self.daemon.address, self.daemon.ports[listener]),
                                 ["-tls1_3", "-ciphersuites", suite, "-cert", crt, "-key", key, "-CAfile", self.ca.cert,
                                  "-servername", "localhost"], timeout=10.0)
        return self.connect(sock=sock, timeout=10.0).pap("alice", "alicepw").ok

    def dtls12(self, listener, cipher):
        sock = tls.DtlsSocket((self.daemon.address, self.daemon.ports[listener]), self.ca.cert, self.certs["certnas"],
                              timeout=5.0, cipher=cipher)
        try:
            return self.radius("radius/dtls", listener=listener, sock=sock, timeout=5.0).access_request(
                "alice", "alicepw").code_name == "Access-Accept"
        except (ConnectionError, TimeoutError, radius.ProtocolError):
            return False

    def assertOnly(self, login, listener, accepted, refused):
        with self.subTest(listener=listener, offer=accepted):
            self.assertTrue(login(listener, accepted))
        with self.subTest(listener=listener, offer=refused):
            self.assertRefused(lambda: login(listener, refused), login=lambda ok: ok)


class TlsCiphersOfTheParentRealm(CipherLogins, TlsTestCase):
    """The default realm sets only PARENT_*.

    child and grandchild have a certificate of their own and no cipher
    settings; mid, between the default realm and grandchild, sets nothing.
    own sets both lists itself.
    """

    LISTEN = dict([(r + "12", "tls = yes aaa.protocol = radius.tls realm = " + r) for r in REALMS]
                  + [(r + "13", "tls = yes realm = " + r) for r in REALMS])
    BODY = (lists(PARENT_CIPHER, PARENT_SUITE) + DEVICES + RADSEC
            + "\trealm child {\n" + TLS_REALM + "\t}\n"
            + "\trealm mid {\n\t\trealm grandchild {\n" + TLS_REALM + "\t\t}\n\t}\n"
            + "\trealm own {\n" + TLS_REALM + lists(OTHER_CIPHER, OTHER_SUITE, "\t\t") + "\t}\n")

    def check(self, login, version, parent, other):
        for realm, accepted, refused in (("child", parent, other), ("grandchild", parent, other), ("own", other, parent)):
            self.assertOnly(login, realm + version, accepted, refused)

    def test_tls12_cipher_list_of_the_parent(self):
        self.check(self.tls12, "12", PARENT_CIPHER, OTHER_CIPHER)

    def test_tls13_cipher_suites_of_the_parent(self):
        self.check(self.tls13, "13", PARENT_SUITE, OTHER_SUITE)


class TlsCiphersOfTheParentRealmWithCaFile(CipherLogins, TlsTestCase):
    """A child realm with only a "tls ca-file" of its own has contexts of its own, with the cipher list of its parent."""

    LISTEN = {"cafile": "tls = yes aaa.protocol = radius.tls realm = cafile"}
    BODY = TLS_REALM + lists(PARENT_CIPHER) + DEVICES + RADSEC + '\trealm cafile {\n\t\ttls ca-file = "%(ca)s"\n\t}\n'

    def test_ca_file_child_takes_the_cipher_list_of_its_parent(self):
        self.assertOnly(self.tls12, "cafile", PARENT_CIPHER, OTHER_CIPHER)


class TlsCiphersOfTheChildRealm(CipherLogins, TlsTestCase):
    """A child realm with only cipher lists of its own (no certificate, no "tls ca-file") applies them.

    It used the contexts of its parent, so its lists did not apply. inner,
    below lists, sets nothing and takes the lists of lists. suites sets
    only "tls cipher-suites" and keeps the TLS 1.2 list of its parent.
    """

    UDP = True
    LISTEN = {"parent12": "tls = yes aaa.protocol = radius.tls", "parent13": "tls = yes",
              "lists12": "tls = yes aaa.protocol = radius.tls realm = lists", "lists13": "tls = yes realm = lists",
              "listsdtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls realm = lists",
              "inner12": "tls = yes aaa.protocol = radius.tls realm = inner", "inner13": "tls = yes realm = inner",
              "suites12": "tls = yes aaa.protocol = radius.tls realm = suites", "suites13": "tls = yes realm = suites"}
    BODY = (TLS_REALM + lists(PARENT_CIPHER, PARENT_SUITE) + RADIUS_DEVICES + RADSEC
            + "\trealm lists {\n" + lists(OTHER_CIPHER, OTHER_SUITE, "\t\t") + "\t\trealm inner {\n\t\t}\n\t}\n"
            + '\trealm suites {\n\t\ttls cipher-suites = "%s"\n\t}\n' % OTHER_SUITE)

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available("-dtls1_2"):
            raise unittest.SkipTest("openssl s_client has no -dtls1_2 or no -bind")
        super().setUpClass()

    def test_tls12(self):
        self.assertOnly(self.tls12, "parent12", PARENT_CIPHER, OTHER_CIPHER)
        self.assertOnly(self.tls12, "lists12", OTHER_CIPHER, PARENT_CIPHER)
        self.assertOnly(self.tls12, "inner12", OTHER_CIPHER, PARENT_CIPHER)
        self.assertOnly(self.tls12, "suites12", PARENT_CIPHER, OTHER_CIPHER)

    def test_tls13(self):
        self.assertOnly(self.tls13, "parent13", PARENT_SUITE, OTHER_SUITE)
        self.assertOnly(self.tls13, "lists13", OTHER_SUITE, PARENT_SUITE)
        self.assertOnly(self.tls13, "inner13", OTHER_SUITE, PARENT_SUITE)
        self.assertOnly(self.tls13, "suites13", OTHER_SUITE, PARENT_SUITE)

    def test_dtls12(self):
        self.assertTrue(self.dtls12("listsdtls", OTHER_CIPHER))
        self.assertFalse(self.dtls12("listsdtls", PARENT_CIPHER))

    def test_client_certificate_of_another_ca_is_refused(self):
        """The contexts of the child check a client certificate with the CAs of its parent."""
        other = tls.CA(type(self).__name__ + "-other-ca")
        self.addCleanup(other.remove)
        cert = other.issue("certnas", "/CN=certnas.tactest")
        ctx = self.ca.context(cert, minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2, ciphers=OTHER_CIPHER)
        self.assertRefused(lambda: self.radius("radsec", listener="lists12", tls=ctx, timeout=5.0).access_request(
            "alice", "alicepw").code_name == "Access-Accept", login=lambda ok: ok)

    def test_parse_only_refuses_a_list_that_openssl_refuses(self):
        code, out = parse_realm(self.ca, TLS_REALM % self.paths + '\trealm lists {\n\t\ttls ciphers = "NOSUCHCIPHER"\n\t}\n')
        self.assertEqual(code, 78, out[-500:])
        self.assertIn('realm lists: tls ciphers "NOSUCHCIPHER": SSL_CTX_set_cipher_list: ', out)


class EapTlsCiphers(EapTlsTestCase):
    """The EAP TLS context of a child realm (eap_ssl_init()); the default realm sets PARENT_CIPHER."""

    POLICY = EAP_CHILD_REALM_POLICY.replace("\n\teap {\n", "\n" + lists(PARENT_CIPHER) + "\teap {\n", 1)
    LISTEN = {"eap": "protocol = UDP realm = child"}

    def cipher(self, offer):
        cert = self.ca.issue("child-cert", "/CN=cert-user")
        peer = EapTlsPeer(self.radius("radsecret", listener="eap"), self.ca, "cert-user", cert=cert, ciphers=offer)
        peer.handshake()
        self.assertEqual(peer.last_reply.code_name, "Access-Accept", peer.last_reply)
        return peer.sslobj.cipher()[0]


class EapTlsCiphersOfTheParentRealm(EapTlsCiphers):
    def test_child_realm_takes_the_cipher_list_of_its_parent(self):
        self.assertEqual(self.cipher(OTHER_CIPHER + ":" + PARENT_CIPHER), PARENT_CIPHER)


class EapTlsCiphersOfTheChildRealm(EapTlsCiphers):
    """A child realm with a list of its own: its EAP TLS context has this list (also before 815)."""

    POLICY = EapTlsCiphers.POLICY.replace("\trealm child {\n", "\trealm child {\n" + lists(OTHER_CIPHER, indent="\t\t"), 1)

    def test_child_realm_list(self):
        self.assertEqual(self.cipher(PARENT_CIPHER + ":" + OTHER_CIPHER), OTHER_CIPHER)


@unittest.skipUnless(LINUX and "address" in sanitizers("tac_plus-ng"), "LeakSanitizer needs an AddressSanitizer build on Linux")
class SecondCipherLine(unittest.TestCase):
    """A second "tls ciphers" or "tls cipher-suites" line in one realm dropped the value of the first without free()."""

    def test_first_value_is_freed(self):
        # values of a length that no other allocation of the parse has
        first = {"ciphers": ":".join([PARENT_CIPHER] * 31), "cipher-suites": ":".join([PARENT_SUITE] * 43)}
        body = "".join('\ttls %s = "%s"\n\ttls %s = "%s"\n' % (k, v, k, v) for k, v in first.items())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "leak.cfg")
        with open(path, "w") as f:
            f.write("id = spawnd { listen = { port = 4949 } }\nid = tac_plus-ng {\n" + body + "}\n")
        with mock.patch.dict(os.environ, {"ASAN_OPTIONS": "detect_leaks=1:fast_unwind_on_malloc=0"}):
            code, out = parse_only(path)
        self.assertIn("ERROR: LeakSanitizer", out)     # the configuration pools always leak: the report is there
        for k, v in first.items():
            with self.subTest(directive=k):
                self.assertNotRegex(out, r"Direct leak of %d byte\(s\) in 1 object\(s\) allocated from:\n.* in strdup " % (len(v) + 1))
