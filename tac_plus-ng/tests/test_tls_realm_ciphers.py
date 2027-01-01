"""The realm inheritance of "tls ciphers" and "tls cipher-suites" (upstream PR 815).

PARENT_* and OTHER_* are parts of the built-in lists, so both work with the
test certificates. TLS 1.2 goes through RADIUS over TLS (TACACS+ over TLS
needs TLS 1.3), TLS 1.3 through TACACS+ and "openssl s_client".
"""

import ssl

from tactest import tls
from test_eap import EAP_CHILD_REALM_POLICY, EapTlsPeer, EapTlsTestCase
from test_tls import DEVICES, RADSEC, TLS_REALM, TlsTestCase

PARENT_CIPHER, OTHER_CIPHER = "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384"
PARENT_SUITE, OTHER_SUITE = "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"
REALMS = ("child", "grandchild", "own")


def lists(cipher, suite=None, indent="\t"):
    return indent + 'tls ciphers = "%s"\n' % cipher + (indent + 'tls cipher-suites = "%s"\n' % suite if suite else "")


class CipherLogins:
    """Logins with one offered cipher (TLS 1.2) or suite (TLS 1.3): True if the daemon accepts it."""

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
