"""The realm inheritance of "tls ciphers" and "tls cipher-suites" (upstream PR 815), and the start-up warnings about them.

PARENT_* and OTHER_* are parts of the built-in lists, so both work with the
test certificates. TLS 1.2 goes through RADIUS over TLS (TACACS+ over TLS
needs TLS 1.3), TLS 1.3 through TACACS+ and "openssl s_client".
"""

import os
import ssl
import tempfile
import unittest
from unittest import mock

from tactest import LINUX, features, radius, tls
from tactest.daemon import parse_only, sanitizers
from test_eap import EAP_CHILD_REALM_POLICY, EapTlsPeer, EapTlsTestCase
from test_tls import DEVICES, PSK_KEY, RADIUS_DEVICES, RADSEC, TLS_REALM, TlsTestCase, parse_realm

PARENT_CIPHER, OTHER_CIPHER = "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384"
PARENT_SUITE, OTHER_SUITE = "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"
REALMS = ("child", "grandchild", "own")
DEBUG_NET = 1 << 14     # the messages of the start go to syslog, and with a debug mask also to stderr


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


class TlsCiphersBelowACaFileRealm(CipherLogins, TlsTestCase):
    """A realm with only lists of its own below a realm with only a "tls ca-file": the CAs of that file apply."""

    LISTEN = {"inner": "tls = yes aaa.protocol = radius.tls realm = inner"}
    BODY = None

    def test_cas_of_the_parent_context(self):
        other = tls.CA(type(self).__name__ + "-other-ca")
        self.addCleanup(other.remove)
        cert = other.issue("certnas", "/CN=certnas.tactest")
        d = self.start_daemon(TLS_REALM % self.paths + RADIUS_DEVICES + RADSEC + '\trealm cafile {\n\t\ttls ca-file = "%s"\n' % other.cert
                              + "\t\trealm inner {\n" + lists(OTHER_CIPHER, indent="\t\t\t") + "\t\t}\n\t}\n", listen=self.LISTEN)

        def login(client, cipher):
            ctx = self.ca.context(client, minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2, ciphers=cipher)
            return self.radius("radsec", daemon=d, listener="inner", tls=ctx, timeout=5.0).access_request(
                "alice", "alicepw").code_name == "Access-Accept"
        self.assertTrue(login(cert, OTHER_CIPHER))
        self.assertRefused(lambda: login(cert, PARENT_CIPHER), login=lambda ok: ok)
        self.assertRefused(lambda: login(self.certs["certnas"], OTHER_CIPHER), login=lambda ok: ok)


class TlsCipherSuitesOfAnSniRealm(TlsTestCase):
    """A realm that SNI selects applies its "tls cipher-suites", also after a HelloRetryRequest.

    OpenSSL selects the TLS 1.3 suite before sni_cb(), and again for the
    second ClientHello, then from the SSL_CTX of the SNI realm: a
    different suite ended the handshake (illegal_parameter). lists has only
    lists of its own, cert a certificate of its own. With "-groups
    ffdhe2048:X25519", OpenSSL 3.5 and later ask for X25519
    (HelloRetryRequest); the test counts the ClientHello messages.
    """

    UDP = True
    LISTEN = {"tls": "tls = yes", "dtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls"}
    SNI_REALM = '\t\ttls cipher-suites = "TLS_CHACHA20_POLY1305_SHA256"\n'
    BODY = (TLS_REALM + '\ttls sni required = yes\n\ttls sni = other.tactest\n' + RADIUS_DEVICES + RADSEC
            + "\trealm lists {\n\t\ttls sni = lists.tactest\n" + SNI_REALM + "\t}\n"
            + "\trealm cert {\n\t\ttls sni = cert.tactest\n" + TLS_REALM.replace("\t", "\t\t") + SNI_REALM + "\t}\n")

    def login(self, name, suites, groups="X25519", msgfile=os.devnull):
        crt, key = self.certs["certnas"]
        sock = tls.SClientSocket((self.daemon.address, self.daemon.ports["tls"]),
                                 ["-tls1_3", "-ciphersuites", suites, "-groups", groups, "-cert", crt, "-key", key,
                                  "-CAfile", self.ca.cert, "-servername", name, "-msg", "-msgfile", msgfile], timeout=10.0)
        return self.connect(sock=sock, timeout=10.0).pap("alice", "alicepw").ok

    def test_suites_of_the_sni_realm(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        msgfile = os.path.join(tmp.name, "msg")
        no_hrr = []
        for name in ("lists.tactest", "cert.tactest"):
            for groups in ("X25519", "ffdhe2048:X25519"):
                with self.subTest(name=name, groups=groups):
                    self.assertTrue(self.login(name, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256", groups, msgfile))
                    with open(msgfile) as f:
                        if groups != "X25519" and f.read().count(", ClientHello") != 2:
                            no_hrr.append(name)
                with self.subTest(name=name, groups=groups, offer="AES256 only"):
                    self.assertRefused(lambda: self.login(name, "TLS_AES_256_GCM_SHA384", groups), login=lambda ok: ok)
        with self.subTest(name="other.tactest"):
            self.assertTrue(self.login("other.tactest", "TLS_AES_256_GCM_SHA384", "ffdhe2048:X25519"))
        if no_hrr:
            self.skipTest("no HelloRetryRequest for %s (OpenSSL before 3.5): the checks ran without it" % ", ".join(no_hrr))

    @unittest.skipUnless("dtls1.3" in features(), "needs DTLS 1.3 (OpenSSL 4.1)")
    def test_dtls13_suites_of_the_sni_realm(self):
        """Each DTLS 1.3 handshake of a new client has a HelloRetryRequest with the cookie."""
        if not tls.dtls_client_available("-dtls1_3"):
            self.skipTest("openssl s_client has no -dtls1_3")
        for suites, ok in (("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256", True), ("TLS_AES_256_GCM_SHA384", False)):
            with self.subTest(suites=suites):
                sock = tls.DtlsSocket((self.daemon.address, self.daemon.ports["dtls"]), self.ca.cert, self.certs["certnas"],
                                      timeout=5.0, version="-dtls1_3", options=["-ciphersuites", suites, "-servername", "lists.tactest"])
                try:
                    got = self.radius("radius/dtls", listener="dtls", sock=sock, timeout=5.0).access_request(
                        "alice", "alicepw").code_name == "Access-Accept"
                except (ConnectionError, TimeoutError, radius.ProtocolError):
                    got = False
                self.assertEqual(got, ok)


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
                self.assertNotRegex(out, r"Direct leak of %d byte\(s\) in 1 object\(s\) allocated from:\n.* in (?:_+interceptor_)?strdup " % (len(v) + 1))


NO_PSK_CIPHER = ' has no usable PSK cipher: TLS 1.2 and DTLS 1.2 PSK cannot work'
PSK_REALM = '\ttls psk = yes\n\tdevice psknas {\n\t\ttls psk id = psknas\n\t\ttls psk key = hex %s\n\t}\n' % PSK_KEY
# a child realm has the devices of its own only: the listener needs a device for the client address
PSK_CHILD = PSK_REALM + '\tdevice loopback {\n\t\taddress = 127.0.0.0/8\n\t}\n'
NO_DEPTH = '"tls verify-depth" has no effect: the realm uses the TLS contexts of realm '
# tls_settings_warnings() has no PSK cipher check in a BoringSSL or LibreSSL build
PSK_WARNING = "psk" in features() and not features() & {"boringssl", "libressl"}


class TlsStartWarnings(TlsTestCase):
    """complete_realm() warns about TLS settings that cannot work or have no effect; a normal configuration gives no warning."""

    BODY = None
    CLIENTS = {"certnas": "/CN=certnas.tactest"}

    def parse(self, body):
        code, out = parse_realm(self.ca, body)
        self.assertEqual(code, 0, out[-800:])
        return out

    def log(self, d):
        with d.connect() as c:  # a worker that answers has completed the realms
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:
            return f.read()

    def psk12(self, d, listener):
        sock = tls.SClientSocket((d.address, d.ports[listener]), ["-tls1_2", "-psk_identity", "psknas", "-psk", PSK_KEY],
                                 timeout=10.0)
        try:
            return self.radius("radsec", daemon=d, listener=listener, sock=sock, tcp=True, timeout=10.0).access_request(
                "alice", "alicepw").code_name == "Access-Accept"
        except (ConnectionError, TimeoutError, radius.ProtocolError):
            return False

    @unittest.skipUnless(PSK_WARNING, "the build has no TLS PSK, or no PSK cipher warning (BoringSSL, LibreSSL)")
    def test_inherited_list_without_psk_cipher(self):
        """The list of the default realm has no PSK cipher, so the TLS 1.2 PSK handshake with the child fails."""
        d = self.start_daemon(TLS_REALM % self.paths + lists(PARENT_CIPHER) + DEVICES + RADSEC
                              + "\trealm pskchild {\n" + PSK_CHILD + "\t}\n", debug=DEBUG_NET,
                              listen={"tls": "tls = yes", "psk": "tls = yes tls psk = yes aaa.protocol = radius.tls realm = pskchild"})
        self.assertFalse(self.psk12(d, "psk"))
        self.assertIn('realm pskchild: "tls ciphers" (inherited from realm default)' + NO_PSK_CIPHER, self.log(d))
        self.assertIn("no shared cipher", self.log(d))
        # the same configuration with a PSK cipher in the list: the handshake works, no warning
        d = self.start_daemon(TLS_REALM % self.paths + lists(PARENT_CIPHER + ":ECDHE-PSK-CHACHA20-POLY1305") + DEVICES + RADSEC
                              + "\trealm pskchild {\n" + PSK_CHILD + "\t}\n", debug=DEBUG_NET,
                              listen={"tls": "tls = yes", "psk": "tls = yes tls psk = yes aaa.protocol = radius.tls realm = pskchild"})
        self.assertTrue(self.psk12(d, "psk"))
        self.assertNotIn(NO_PSK_CIPHER, self.log(d))

    @unittest.skipUnless(PSK_WARNING, "the build has no TLS PSK, or no PSK cipher warning (BoringSSL, LibreSSL)")
    def test_psk_cipher_lists(self):
        psk_cipher = lists(PARENT_CIPHER + ":ECDHE-PSK-CHACHA20-POLY1305")
        for body, warning in ((lists(PARENT_CIPHER) + PSK_REALM, 'realm default: "tls ciphers"' + NO_PSK_CIPHER),
                              (lists(PARENT_CIPHER) + "\trealm child {\n" + PSK_REALM + "\t}\n",
                               'realm child: "tls ciphers" (inherited from realm default)' + NO_PSK_CIPHER),
                              (PSK_REALM, None), (psk_cipher + PSK_REALM, None), (psk_cipher + "\trealm child {\n" + PSK_REALM + "\t}\n", None),
                              (lists(PARENT_CIPHER) + "\trealm child {\n" + psk_cipher + PSK_REALM + "\t}\n", None),
                              (lists(PARENT_CIPHER), None),
                              # PSK ciphers that cannot work: no DH parameters, above the security level
                              (lists("DHE-PSK-AES256-GCM-SHA384") + PSK_REALM, 'realm default: "tls ciphers"' + NO_PSK_CIPHER),
                              (lists("PSK-AES256-GCM-SHA384:@SECLEVEL=3") + PSK_REALM, 'realm default: "tls ciphers"' + NO_PSK_CIPHER),
                              (lists("PSK-AES256-GCM-SHA384") + PSK_REALM, None)):
            with self.subTest(body=body):
                out = self.parse(body)
                if warning:
                    self.assertIn(warning, out)
                else:
                    self.assertNotIn(NO_PSK_CIPHER, out)

    def test_verify_depth_of_a_realm_without_contexts_of_its_own(self):
        """child uses the contexts of its parent, which accept an intermediate CA; lists has contexts of its own."""
        sub = self.ca.issue("depth-sub", "/O=tactest/CN=tactest depth sub", ca=True)
        crt, key = self.ca.issue("depth-leaf", "/CN=certnas.tactest", issuer=sub)
        chain = self.ca.path("depth-leaf-chain.crt")
        with open(chain, "w") as f:
            f.write(open(crt).read() + open(sub[0]).read())
        d = self.start_daemon(TLS_REALM % self.paths + DEVICES + RADSEC + "\trealm child {\n\t\ttls verify-depth = 0\n\t}\n"
                              + "\trealm lists {\n" + lists(OTHER_CIPHER, indent="\t\t") + "\t\ttls verify-depth = 0\n\t}\n",
                              debug=DEBUG_NET, listen={"child": "tls = yes realm = child", "lists": "tls = yes realm = lists"})

        def connect(listener):
            return self.connect(daemon=d, listener=listener, tls=self.ca.context((chain, key)), server_hostname="localhost",
                                timeout=10.0)
        self.assertTrue(connect("child").pap("alice", "alicepw").ok)
        self.assertRefused(lambda: connect("lists"))   # contexts of its own: the depth applies
        log = self.log(d)
        self.assertIn("realm child: " + NO_DEPTH + "default", log)
        self.assertNotIn("realm lists: " + NO_DEPTH, log)

    def test_verify_depth(self):
        tls_realm = TLS_REALM % self.paths
        for body, warning in (
                (tls_realm + "\trealm mid {\n\t\trealm child {\n\t\t\ttls verify-depth = 0\n\t\t}\n\t}\n", "realm child: " + NO_DEPTH + "default"),
                # the same depth as the parent, but not the depth of the contexts
                (tls_realm + "\ttls verify-depth = 3\n\trealm child {\n\t\ttls verify-depth = 0\n"
                 "\t\trealm grandchild {\n\t\t\ttls verify-depth = 0\n\t\t}\n\t}\n", "realm grandchild: " + NO_DEPTH + "default"),
                (tls_realm + "\ttls verify-depth = 0\n\trealm child {\n\t}\n", None),
                (tls_realm + "\trealm child {\n" + tls_realm + "\t\ttls verify-depth = 0\n\t}\n", None),
                (tls_realm + '\trealm child {\n\t\ttls ca-file = "%s"\n\t\ttls verify-depth = 0\n\t}\n' % self.ca.cert, None),
                (tls_realm + "\trealm child {\n" + lists(OTHER_CIPHER, indent="\t\t") + "\t\ttls verify-depth = 0\n\t}\n", None),
                ("\trealm child {\n\t\ttls verify-depth = 0\n\t}\n", None)):
            with self.subTest(body=body):
                out = self.parse(body)
                if warning:
                    self.assertIn(warning, out)
                else:
                    self.assertNotIn(NO_DEPTH, out)
