"""Certificate chain time checks across SNI realm changes."""

from typing import ClassVar

from test_tls import POLICY, TLS_REALM, TlsTestCase


class SniCertificateExpiry(TlsTestCase):
    """The selected realm controls certificate chain time checks on this connection."""

    BODY = None
    CLIENTS: ClassVar[dict] = {}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        intermediate = cls.ca.issue("intermediate", "/CN=test intermediate", ca=True, expired=True)
        cls.certs["certnas"] = cls.ca.issue("certnas", "/CN=certnas.tactest", issuer=intermediate)
        cls.paths["ca"] = intermediate[0]

    def test_child_realm_allows_expired_intermediate(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = no
            tls sni required = yes
            realm child {
                tls sni = localhost
                tls accept expired = yes
            }
        """ + POLICY
        daemon = self.start_daemon(body, listen={"tls": "tls = yes"})
        self.assertTrue(self.connect_tls(daemon=daemon).pap("alice", "alicepw").ok)


class StrictSniCertificateExpiry(TlsTestCase):
    """A current client certificate lets both verification stages finish."""

    BODY = None

    def test_child_realm_enables_chain_time_checks(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = yes
            tls sni required = yes
            realm child {
                tls sni = localhost
                tls accept expired = no
            }
        """ + POLICY
        debug_net = 1 << 14
        daemon = self.start_daemon(body, listen={"tls": "tls = yes"}, debug=debug_net)
        self.assertTrue(self.connect_tls(daemon=daemon).pap("alice", "alicepw").ok)
        with open(daemon.stderr_path) as log:
            self.assertIn("certificate chain time checks enabled", log.read())
