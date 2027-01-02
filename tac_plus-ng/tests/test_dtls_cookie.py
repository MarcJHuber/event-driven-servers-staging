"""The DTLS cookie, HelloVerifyRequest and first-datagram decision of libmavis (dtls_cookie_make, dtls_cookie_check,
dtls_make_hvr, dtls_hello_classify, dtls_hello_only), and the read BIO of a DTLS server (dtls_rbio_new, dtls_rbio_write,
dtls_pending_input_new, dtls_pending_done), called in the installed libmavis.so.

The cookie (RFC 6347 4.2.1) is an HMAC-SHA256 of the address and port of the peer and of the local socket. Its key is
an HMAC-SHA256 of the 60-second period of the time, with the secret as the key. The tests compute the same values with
the hmac module, and compare the HelloVerifyRequest of the library with the one that tac_plus-ng sends.
"""

import ctypes
import hashlib
import hmac
import os
import socket
import struct
import sys
import unittest

from tactest import features, prefix, tls
from tactest.daemon import sanitizers
from test_tls import RADIUS_DEVICES, RADSEC, TLS_REALM, DtlsCookie, TlsTestCase, dtls_first_hello

LIBMAVIS = os.path.join(prefix(), "lib", "libmavis.so")
PERIOD = 60
COOKIE_LEN = 32
HVR_LEN = 13 + 12 + 3 + COOKIE_LEN
SECRET = bytes(range(32))
AT = 1000 * PERIOD + 7      # a CLOCK_MONOTONIC second

# struct sockaddr_un, the largest member of sockaddr_union: family (BSD: length and family) and sun_path
LINUX_ABI = sys.platform.startswith("linux")
BSD_ABI = sys.platform.startswith(("darwin", "freebsd", "openbsd", "netbsd", "dragonfly"))
SUN_LEN = 2 + (108 if LINUX_ABI else 104)


class SockaddrUnion(ctypes.Union):
    _fields_ = [("raw", ctypes.c_ubyte * SUN_LEN), ("align", ctypes.c_uint32)]


class DtlsHello(ctypes.Structure):
    _fields_ = [("cookie", ctypes.c_void_p), ("cookie_len", ctypes.c_size_t), ("dtls13", ctypes.c_int), ("dtls12", ctypes.c_int),
                ("cookie13", ctypes.c_int), ("msg_seq", ctypes.c_size_t)]


COOKIE_VALID = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
CAN_WAIT = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int)


class CookieInput(ctypes.Structure):
    _fields_ = [("peer", SockaddrUnion), ("local", SockaddrUnion), ("secret", ctypes.c_char_p), ("secret_len", ctypes.c_size_t)]


def sockaddr(addr):
    """The sockaddr_union of (host, port) or (host, port, scope_id)."""
    host, port, scope = (addr + (0,))[:3]
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    raw = socket.inet_pton(family, host)
    if family == socket.AF_INET:
        size, body = 16, struct.pack("!H", port) + raw + bytes(8)
    else:
        size, body = 28, struct.pack("!HI", port, 0) + raw + struct.pack("=I", scope)
    data = (struct.pack("=H", family) if LINUX_ABI else struct.pack("BB", size, family)) + body
    su = SockaddrUnion()
    ctypes.memmove(ctypes.byref(su), data, len(data))
    return su


def address_bytes(addr):
    """The bytes of (host, port[, scope_id]) in the HMAC: address, port, and the scope of an IPv6 address."""
    host, port, scope = (addr + (0,))[:3]
    if ":" in host:
        return socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port) + struct.pack("=I", scope)
    return socket.inet_pton(socket.AF_INET, host) + struct.pack("!H", port)


def model_cookie(secret, at, peer, local, age=0):
    key = hmac.new(secret, struct.pack("!Q", at // PERIOD - age), hashlib.sha256).digest()
    return hmac.new(key, address_bytes(peer) + address_bytes(local), hashlib.sha256).digest()


def library():
    if not os.path.exists(LIBMAVIS):
        raise unittest.SkipTest("no installed libmavis.so")
    if sanitizers("lib/libmavis.so"):
        raise unittest.SkipTest("a sanitizer build of libmavis.so needs the sanitizer runtime of the daemon; "
                                "the daemon tests use the cookie")
    if "dtls-cookie" not in features():
        raise unittest.SkipTest("no cookie exchange (no OpenSSL, or BoringSSL)")
    if not (LINUX_ABI or BSD_ABI):
        raise unittest.SkipTest("the layout of sockaddr_union is known here only for Linux and the BSDs")
    if ctypes.sizeof(ctypes.c_long) != 8:     # a 32-bit libmavis can have a time_t of 32 or 64 bits
        raise unittest.SkipTest("the time_t arguments are a long only on LP64")
    time_t = ctypes.c_long
    lib = ctypes.CDLL(LIBMAVIS)
    cookie_input = ctypes.POINTER(CookieInput)
    lib.dtls_cookie_make.argtypes = (cookie_input, time_t, ctypes.c_int, ctypes.c_char_p)
    lib.dtls_cookie_check.argtypes = (cookie_input, time_t, ctypes.c_char_p, ctypes.c_size_t)
    lib.dtls_make_hvr.argtypes = (cookie_input, time_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p)
    lib.dtls_hello_only.argtypes = (ctypes.c_char_p, ctypes.c_size_t)
    lib.dtls_hello_classify.argtypes = (ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint, COOKIE_VALID, CAN_WAIT, ctypes.c_void_p,
                                        ctypes.POINTER(DtlsHello), ctypes.POINTER(ctypes.c_int))
    lib.dtls_rbio_new.restype = ctypes.c_void_p
    lib.dtls_rbio_write.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
    lib.BIO_read.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)
    lib.BIO_ctrl.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p)
    lib.BIO_ctrl.restype = ctypes.c_long
    lib.BIO_free.argtypes = (ctypes.c_void_p,)
    lib.OpenSSL_version_num.restype = ctypes.c_ulong
    if "dtls1.3" in features():
        lib.dtls_pending_input_new.restype = ctypes.c_void_p
        lib.dtls_pending_done.argtypes = (ctypes.POINTER(ctypes.c_void_p),)
    return lib


class CookieInputCase:
    def cookie_input(self, peer, local, secret=SECRET):
        return CookieInput(sockaddr(peer), sockaddr(local), secret, len(secret))

    def make(self, peer, local, at=AT, age=0):
        out = ctypes.create_string_buffer(COOKIE_LEN)
        ok = self.lib.dtls_cookie_make(ctypes.byref(self.cookie_input(peer, local)), at, age, out)
        return out.raw if ok else None

    def check(self, peer, local, cookie, at=AT):
        return self.lib.dtls_cookie_check(ctypes.byref(self.cookie_input(peer, local)), at, cookie, len(cookie))


class Cookie(CookieInputCase, unittest.TestCase):
    PEER = ("127.0.0.9", 40001)
    LOCAL = ("127.0.0.1", 1812)
    PEER6 = ("fe80::1", 40001, 3)
    LOCAL6 = ("fe80::2", 2083, 3)

    @classmethod
    def setUpClass(cls):
        cls.lib = library()

    def test_cookie_is_the_hmac_of_the_addresses(self):
        for peer, local in ((self.PEER, self.LOCAL), (self.PEER6, self.LOCAL6), (self.PEER, self.LOCAL6)):
            for age in (0, 1):
                with self.subTest(peer=peer, local=local, age=age):
                    self.assertEqual(self.make(peer, local, age=age), model_cookie(SECRET, AT, peer, local, age))

    def test_this_and_the_previous_period(self):
        cookie = self.make(self.PEER, self.LOCAL)
        self.assertTrue(self.check(self.PEER, self.LOCAL, cookie))
        self.assertTrue(self.check(self.PEER, self.LOCAL, cookie, at=AT + PERIOD))
        self.assertFalse(self.check(self.PEER, self.LOCAL, cookie, at=AT + 2 * PERIOD))
        self.assertFalse(self.check(self.PEER, self.LOCAL, cookie, at=AT - PERIOD))

    def test_other_address_or_port(self):
        cookie = self.make(self.PEER, self.LOCAL)
        for peer, local in ((("127.0.0.10", 40001), self.LOCAL), (("127.0.0.9", 40002), self.LOCAL),
                            (self.PEER, ("127.0.0.1", 1813)), (self.PEER, ("127.0.0.2", 1812))):
            with self.subTest(peer=peer, local=local):
                self.assertFalse(self.check(peer, local, cookie))
        cookie6 = self.make(self.PEER6, self.LOCAL6)
        self.assertFalse(self.check(("fe80::1", 40001, 4), self.LOCAL6, cookie6), "another scope")

    def test_other_length_or_secret(self):
        cookie = self.make(self.PEER, self.LOCAL)
        self.assertFalse(self.check(self.PEER, self.LOCAL, cookie[:-1]))
        self.assertFalse(self.check(self.PEER, self.LOCAL, cookie + b"\0"))
        other = ctypes.byref(self.cookie_input(self.PEER, self.LOCAL, secret=bytes(32)))
        self.assertFalse(self.lib.dtls_cookie_check(other, AT, cookie, len(cookie)))

    def test_no_clock(self):
        self.assertIsNone(self.make(self.PEER, self.LOCAL, at=-1))


class HelloVerifyRequest(CookieInputCase, DtlsCookie, TlsTestCase):
    """dtls_make_hvr() gives the bytes of the HelloVerifyRequest of tac_plus-ng, except the cookie of its secret."""

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls"}
    BODY = TLS_REALM + RADIUS_DEVICES + RADSEC

    @classmethod
    def setUpClass(cls):
        cls.lib = library()
        if not tls.dtls_client_available("-dtls1_2"):
            raise unittest.SkipTest("openssl s_client has no -dtls1_2 or no -bind")
        super().setUpClass()

    def hvr(self, hello, peer, local):
        out = ctypes.create_string_buffer(HVR_LEN)
        self.assertTrue(self.lib.dtls_make_hvr(ctypes.byref(self.cookie_input(peer, local)), AT, hello, len(hello), out))
        return out.raw

    def test_bytes_of_the_daemon(self):
        hello = dtls_first_hello(self.ca.cert, self.certs["certnas"], "-dtls1_2")
        later = hello[:5] + (7).to_bytes(6, "big") + hello[11:]   # another record sequence number: the reply copies it
        seq1 = hello[:17] + (1).to_bytes(2, "big") + hello[19:]    # message sequence 1: the reply copies it too
        for name, datagram in (("first", hello), ("record sequence 7", later), ("message sequence 1", seq1)):
            with self.subTest(name):
                s = self.client()
                (wire,) = self.replies(datagram, s)
                peer, local = s.getsockname(), s.getpeername()
                mine = self.hvr(datagram, peer, local)
                self.assertEqual(len(wire), HVR_LEN)
                self.assertEqual(wire[:-COOKIE_LEN].hex(), self.expected_head(datagram).hex(), "the HelloVerifyRequest of the daemon")
                self.assertEqual(mine[:-COOKIE_LEN].hex(), wire[:-COOKIE_LEN].hex())
                self.assertEqual(mine[-COOKIE_LEN:], model_cookie(SECRET, AT, peer, local))

    @staticmethod
    def expected_head(hello):
        """RFC 6347 4.2.1 up to the cookie: DTLS 1.0 in the record and the message, the epoch, record sequence and message
        sequence of the ClientHello."""
        record = b"\x16\xfe\xff" + hello[3:11] + (12 + 3 + COOKIE_LEN).to_bytes(2, "big")
        n = (3 + COOKIE_LEN).to_bytes(3, "big")
        return record + b"\x03" + n + hello[17:19] + bytes(3) + n + b"\xfe\xff" + bytes([COOKIE_LEN])

    def test_short_client_hello(self):
        out = ctypes.create_string_buffer(HVR_LEN)
        args = (ctypes.byref(self.cookie_input(("127.0.0.9", 1), ("127.0.0.1", 2))), AT)
        self.assertFalse(self.lib.dtls_make_hvr(*args, bytes(24), 24, out))
        self.assertTrue(self.lib.dtls_make_hvr(*args, bytes(25), 25, out))


def client_hello(versions=(0xfefc, 0xfefd), cookie=b"", cookie13=False, msg_seq=0, cut=None):
    """A DTLS record with a ClientHello. versions: those of supported_versions (None: no such extension); cookie: the
    DTLS 1.2 cookie; cookie13: the cookie extension of DTLS 1.3; cut: the first fragment of that many body bytes."""
    ext = b""
    if versions is not None:
        v = b"".join(struct.pack("!H", x) for x in versions)
        ext += struct.pack("!HHB", 43, 1 + len(v), len(v)) + v
    if cookie13:
        ext += struct.pack("!HHH", 44, 2 + 4, 4) + b"\x01\x02\x03\x04"
    ext += struct.pack("!HHHH", 10, 4, 2, 29)   # supported_groups: X25519
    body = (b"\xfe\xfd" + bytes(32) + b"\x00" + bytes([len(cookie)]) + cookie + struct.pack("!HH", 2, 0x1301) + b"\x01\x00"
            + struct.pack("!H", len(ext)) + ext)
    frag = body if cut is None else body[:cut]
    msg = b"\x01" + len(body).to_bytes(3, "big") + struct.pack("!H", msg_seq) + bytes(3) + len(frag).to_bytes(3, "big") + frag
    return b"\x16\xfe\xfd" + bytes(8) + struct.pack("!H", len(msg)) + msg


class HelloClassify(unittest.TestCase):
    """dtls_hello_classify(): the decision for the first datagram of a new DTLS client."""

    NONE, COOKIE, PENDING, HVR, NO_HVR = range(5)
    V12, V13, V12_13 = 0xfd, 0xfc, 0xfdfc   # the version sets of a listener (the low byte of each version)

    @classmethod
    def setUpClass(cls):
        cls.lib = library()
        cls.dtls13 = "dtls1.3" in features()

    def needs_dtls13(self):
        if not self.dtls13:
            self.skipTest("libmavis built without DTLS 1.3 (OpenSSL 4.1 or later)")

    def classify(self, data, versions, wait=0, valid=False):
        """(result, the hvr_alternative of each can_wait() call, the number of cookie_valid() calls)"""
        waits, checks = [], []

        def can_wait(arg, hvr_alternative):
            waits.append(hvr_alternative)
            return wait

        def cookie_valid(arg, cookie, n):
            checks.append(n)
            return int(valid)

        hello, parsed = DtlsHello(), ctypes.c_int()
        r = self.lib.dtls_hello_classify(data, len(data), versions, COOKIE_VALID(cookie_valid), CAN_WAIT(can_wait), None,
                                         ctypes.byref(hello), ctypes.byref(parsed))
        return r, waits, len(checks)

    def test_hello13_waits(self):
        self.needs_dtls13()
        for name, versions, alternative in (("DTLS 1.2 and 1.3", self.V12_13, 1), ("DTLS 1.3", self.V13, 0)):
            with self.subTest(name):
                self.assertEqual(self.classify(client_hello(), versions, wait=1)[:2], (self.PENDING, [alternative]))

    def test_first_fragment_waits(self):
        self.needs_dtls13()
        for versions in (self.V12_13, self.V13):
            with self.subTest(versions=hex(versions)):
                self.assertEqual(self.classify(client_hello(cut=40), versions, wait=1)[:2], (self.PENDING, [0]))

    def test_hello13_that_cannot_wait_gets_the_hello_verify_request(self):
        self.needs_dtls13()
        self.assertEqual(self.classify(client_hello(), self.V12_13)[:2], (self.HVR, [1]))
        self.assertEqual(self.classify(client_hello(versions=(0xfefc,)), self.V12_13)[:2], (self.NO_HVR, [0]))

    def test_first_fragment_that_cannot_wait_gets_nothing(self):
        self.needs_dtls13()
        self.assertEqual(self.classify(client_hello(cut=40), self.V12_13)[:2], (self.NONE, [0]))

    def test_hello_with_the_cookie_extension_gets_nothing(self):
        for versions in (self.V12_13, self.V12) if self.dtls13 else (self.V12,):
            with self.subTest(versions=hex(versions)):
                self.assertEqual(self.classify(client_hello(cookie13=True, msg_seq=1), versions, wait=1)[:2], (self.NO_HVR, []))

    def test_no_wait_without_dtls13_on_the_listener(self):
        hellos = (client_hello(), client_hello(cut=40), client_hello(versions=None), client_hello(cookie13=True))
        for i, data in enumerate(hellos):
            for versions in (self.V12, 0):
                with self.subTest(hello=i, versions=hex(versions)):
                    self.assertEqual(self.classify(data, versions, wait=1)[1], [])

    def test_first_fragment_without_dtls13_on_the_listener_gets_the_hello_verify_request(self):
        self.assertEqual(self.classify(client_hello(cut=40), self.V12, wait=1)[:2], (self.HVR, []))

    def test_hello12_with_message_sequence_1_and_a_wrong_cookie(self):
        data = client_hello(versions=None, cookie=bytes(COOKIE_LEN), msg_seq=1)
        for versions in (self.V12_13, self.V12) if self.dtls13 else (self.V12,):
            with self.subTest(versions=hex(versions)):
                self.assertEqual(self.classify(data, versions, wait=1), (self.HVR, [], 1))

    def test_valid_cookie(self):
        data = client_hello(versions=(0xfefd,), cookie=bytes(COOKIE_LEN))
        self.assertEqual(self.classify(data, self.V12, valid=True), (self.COOKIE, [], 1))
        self.assertEqual(self.classify(data, self.V13, valid=True), (self.NO_HVR, [], 0), "no cookie check for DTLS 1.2 on a DTLS 1.3 listener")

    def test_hello_with_later_records_does_not_wait(self):
        """As a ClientHello that cannot wait: the HelloVerifyRequest if it offers DTLS 1.2 too, else nothing."""
        self.needs_dtls13()
        later = record(fragment(11, bytes(8), 8, 0, msg_seq=2))
        for name, data, versions, result in (
                ("DTLS 1.2 and 1.3", client_hello() + later, self.V12_13, self.HVR),
                ("DTLS 1.3 only", client_hello(versions=(0xfefc,)) + later, self.V12_13, self.NO_HVR),
                ("DTLS 1.3 listener", client_hello() + later, self.V13, self.NO_HVR),
                ("first fragment", client_hello(cut=40) + later, self.V12_13, self.NONE)):
            with self.subTest(name):
                self.assertEqual(self.classify(data, versions, wait=1)[:2], (result, []))

    def test_later_fragment_or_cookie_in_a_fragment_gets_nothing(self):
        for name, data in (("message sequence 1", client_hello(cut=40, msg_seq=1)),
                           ("cookie", client_hello(cookie=bytes(COOKIE_LEN), cut=80))):
            for versions in (self.V12, self.V12_13) if self.dtls13 else (self.V12,):
                with self.subTest(name, versions=hex(versions)):
                    self.assertEqual(self.classify(data, versions, wait=1)[:2], (self.NONE, []))


def fragment(msg_type, data, msg_len, offset, msg_seq=0):
    """A DTLS handshake fragment (RFC 6347 4.2.2): data at offset of a message of msg_len bytes."""
    return (bytes([msg_type]) + msg_len.to_bytes(3, "big") + struct.pack("!H", msg_seq) + offset.to_bytes(3, "big")
            + len(data).to_bytes(3, "big") + data)


def record(body, content_type=22, epoch=0, version=b"\xfe\xfd", seq=0):
    """A DTLS 1.2 record (RFC 6347 4.1)."""
    return bytes([content_type]) + version + struct.pack("!H", epoch) + seq.to_bytes(6, "big") + struct.pack("!H", len(body)) + body


class HelloOnly(unittest.TestCase):
    """dtls_hello_only(): each record of a datagram has only fragments of a ClientHello of message sequence 0 or 1."""

    @classmethod
    def setUpClass(cls):
        cls.lib = library()

    def only(self, data):
        return self.lib.dtls_hello_only(data, len(data))

    def body(self, msg_seq=0):
        """The body of the ClientHello of client_hello(), and the record of it."""
        data = client_hello(msg_seq=msg_seq)
        return data[25:], data

    def test_client_hello_records(self):
        body, whole = self.body()
        n = len(body)
        first, rest = fragment(1, body[:40], n, 0), fragment(1, body[40:], n, 40)
        for name, data in (("whole", whole), ("message sequence 1", self.body(1)[1]), ("first fragment", client_hello(cut=40)),
                           ("later fragment", record(rest)), ("two records", record(first) + record(rest)),
                           ("two fragments in one record", record(first + rest)),
                           ("record version DTLS 1.0", record(first, version=b"\xfe\xff"))):
            with self.subTest(name):
                self.assertEqual(self.only(data), 1)

    def test_other_records(self):
        body, whole = self.body()
        n = len(body)
        later = record(fragment(11, bytes(8), 8, 0, msg_seq=2))
        rest = body[40:]
        for name, data in (("empty", b""), ("message sequence 2", record(fragment(1, rest, n, 40, msg_seq=2))),
                           ("Certificate", later), ("epoch 1", record(fragment(1, rest, n, 40), epoch=1)),
                           ("alert", record(b"\x02\x28", content_type=21)),
                           ("application data", record(bytes(32), content_type=23)),
                           ("DTLS 1.3 header", b"\x2c\x00\x07\x00\x20" + bytes(32)),
                           ("ClientHello and Certificate", whole + later),
                           ("ClientHello and Certificate in one record", record(fragment(1, body, n, 0) + fragment(11, bytes(8), 8, 0, 2))),
                           ("record longer than the datagram", whole[:-1]), ("bytes after the records", whole + bytes(5)),
                           ("fragment beyond the message", record(fragment(1, rest, n, n - len(rest) + 1))),
                           ("fragment longer than the record", record(fragment(1, rest, n, 40)[:-1])),
                           ("empty fragment", record(fragment(1, b"", n, 40))),
                           ("first fragment that does not parse", record(fragment(1, b"\x03\x03" + body[2:40], n, 0)))):
            with self.subTest(name):
                self.assertEqual(self.only(data), 0)


def hello_body(size, first=b"\xfe\xfd"):
    """The body of a ClientHello of client_hello() with a padding extension to size bytes; first: its first bytes."""
    body = client_hello()[25:]
    ext, pad = body[-17:], size - len(body) - 4     # supported_versions and supported_groups
    body = body[:-19] + struct.pack("!H", len(ext) + 4 + pad) + ext + struct.pack("!HH", 21, pad) + bytes(pad)
    return first + body[len(first):]


BIO_CTRL_PENDING = 10
FRAGMENT_MAX = 500          # DTLS_PENDING_FRAGMENT_MAX: a record of the feed holds at most 512 bytes
QUEUE_MAX = 66              # DTLS_PENDING_QUEUE_MAX


class RbioCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = library()

    def bio(self):
        b = self.lib.dtls_rbio_new()
        self.assertTrue(b)
        self.addCleanup(self.lib.BIO_free, b)
        return b

    def write(self, bio, data, state=None, waiting=1):
        """(result, the datagram after the call: the renumber step changes it in place)"""
        buf = ctypes.create_string_buffer(data, len(data))
        return self.lib.dtls_rbio_write(bio, state, waiting, buf, len(data)), buf.raw

    def read(self, bio):
        """The datagrams in the BIO."""
        out, buf = [], ctypes.create_string_buffer(65536)
        while self.lib.BIO_ctrl(bio, BIO_CTRL_PENDING, 0, None):
            n = self.lib.BIO_read(bio, buf, len(buf))
            self.assertGreater(n, 0)
            out.append(buf.raw[:n])
        return out


class RbioWrite(RbioCase):
    """dtls_rbio_write() without an input state: each datagram goes into the read BIO as it is."""

    def test_datagrams_as_they_are(self):
        bio = self.bio()
        hello = client_hello()
        datagrams = [hello, record(b"\x02\x28", content_type=21), b"\x2c\x00\x07\x00\x20" + bytes(32)]
        for d in datagrams:
            self.assertEqual(self.write(bio, d, waiting=0), (1, d))
        self.assertEqual(self.write(bio, b"", waiting=0)[0], 0, "an empty datagram")
        if self.lib.OpenSSL_version_num() < 0x30200000:
            self.skipTest("BIO_s_mem() before OpenSSL 3.2: no datagram boundaries")
        self.assertEqual(self.read(bio), datagrams, "BIO_s_dgram_mem(): one read for each datagram")

    def test_waiting_without_state(self):
        self.assertEqual(self.write(self.bio(), client_hello(), waiting=1)[0], -1)


class PendingInput(RbioCase):
    """The input of a handshake that waits for its cookie (dtls_rbio_write()). OpenSSL reads only records that the
    feed writes: one record with one ClientHello fragment of at most 500 bytes in each BIO datagram, with the record
    sequence numbers of the feed from 0 up."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if "dtls1.3" not in features():
            raise unittest.SkipTest("libmavis built without DTLS 1.3 (OpenSSL 4.1 or later): no handshake waits")

    def state(self):
        p = ctypes.c_void_p(self.lib.dtls_pending_input_new())
        self.assertTrue(p)
        self.addCleanup(self.lib.dtls_pending_done, ctypes.byref(p))
        return p

    def feed(self, bio, state, *datagrams):
        return [self.write(bio, d, state)[0] for d in datagrams]

    def assertRecords(self, datagrams, seq=0):
        """Each datagram is one record of the feed, with one fragment: [(msg_seq, msg_len, offset, bytes)]"""
        out = []
        for i, d in enumerate(datagrams):
            self.assertEqual(d[:5], b"\x16\xfe\xfd\x00\x00", "type, version, epoch")
            self.assertEqual(int.from_bytes(d[5:11], "big"), seq + i, "record sequence number")
            n = int.from_bytes(d[11:13], "big")
            self.assertEqual(len(d), 13 + n)
            self.assertLessEqual(n, 512)
            h = d[13:]
            self.assertEqual(h[0], 1)
            self.assertEqual(int.from_bytes(h[9:12], "big"), n - 12, "one fragment")
            out.append((int.from_bytes(h[4:6], "big"), int.from_bytes(h[1:4], "big"), int.from_bytes(h[6:9], "big"), h[12:]))
        return out

    @staticmethod
    def joined(fragments, msg_seq):
        data = bytearray()
        for seq, _, off, b in fragments:
            if seq == msg_seq:
                data[off:off + len(b)] = b
        return bytes(data)

    def test_records_of_the_feed(self):
        bio, state = self.bio(), self.state()
        body = hello_body(1510)
        first, rest = fragment(1, body[:1200], 1510, 0), fragment(1, body[1200:], 1510, 1200)
        self.assertEqual(self.feed(bio, state, record(first, seq=7), record(rest, seq=1 << 40)), [1, 1])
        frags = self.assertRecords(self.read(bio))
        self.assertEqual(len(frags), 4)
        self.assertEqual({(seq, n) for seq, n, _, _ in frags}, {(0, 1510)})
        self.assertEqual(self.joined(frags, 0), body)
        # the second ClientHello: whole, in two records of one datagram
        body1 = hello_body(700)
        self.assertEqual(self.feed(bio, state, record(fragment(1, body1[:300], 700, 0, 1)) + record(fragment(1, body1[300:], 700, 300, 1))), [1])
        frags = self.assertRecords(self.read(bio), seq=4)
        self.assertEqual([(s, n, off) for s, n, off, _ in frags], [(1, 700, 0), (1, 700, 500)], "written when whole")
        self.assertEqual(self.joined(frags, 1), body1)

    def test_dropped_datagrams_change_nothing(self):
        bio, state = self.bio(), self.state()
        body = hello_body(1000)
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[:400], 1000, 0))), [1])
        self.read(bio)
        alert = record(b"\x02\x28", content_type=21)
        for name, d in (("empty", b""), ("alert", alert), ("a ClientHello and an alert", record(fragment(1, body[400:], 1000, 400)) + alert),
                        ("message sequence 0 of another length", record(fragment(1, body[400:], 1001, 400))),
                        ("a fragment of the right length after one of another length",
                         record(fragment(1, body[400:500], 1001, 400)) + record(fragment(1, body[500:], 1000, 500))),
                        ("second message above 18432 bytes", record(fragment(1, bytes(10), 18433, 100, 1))),
                        ("fragment beyond the message", record(fragment(1, body[400:], 1000, 401))),
                        ("DTLS 1.3 header", b"\x2c\x00\x07\x00\x20" + bytes(32))):
            with self.subTest(name):
                self.assertEqual(self.feed(bio, state, d), [0])
                self.assertEqual(self.read(bio), [])
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[400:], 1000, 400))), [1])
        self.assertEqual(len(self.assertRecords(self.read(bio), seq=1)), 2, "the numbers go on after the drops")

    def test_longest_message(self):
        """The first ClientHello has at most 16384 bytes, the second one at most 18432: its cookie and a key share
        of another group."""
        bio, state = self.bio(), self.state()
        self.assertEqual(self.feed(self.bio(), self.state(), record(fragment(1, hello_body(16385)[:4000], 16385, 0))), [0])
        body = hello_body(16384)
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[:4000], 16384, 0))), [1])
        self.assertEqual(self.feed(bio, state, record(fragment(1, hello_body(18433)[:4000], 18433, 0, 1))), [0])
        self.assertEqual(self.feed(bio, state, record(fragment(1, bytes(10), 18432, 100, 1))), [1])
        second = hello_body(18432)
        self.read(bio)
        self.assertEqual(self.feed(bio, state, *[record(fragment(1, second[i:i + 8000], 18432, i, 1)) for i in range(0, 18432, 8000)]),
                         [1, 1, 1])
        self.assertEqual(len(self.read(bio)), 37, "the whole second ClientHello")

    def test_queue(self):
        """At most 66 records wait in the BIO; a datagram above that is dropped whole. An empty BIO starts again."""
        bio, state = self.bio(), self.state()
        body = hello_body(16384)
        pieces = [record(fragment(1, body[i:i + FRAGMENT_MAX], 16384, i)) for i in range(0, 16384, FRAGMENT_MAX)]
        results = self.feed(bio, state, *[pieces[i % len(pieces)] for i in range(QUEUE_MAX - 1)])
        self.assertEqual([r > 0 for r in results], [True] * (QUEUE_MAX - 1))
        self.assertEqual(self.feed(bio, state, pieces[1] + pieces[2]), [0], "two records above the limit")
        self.assertEqual(self.feed(bio, state, pieces[1]), [1])
        self.assertEqual(self.feed(bio, state, pieces[1]), [0])
        buf = ctypes.create_string_buffer(600)
        self.assertGreater(self.lib.BIO_read(bio, buf, 600), 0)
        self.assertEqual(self.feed(bio, state, pieces[1]), [0], "records still wait")
        self.assertEqual(len(self.read(bio)), QUEUE_MAX - 1)
        self.assertEqual(self.feed(bio, state, pieces[1]), [1])

    def test_renewal(self):
        """Only a datagram with the first fragment of the first ClientHello again renews the time (result 2)."""
        bio, state = self.bio(), self.state()
        body = hello_body(1000)
        seed = record(fragment(1, body[:300], 1000, 0))
        self.assertEqual(self.feed(bio, state, seed), [1])
        other = hello_body(1000, first=b"\xfe\xfd" + b"\x01" * 32)
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[300:], 1000, 300)), record(fragment(1, other[:300], 1000, 0)),
                                   record(fragment(1, body[:63], 1000, 0)), record(fragment(1, hello_body(700)[:300], 700, 0, 1))),
                         [1, 1, 1, 1])
        self.assertEqual(self.feed(bio, state, seed, record(fragment(1, body[:64], 1000, 0)), record(fragment(1, body, 1000, 0))), [2, 2, 2])

    def test_collection_of_the_second_hello(self):
        """Fragments of message sequence 1 go to OpenSSL only as a whole message that parses. The last length wins, later
        bytes overwrite earlier ones, and after the message is written only its length is taken."""
        bio, state = self.bio(), self.state()
        self.assertEqual(self.feed(bio, state, client_hello()), [1])
        self.read(bio)
        body = hello_body(1200)
        self.assertEqual(self.feed(bio, state, record(fragment(1, bytes(50), 2000, 100, 1)), record(fragment(1, bytes(600), 1200, 600, 1)),
                                   record(fragment(1, body[700:], 1200, 700, 1))), [1, 1, 1])
        self.assertEqual(self.read(bio), [], "collected, not written")
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[:700], 1200, 0, 1))), [1])
        frags = self.assertRecords(self.read(bio), seq=1)
        self.assertEqual(self.joined(frags, 1), body, "later bytes overwrite earlier ones")
        self.assertEqual(self.feed(bio, state, record(fragment(1, bytes(10), 1201, 100, 1)), record(fragment(1, body, 1200, 0, 1)),
                                   record(fragment(1, body[5:9], 1200, 5, 1))), [0, 1, 1])
        self.assertEqual(len(self.read(bio)), 4, "the same length after the message is written")

    def test_whole_second_hello_sets_the_length(self):
        bio, state = self.bio(), self.state()
        self.feed(bio, state, client_hello())
        body = hello_body(300)
        self.assertEqual(self.feed(bio, state, record(fragment(1, bytes(10), 900, 100, 1)), record(fragment(1, body, 300, 0, 1)),
                                   record(fragment(1, hello_body(301), 301, 0, 1))), [1, 1, 0])

    def test_collection_that_does_not_parse(self):
        bio, state = self.bio(), self.state()
        self.feed(bio, state, client_hello())
        self.read(bio)
        body = hello_body(600)
        broken = body[:48] + b"\x03" + body[49:]   # the vector of supported_versions: only a whole ClientHello has it
        self.assertEqual(self.feed(bio, state, record(fragment(1, broken[:300], 600, 0, 1)), record(fragment(1, broken[300:], 600, 300, 1))), [1, 1])
        self.assertEqual(self.read(bio), [], "complete, and no ClientHello: forgotten")
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[300:], 600, 300, 1))), [1])
        self.assertEqual(self.read(bio), [], "the collection starts again")
        self.assertEqual(self.feed(bio, state, record(fragment(1, body[:300], 600, 0, 1))), [1])
        self.assertEqual(self.joined(self.assertRecords(self.read(bio), seq=1), 1), body)

    def test_after_the_cookie(self):
        """Until SSL_accept() returns 1: a ClientHello again is dropped; in other datagrams, the records of epoch 0 come
        after those of the feed, up to a record that is not one of DTLS 1.2."""
        bio, state = self.bio(), self.state()
        self.feed(bio, state, client_hello(), record(fragment(1, hello_body(1200), 1200, 0, 1)))
        self.assertEqual(len(self.read(bio)), 4)
        self.assertEqual(self.write(bio, client_hello(), state, waiting=0)[0], 0)
        self.assertEqual(self.write(bio, record(fragment(1, hello_body(1200), 1200, 0, 1), seq=9), state, waiting=0)[0], 0)
        self.assertEqual(self.read(bio), [])
        records = [record(b"\x01", 20, seq=1), record(b"\x02\x28", 21, seq=2), record(fragment(16, bytes(33), 33, 0, 2), seq=3),
                   record(bytes(20), 23, seq=4), record(bytes(8), 26, seq=5), record(bytes(40), 22, epoch=1, seq=6),
                   record(bytes(4), 21, seq=(1 << 48) - 2)]
        unified = b"\x2c\x00\x07\x00\x20" + bytes(32)
        data = b"".join(records) + unified + record(b"\x01", 20, seq=8)
        r, out = self.write(bio, data, state, waiting=0)
        self.assertEqual(r, 1)
        moved = [x[:5] + (int.from_bytes(x[5:11], "big") + 4).to_bytes(6, "big") + x[11:] for x in records[:5]]
        self.assertEqual(out, b"".join(moved + records[5:]) + unified + record(b"\x01", 20, seq=8))
        self.assertEqual(self.read(bio), [out])

    def test_without_state(self):
        bio = self.bio()
        self.assertEqual(self.write(bio, client_hello(), None, waiting=0), (1, client_hello()))
        self.assertEqual(self.read(bio), [client_hello()])

    def test_done(self):
        p = ctypes.c_void_p(self.lib.dtls_pending_input_new())
        self.assertTrue(p)
        self.lib.dtls_pending_done(ctypes.byref(p))
        self.assertIsNone(p.value)
        self.lib.dtls_pending_done(ctypes.byref(p))
        self.assertIsNone(p.value)

    def test_first_datagram_waits_only_if_the_feed_takes_it(self):
        """dtls_hello_classify() lets a first datagram wait only if the feed takes it with an empty state."""
        body, short = hello_body(16385), hello_body(200)
        small = [record(fragment(1, short[:40], 200, 0))] + [record(fragment(1, short[i:i + 1], 200, i)) for i in range(40, 40 + QUEUE_MAX)]
        for name, data, pending in (
                ("whole", client_hello(), True), ("first fragment", client_hello(cut=40), True),
                ("66 records", b"".join(small[:QUEUE_MAX]), True), ("67 records", b"".join(small), False),
                ("message above 16384 bytes", record(fragment(1, body[:100], 16385, 0)), False),
                ("a second length in the datagram", client_hello(cut=40) + record(fragment(1, bytes(10), 1000, 50)), False),
                ("a later message", client_hello() + record(fragment(11, bytes(8), 8, 0, 2)), False)):
            with self.subTest(name):
                hello, parsed = DtlsHello(), ctypes.c_int()
                r = self.lib.dtls_hello_classify(data, len(data), HelloClassify.V12_13, COOKIE_VALID(lambda *a: 0),
                                                 CAN_WAIT(lambda *a: 1), None, ctypes.byref(hello), ctypes.byref(parsed))
                self.assertEqual(r == HelloClassify.PENDING, pending)
                self.assertEqual(self.write(self.bio(), data, self.state())[0] > 0, pending)
