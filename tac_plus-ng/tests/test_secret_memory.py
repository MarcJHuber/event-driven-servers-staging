"""tac_plus-ng keeps the secrets of its configuration out of core dumps, and erases the secrets of a back-end profile.

The tests read the memory of the worker as test_password_copies does. A
secret of the configuration stays in use until the process ends, so it must
be in memory that a core dump leaves out: the "dd" flag in /proc/<pid>/smaps.
A reload starts a new process image (execve), so no process frees an old
configuration while it runs. "coredump directory" keeps the worker dumpable,
so the test can read its memory.
"""

import base64
import os
import re
import shutil
import tempfile
import time
import unittest
from unittest import mock

from tactest import LINUX, DaemonTestCase, Stub, features, needs_loopback_net, tacacs
from test_authen import build_failing_mem_alloc
from test_password_copies import PasswordCopiesCase, copies
from test_radius import DICTIONARY
from test_tacng_crypt import tacng_crypt

C7 = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
TYPE6 = "openssl" in features()
PSK = "psk" in features()
NAS = "127.0.0.6"


def marker(name):
    """A secret that occurs nowhere else."""
    return f"{name}-{os.urandom(12).hex()}"


def type7(secret, seed=5):
    """secret in the reversible type 7 form."""
    return f"{seed:02d}" + "".join(f"{c ^ C7[(seed + i) % len(C7)]:02X}" for i, c in enumerate(secret.encode()))


def dontdump_regions(pid):
    """[(start, end)] of the regions of pid that a core dump leaves out."""
    regions, start = [], None
    with open(f"/proc/{pid}/smaps") as f:
        for line in f:
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) ", line)
            if m:
                start, end = int(m.group(1), 16), int(m.group(2), 16)
            elif line.startswith("VmFlags:") and " dd" in line:
                regions.append((start, end))
    return regions


# in the body, where the test expands $tmp
DUMPABLE = '\tcoredump directory = "$tmp"\n'


@unittest.skipUnless(os.path.exists("/proc/self/smaps"), "the kernel has no /proc/<pid>/smaps")
class ConfigSecrets(PasswordCopiesCase):
    KEY = marker("key")
    KEY7 = marker("key7")
    RADIUS = marker("radius")
    PASSWORD = marker("password")
    ENABLE7 = marker("enable7")
    TACNG_KEY = marker("tacng-key")
    ENABLE_TACNG = marker("enable-tacng")
    PSK, PSK_HEX, PSK_BASE64 = marker("psk"), marker("psk-hex"), marker("psk-base64")
    UDP = True

    @classmethod
    def secrets(cls):
        return ([cls.KEY, cls.KEY7, cls.RADIUS, cls.PASSWORD, cls.ENABLE7]
                + ([cls.TACNG_KEY, cls.ENABLE_TACNG] if TYPE6 else [])
                + ([cls.PSK, cls.PSK_HEX, cls.PSK_BASE64] if PSK else []))

    @classmethod
    def setUpClass(cls):
        tacng = ""
        if TYPE6:
            code, out, err = tacng_crypt("-v", "1", "-e", cls.TACNG_KEY, cls.ENABLE_TACNG)
            if code:
                raise RuntimeError("tacng_crypt: " + err)
            tacng = f"enable 14 = tacng '{out.strip().replace('$', '$$')}'"  # $ starts a variable in the test config
        psk = "".join(f"""
	device psk-{name} {{
		address = {address}
		tls psk id = {name}
		tls psk key = {value}
	}}""" for name, address, value in (
            ("clear", "127.0.0.8", f"clear {cls.PSK}"),
            ("hex", "127.0.0.9", f"hex {cls.PSK_HEX.encode().hex()}"),
            ("base64", "127.0.0.10", f'base64 "{base64.b64encode(cls.PSK_BASE64.encode()).decode()}"'))) if PSK else ""
        cls.CONFIG = DUMPABLE + f"""
	include = "{DICTIONARY}"
	{f"tacng-key = {cls.TACNG_KEY}" if TYPE6 else ""}
	device secret-nas {{
		address = {NAS}
		key = {cls.KEY}
		key = 7 {type7(cls.KEY7)}
		radius.key = {cls.RADIUS}
	}}{psk}
	user alice {{
		password login = clear {cls.PASSWORD}
		enable 15 = 7 {type7(cls.ENABLE7)}
		{tacng}
	}}
	ruleset {{ rule {{ script {{ permit }} }} }}
"""
        super().setUpClass()

    @needs_loopback_net
    def test_not_in_a_core_dump(self):
        """Each copy of a secret, also a type 7 or tacng one after the decryption, is in a "dd" region."""
        with self.connect(source=NAS, key=self.KEY) as c:
            self.assertEqual(c.ascii_login("alice", self.PASSWORD).status_name, "PASS")
        with self.connect(source=NAS, key=self.KEY7) as c:
            self.assertEqual(c.enable(self.ENABLE7, user="alice").status_name, "PASS")
        if TYPE6:
            with self.connect(source=NAS, key=self.KEY) as c:
                self.assertEqual(c.enable(self.ENABLE_TACNG, user="alice", priv_lvl=14).status_name, "PASS")
        c = self.radius(self.RADIUS, source=NAS)
        self.assertEqual(c.access_request("alice", self.PASSWORD, message_authenticator=True).code_name,
                         "Access-Accept")
        c.close()
        (pid,) = self.daemon.workers()
        dd = dontdump_regions(pid)
        found = copies(pid, *self.secrets())
        self.assertEqual({secret for secret, _ in found}, set(self.secrets()), "the scan does not see each secret")
        self.assertEqual([(secret, at) for secret, at in found if not any(s <= int(at, 16) < e for s, e in dd)], [],
                         "a core dump has secrets of the configuration")


class BackendProfile(PasswordCopiesCase):
    """A back-end profile lives as long as the MAVIS user or the connection of its device: its secrets go with it."""

    HOST = "127.0.0.7"
    CONFIG = DUMPABLE + Stub.module(childs=(1, 1)) + f"""
	mavis cache timeout = 0
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	device mavis7 {{
		address = {HOST}
		mavis backend = yes
	}}
	ruleset {{ rule {{ script {{ permit }} }} }}
"""

    @needs_loopback_net
    def test_device_key(self):
        key = marker("profile-key")
        Stub(self.daemon).set(users={"bob": {"password": "bobpw"}}, hosts={self.HOST: f"{{ key = {key} }}"})
        with self.connect(source=self.HOST, key=key) as c:
            self.assertEqual(c.pap("bob", "bobpw").status_name, "PASS")
        self.assert_no_copies(passwords=(key,))

    @needs_loopback_net
    def test_rejected_device_key(self):
        """A host profile with a parse error after the key leaves no copy of the key in the parse buffer."""
        key = marker("profile-key")
        Stub(self.daemon).set(users={"bob": {"password": "bobpw"}}, hosts={self.HOST: f"{{ key = {key} bogus }}"})
        self.assertRejected(source=self.HOST, msg="the daemon accepted the host")
        self.assert_no_copies(passwords=(key,))

    @unittest.skipUnless(PSK, "a build without TLS-PSK")
    @needs_loopback_net
    def test_rejected_base64_psk(self):
        """The base64 PSK parse erases its decode buffer also when the PSK is malformed or too long."""
        for name, tail in (("malformed", "."), ("too-long", "")):
            with self.subTest(name):
                psk = marker("profile-psk-" + name).encode()
                # a length of 3n, so no "=" ends the decode; the start of a large stack buffer stays longest
                value = base64.b64encode(psk + b"p" * (3000 - len(psk))).decode() + tail
                Stub(self.daemon).set(users={"bob": {"password": "bobpw"}},
                                      hosts={self.HOST: f'{{ tls psk key = base64 "{value}" }}'})
                self.assertRejected(source=self.HOST, msg="the daemon accepted the host")
                self.assert_no_copies(passwords=(psk,))

    def test_enable_password(self):
        enable = marker("profile-enable")
        Stub(self.daemon).set(users={"bob": {"password": "bobpw", "profile": f"{{ enable 15 = clear {enable} }}"}})
        with self.connect() as c:
            self.assertEqual(c.pap("bob", "bobpw").status_name, "PASS")
        with self.connect() as c:
            self.assertEqual(c.enable(enable, user="bob").status_name, "PASS")
        self.assert_no_copies(passwords=(enable,))


@unittest.skipUnless(LINUX, "LD_PRELOAD of a Linux build")
class ProfileSecretWithoutMemory(DaemonTestCase):
    """Without memory for a secret of a back-end profile, the worker stops with EX_OSERR, not with SIGSEGV."""

    CONFIG = None

    def test_enable_password(self):
        enable = marker("enable-" + "x" * 180)      # a length that no other allocation of the login has
        tmp = tempfile.mkdtemp(prefix="tactest-mem-alloc-")
        self.addCleanup(shutil.rmtree, tmp, True)
        env = build_failing_mem_alloc(tmp, size=8 + len(enable), arm=True)      # sizeof(struct pwdat) and the password
        if not env:
            self.skipTest("no C compiler for the LD_PRELOAD wrapper")
        count, arm = env["FAIL_MEM_ALLOC_COUNT"], env["FAIL_MEM_ALLOC_ARM"]
        with mock.patch.dict(os.environ, env):
            d = self.start_daemon(BackendProfile.CONFIG)
        Stub(d).set(users={"bob": {"password": "bobpw", "profile": f"{{ enable 15 = clear {enable} }}"}})
        (worker,) = d.workers()
        open(arm, "w").close()
        with self.connect(daemon=d) as c, self.assertRaises(tacacs.Closed):
            c.pap("bob", "bobpw")
        deadline = time.monotonic() + 5
        while worker in d.workers() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertNotIn(worker, d.workers())
        d.baseline.forget(worker)       # the crash detectors still see a SIGSEGV
        d.baseline.forget_mavis_children()
        self.assertEqual(os.path.getsize(count), 1, "the wrapper did not fail the allocation")
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("bob", "bobpw").status_name, "PASS")


if __name__ == "__main__":
    unittest.main()
