"""mavistest: a MAVIS module called without an event loop gives its answer back to the caller."""

import os
import re
import subprocess
import sys
import unittest

from tactest import DaemonTestCase
from tactest.daemon import prefix, sanitizer_env

# external-mt framing: answers each request with its attributes and RESULT ACK
MT_BACKEND = r"""
import os, struct, sys

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

while True:
    magic, length, _ = struct.unpack("!III", exact(12))
    out = b"".join(line + b"\n" for line in exact(length).split(b"\n") if line) + b"6 ACK\n"
    os.write(1, struct.pack("!III", magic, len(out), 0) + out)
"""


@unittest.skipUnless(os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_external-mt.so")),
                     "configure builds external-mt only if it finds pthread")
class MavistestExternalMt(DaemonTestCase):
    CONFIG = None

    def mavistest(self, exec_args, loops):
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = external-mt {{
		exec = {exec_args}
	}}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), "-l", str(loops), cfg, "test", "TACPLUS", "alice",
                            "pw"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        # mavistest prints each answer after "Output"
        outputs = stderr.split("\nOutput ")[1:]
        self.assertEqual(len(outputs), loops, stderr)
        return outputs, stderr

    def test_answer(self):
        backend = self.scratch_file("backend.py", MT_BACKEND)
        # three requests: each one leaves the module before the next one comes
        outputs, stderr = self.mavistest(f'"{sys.executable}" "{sys.executable}" "{backend}"', 3)
        for output in outputs:
            self.assertRegex(output, re.compile(r"^RESULT\s+ACK$", re.M), stderr)

    def test_throttled_respawn(self):
        # each child exits at the first byte of a request, so the module starts new children until it throttles
        outputs, stderr = self.mavistest(f'"{sys.executable}" "{sys.executable}" "-c" "import os; os.read(0, 1)"', 2)
        # the first request is in the module when the respawn throttles, the second comes in after it
        for output in outputs:
            self.assertRegex(output, re.compile(r"^RESULT\s+ERR$", re.M), stderr)
