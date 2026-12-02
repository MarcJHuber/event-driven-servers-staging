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

    def test_answer(self):
        backend = self.scratch_file("backend.py", MT_BACKEND)
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = external-mt {{
		exec = "{sys.executable}" "{sys.executable}" "{backend}"
	}}
}}
""")
        # three requests: each one leaves the module before the next one comes
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), "-l", "3", cfg, "test", "TACPLUS", "alice", "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        # mavistest prints each answer after "Output"
        outputs = stderr.split("\nOutput ")[1:]
        self.assertEqual(len(outputs), 3, stderr)
        for output in outputs:
            self.assertRegex(output, re.compile(r"^RESULT\s+ACK$", re.M), stderr)
