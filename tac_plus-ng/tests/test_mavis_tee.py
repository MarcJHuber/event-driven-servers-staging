"""The tee module writes only to files that it opened."""

import os
import subprocess
import tempfile

from tactest import DaemonTestCase
from tactest.daemon import prefix, sanitizer_env


class Tee(DaemonTestCase):
    def test_one_path_writes_to_no_other_descriptor(self):
        """With "path in" only, the module has no file for the answers: it writes them nowhere, not to descriptor 0."""
        requests = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "requests.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path in = "{requests}" }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        # descriptor 0 of mavistest: a file that it can write to
        with tempfile.TemporaryFile() as stdin:
            p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                               stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                               env=sanitizer_env(), check=False)
            self.assertEqual(p.returncode, 0, p.stderr)
            stdin.seek(0)
            self.assertEqual(stdin.read(), b"")
        with open(requests, "rb") as f:
            self.assertIn(b"\n4 alice\n", f.read())

    def test_path_out_only(self):
        """With "path out" only, the module writes the answers to that file."""
        answers = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "answers.log")
        cfg = self.scratch_file("mavistest.cfg", f"""id = test {{
	mavis module = tee {{ path out = "{answers}" }}
	mavis module = null {{ script in = {{ set $RESULT = ACK return }} }}
}}
""")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), cfg, "test", "TACPLUS", "alice", "pw"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                           env=sanitizer_env(), check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(answers, "rb") as f:
            self.assertIn(b"\n6 ACK\n", f.read())
