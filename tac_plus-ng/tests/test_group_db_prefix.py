"""The group namespace must exercise the installation selected by the caller."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tactest import GROUP_DB, LINUX, binary, prefix, run_with_group_db


@unittest.skipUnless(LINUX and shutil.which("unshare"), "requires Linux unshare")
class GroupNamespace(unittest.TestCase):
    def test_relative_installation_prefix(self):
        if os.environ.get(GROUP_DB):
            expected = os.environ["TACTEST_EXPECTED_DAEMON"]
            self.assertTrue(os.path.samefile(binary(), expected))
            return

        selected = prefix()
        expected = binary()
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as caller:
            os.symlink(selected, os.path.join(caller, "installed"))
            os.chdir(caller)
            try:
                with patch.dict(os.environ, TACTEST_PREFIX="./installed", TACTEST_EXPECTED_DAEMON=expected):
                    run_with_group_db(self, "", self.id())
            finally:
                os.chdir(previous)

    def test_skipped_child_is_reported(self):
        if os.environ.get(GROUP_DB):
            self.skipTest("group namespace test skipped")
        with self.assertRaisesRegex(AssertionError, "group namespace test skipped"):
            run_with_group_db(self, "", self.id())


class RunTestsPrefix(unittest.TestCase):
    def test_relative_prefix_with_cdpath(self):
        runner = Path(__file__).resolve().with_name("run-tests")
        with tempfile.TemporaryDirectory() as caller:
            Path(caller, "installed").symlink_to(prefix(), target_is_directory=True)
            process = subprocess.run(
                [runner, "--build-only"], cwd=caller,
                env={**os.environ, "TACTEST_PREFIX": "installed", "CDPATH": "."},
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
