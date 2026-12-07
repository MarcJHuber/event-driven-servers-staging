"""configure and the makefiles, in a copy of the files they need: a run in the source tree would clean its build."""

import glob
import os
import shutil
import subprocess
import tempfile
import unittest

from tactest import SOURCE

MAKE = shutil.which("gmake") or shutil.which("make")


@unittest.skipUnless(shutil.which("perl") and MAKE, "no perl or no make")
class BuildTree(unittest.TestCase):
    """A directory with configure, Makefile.inc and the given files of the source tree."""

    FILES = ()

    def tree(self):
        top = tempfile.mkdtemp(prefix="tactest-build-")
        self.addCleanup(shutil.rmtree, top)
        for name in ("configure", "Makefile.inc", "misc/gitbranch.sh", *self.FILES):
            os.makedirs(os.path.join(top, os.path.dirname(name)), exist_ok=True)
            shutil.copy2(os.path.join(SOURCE, name), os.path.join(top, name))
        # configure writes spawnd/perl/Makefile.PL
        os.makedirs(os.path.join(top, "spawnd", "perl"))
        return top

    def configure(self, top, *args):
        """The variables of the Makefile.inc that configure writes."""
        for d in args:
            if not d.startswith("-"):
                os.makedirs(os.path.join(top, d), exist_ok=True)
        p = subprocess.run(["perl", "configure", *args], cwd=top, capture_output=True, text=True, timeout=300,
                           check=False)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr[-2000:])
        (out,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
        with open(out) as f:
            return dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line and not line.startswith("#"))


class Configure(BuildTree):

    def test_freeradius_alias_changes_only_the_option_name(self):
        """--with-freeradius* is an alias of --with-freeradius-client*: a value with "-freeradius" stays as it is."""
        v = self.configure(self.tree(), "--prefix=/opt/tacplus-freeradius",
                           "--with-freeradius-include=/opt/radius-freeradius/include", "tac_plus-ng")
        self.assertEqual(v["DEST"], "/opt/tacplus-freeradius")
        self.assertEqual(v["INC_FREERADIUS_CLIENT"], "-I/opt/radius-freeradius/include")
        self.assertEqual(v["WITH_FREERADIUS_CLIENT"], "1")

    def test_without_freeradius(self):
        v = self.configure(self.tree(), "--without-freeradius", "tac_plus-ng")
        self.assertEqual(v["WITH_FREERADIUS_CLIENT"], "0")

    def test_option_is_no_directory(self):
        """The option after --with-X-include or --with-X-lib is not its directory: configure stops."""
        for option in ("--with-ssl-include", "--with-ssl-lib"):
            with self.subTest(option=option):
                p = subprocess.run(["perl", "configure", option, "--without-doc", "mavis"], cwd=self.tree(),
                                   capture_output=True, text=True, timeout=300, check=False)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn(f"{option}: a directory is missing.", p.stderr)
