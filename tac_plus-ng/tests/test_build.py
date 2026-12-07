"""configure and the makefiles, in a copy of the files they need: a run in the source tree would clean its build."""

import glob
import os
import shlex
import shutil
import stat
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


class Makefiles(BuildTree):

    FILES = ("GNUmakefile", "spawnd/extra/etc_init.d_spawnd", "tac_plus-ng/extra/GNUmakefile")

    def make(self, top, *args, cwd=None, env=None):
        return subprocess.run([MAKE, "-r", "BASE=" + top, *args], cwd=cwd or top, capture_output=True, text=True,
                              timeout=300, env=env, check=False)

    def test_documentation_is_installed_after_it_is_built(self):
        """make -j install_doc: the copy into INSTALLROOT waits for build_doc, which writes the files it copies."""
        top = self.tree()
        docdir = self.configure(top, "mavis")["DOCDIR_DEST"]
        for d in ("doc/images", "doc/railroad/mavis", "mavis/doc", "bin"):
            os.makedirs(os.path.join(top, d))
        with open(os.path.join(top, "doc", "railroad", "mavis", "old.svg"), "w"):
            pass
        # build_doc runs "xvfb-run make ..." for each directory: this one writes the output a second later
        fake = os.path.join(top, "bin", "xvfb-run")
        with open(fake, "w") as f:
            f.write(f"#!/bin/sh\nsleep 1\ncd {shlex.quote(top)}/doc && echo new > mavis.html && echo new > railroad/mavis/new.svg\n")
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
        root = os.path.join(top, "root")
        env = dict(os.environ, PATH=os.path.join(top, "bin") + os.pathsep + os.environ["PATH"])
        p = self.make(top, "-j4", "WITH_DOC=1", "DIRS=mavis", "INSTALLROOT=" + root, "install_doc", env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(os.path.exists(root + docdir + "/mavis.html"), p.stdout + p.stderr)
        self.assertTrue(os.path.exists(root + docdir + "/railroad/mavis/new.svg"), p.stdout + p.stderr)
