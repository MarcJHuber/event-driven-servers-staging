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

    FILES = ("GNUmakefile", "mavis/Makefile.obj", "spawnd/extra/etc_init.d_spawnd", "tac_plus-ng/extra/GNUmakefile")

    def make(self, top, *args, cwd=None, env=None):
        return subprocess.run([MAKE, "-r", "BASE=" + top, *args], cwd=cwd or top, capture_output=True, text=True,
                              timeout=300, env=env, check=False)

    def test_failed_recipe_leaves_no_target(self):
        """With a sed command that fails (the init script rule had one), the next make must not take the empty file."""
        top = self.tree()
        self.configure(top, "tac_plus-ng")
        extra = os.path.join(top, "tac_plus-ng", "extra")
        with open(os.path.join(extra, "GNUmakefile")) as f:
            text = f.read()
        with open(os.path.join(extra, "GNUmakefile"), "w") as f:
            f.write(text.replace("s/spawnd/tac_plus-ng/g", "s/spawnd/tac_plus-ng/-ngg"))
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                p = self.make(top, cwd=extra)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertFalse(os.path.exists(os.path.join(extra, "etc_init.d_tac_plus-ng")))

    def test_failed_link_update_keeps_the_library(self):
        """make install_lib: a failed update of the libmavis links must not remove the library it installed."""
        top = self.tree()
        v = self.configure(top, "mavis")
        (inc,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
        od = os.path.join(top, "build", os.path.basename(inc).removeprefix("Makefile.inc."), "mavis")
        os.makedirs(od)
        with open(os.path.join(od, "libmavis.so"), "w") as f:
            f.write("new\n")
        lib = os.path.join(top, "root") + v["LIBARCHDIR_DEST"]
        # "mv libmavis.so.new libmavis.so" fails: it cannot replace the directory libmavis.so/libmavis.so.new
        os.makedirs(os.path.join(lib, "libmavis.so", "libmavis.so.new", "x"))
        p = self.make(top, "-f", os.path.join(top, "mavis", "Makefile.obj"), "-C", od, "-o", "libmavis.so",
                      "INSTALLROOT=" + os.path.join(top, "root"), "install_lib")
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(os.path.isfile(os.path.join(lib, "libmavis.so.0.1")), p.stdout + p.stderr)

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


class MavisIncludes(BuildTree):

    BACKENDS = ("radmavis", "radmavis-mt", "ldapmavis-mt")
    FILES = ("mavis/Makefile.obj", *(f"mavis/{b}.c" for b in BACKENDS))

    def test_backends_compile_with_their_include_directories(self):
        """--with-X-include of LDAP, radcli and freeradius-client gets to the compile line of the backend."""
        for radius in ("radcli", "freeradius-client"):
            with self.subTest(radius=radius):
                top = self.tree()
                self.configure(top, f"--with-{radius}-include=/opt/tactest-radius/include",
                                   "--with-ldap-include=/opt/tactest-ldap/include", "mavis")
                (inc,) = (f for f in glob.glob(os.path.join(top, "build", "Makefile.inc.*")) if not f.endswith(".bak"))
                od = os.path.join(top, "build", os.path.basename(inc).removeprefix("Makefile.inc."), "mavis")
                os.makedirs(od)
                # a prerequisite of the %.o rule, which mavis/GNUmakefile makes
                open(os.path.join(od, "token.h"), "w").close()
                objects = [b + ".o" for b in self.BACKENDS]
                p = subprocess.run([MAKE, "-r", "-n", "-f", os.path.join(top, "mavis", "Makefile.obj"), "-C", od,
                                    "BASE=" + top, *objects], capture_output=True, text=True, timeout=300, check=False)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                lines = {o: [line for line in p.stdout.splitlines() if f"-o {o} " in line] for o in objects}
                for o, include in (("radmavis.o", "radius"), ("radmavis-mt.o", "radius"),
                                   ("ldapmavis-mt.o", "ldap")):
                    self.assertEqual(len(lines[o]), 1, p.stdout)
                    self.assertIn(f"-I/opt/tactest-{include}/include", shlex.split(lines[o][0]), lines[o][0])
