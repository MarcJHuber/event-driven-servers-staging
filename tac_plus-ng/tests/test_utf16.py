"""utf8_to_utf16le() of misc/utf16.c, compared with the UTF-8 and UTF-16LE codecs of Python.

The MS-CHAP NT hash (tac_plus-ng/authen.c) and the AD password change of
ldapmavis-mt (unicodePwd) use it. Invalid UTF-8 (RFC 3629: overlong forms,
surrogates, code points above U+10FFFF, cut sequences, continuation bytes
without a lead byte) must give an error. The function reads only inlen
bytes: the driver puts each input into a heap buffer of exactly its size,
without a NUL, so that AddressSanitizer (in a sanitizer build) sees a read
after the input. The empty input is a NULL pointer.
"""

import itertools
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest

from tactest import SOURCE

DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "misc/utf.h"

/* stdin: one input in hex per line; stdout: the output in hex per line, or "-" for an error */
int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        size_t len = strcspn(line, "\n") / 2;
        char *in = len ? malloc(len) : NULL;
        if (len && !in)
            return 2;
        for (size_t i = 0; i < len; i++) {
            unsigned int v;
            if (sscanf(line + 2 * i, "%2x", &v) != 1)
                return 2;
            in[i] = (char) v;
        }
        char *out = NULL;
        size_t outlen = 0;
        if (utf8_to_utf16le(in, len, &out, &outlen))
            putchar('-');
        else
            for (size_t i = 0; i < outlen; i++)
                printf("%02x", (unsigned char) out[i]);
        putchar('\n');
        free(out);
        free(in);
    }
    return 0;
}
"""

# each with "abc" in front too: an ASCII byte before an invalid sequence
CASES = (
    b"secret", b"", b"a\x00b", "\u00e9".encode(), "\u20ac".encode(), "\U0001f600".encode(),
    "\ud7ff\ue000\uffff".encode(), "\U00010000\U0010ffff".encode(), "Neu-\u00e4\u20ac\U0001f600".encode(),
    b"\xc3", b"\xe2\x82", b"\xf0", b"\xf0\x9f", b"\xf0\x9f\x98",     # cut at the end
    b"\xc3x", b"\xe2\x82x", b"\xf0\x9f\x98x",                        # cut before an ASCII byte
    b"\x80", b"\xbf", b"\x80\x80",                                   # a continuation byte without a lead byte
    b"\xc0\xaf", b"\xc1\xbf", b"\xe0\x80\xaf", b"\xe0\x9f\xbf", b"\xf0\x80\x80\xaf", b"\xf0\x8f\xbf\xbf",  # overlong
    b"\xed\xa0\x80", b"\xed\xbf\xbf", b"\xed\xa0\xbd\xed\xb8\x80",   # surrogates, also as a CESU-8 pair
    b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xf7\xbf\xbf\xbf",   # above U+10FFFF
    b"\xf8\x88\x80\x80\x80", b"\xfc\x84\x80\x80\x80\x80", b"\xfe", b"\xff",
)


def reference(data):
    try:
        return data.decode("utf-8").encode("utf-16-le")
    except UnicodeDecodeError:
        return None


def all_inputs():
    """CASES, and every sequence of one and two bytes, and of three and four bytes after a lead byte above 0xDF."""
    yield from CASES
    yield from (b"abc" + c for c in CASES)
    yield from (bytes(t) for t in itertools.product(range(256), repeat=1))
    yield from (bytes(t) for t in itertools.product(range(256), repeat=2))
    yield from (bytes(t) for t in itertools.product(range(0xE0, 0x100), range(0x80, 0xC0), range(256)))
    yield from (bytes(t) for t in itertools.product(range(0xF0, 0xF8), range(0x80, 0xC0), (0x80, 0xBF),
                                                    range(256)))


def compiler():
    """The compiler command of the build (TACTEST_CC, else CC, else cc), or None."""
    cc = shlex.split(os.environ.get("TACTEST_CC") or os.environ.get("CC") or "cc")
    return cc if shutil.which(cc[0]) else None


class Utf8ToUtf16le(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = compiler()
        if not cc:
            raise unittest.SkipTest("no C compiler")
        cls.tmp = tempfile.mkdtemp(prefix="tactest-utf16-")
        driver = os.path.join(cls.tmp, "utf16.c")
        with open(driver, "w") as f:
            f.write(DRIVER)
        cls.exe = os.path.join(cls.tmp, "utf16")
        # the compiler command of the build: AddressSanitizer in a sanitizer build (TACTEST_CC)
        p = subprocess.run(cc + ["-I", SOURCE, "-o", cls.exe, driver, os.path.join(SOURCE, "misc", "utf16.c")],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if p.returncode:
            raise AssertionError("the utf8_to_utf16le() driver does not compile: %s" % p.stdout.decode(errors="replace"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_utf8_to_utf16le_matches_the_codecs(self):
        inputs = list(all_inputs())
        p = subprocess.run([self.exe], input="".join(i.hex() + "\n" for i in inputs).encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace")[-3000:])
        lines = p.stdout.decode().split("\n")[:-1]
        self.assertEqual(len(lines), len(inputs))
        wrong = [(i.hex(), line, "-" if reference(i) is None else reference(i).hex())
                 for i, line in zip(inputs, lines)
                 if line != ("-" if reference(i) is None else reference(i).hex())]
        self.assertEqual(wrong[:20], [], "%d inputs: (input, output, expected)" % len(wrong))


if __name__ == "__main__":
    unittest.main()
