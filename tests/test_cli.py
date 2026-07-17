import os
import tempfile
import unittest

from matrixcipher.__main__ import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def write(self, name, content, binary=False):
        p = self.path(name)
        mode, enc = ("wb", None) if binary else ("w", "utf-8")
        with open(p, mode, encoding=enc, newline=None if binary else "") as f:
            f.write(content)
        return p

    def read(self, name, binary=False):
        mode, enc = ("rb", None) if binary else ("r", "utf-8")
        with open(self.path(name), mode, encoding=enc,
                  newline=None if binary else "") as f:
            return f.read()

    def test_keyed_encrypt_decrypt_verify(self):
        inp = self.write("in.txt", "hello from the CLI\n")
        self.assertEqual(main(["encrypt", inp, self.path("out.mc"),
                               "--key", "pw"]), 0)
        self.assertEqual(main(["verify", self.path("out.mc")]), 0)
        self.assertEqual(main(["decrypt", self.path("out.mc"),
                               self.path("dec.txt"), "--key", "pw"]), 0)
        self.assertEqual(self.read("dec.txt", binary=True),
                         b"hello from the CLI\n")

    def test_original_mode_round_trip(self):
        inp = self.write("in.txt", "keyless round trip")
        self.assertEqual(main(["encrypt", inp, self.path("out.mc"),
                               "--mode", "original"]), 0)
        self.assertEqual(main(["decrypt", self.path("out.mc"),
                               self.path("dec.txt")]), 0)
        self.assertEqual(self.read("dec.txt"), "keyless round trip")

    def test_binary_file_keyed(self):
        inp = self.write("in.bin", bytes(range(256)) * 5, binary=True)
        self.assertEqual(main(["encrypt", inp, self.path("out.mc"),
                               "--key", "pw"]), 0)
        self.assertEqual(main(["decrypt", self.path("out.mc"),
                               self.path("dec.bin"), "--key", "pw"]), 0)
        self.assertEqual(self.read("dec.bin", binary=True),
                         bytes(range(256)) * 5)

    def test_keyed_without_key_is_usage_error(self):
        inp = self.write("in.txt", "x")
        self.assertEqual(main(["encrypt", inp, self.path("out.mc")]), 2)

    def test_keyed_decrypt_without_key_fails(self):
        inp = self.write("in.txt", "x")
        main(["encrypt", inp, self.path("out.mc"), "--key", "pw"])
        self.assertEqual(main(["decrypt", self.path("out.mc"),
                               self.path("dec.txt")]), 1)

    def test_wrong_key_fails(self):
        inp = self.write("in.txt", "x")
        main(["encrypt", inp, self.path("out.mc"), "--key", "pw"])
        self.assertEqual(main(["decrypt", self.path("out.mc"),
                               self.path("dec.txt"), "--key", "nope"]), 1)

    def test_missing_file_fails(self):
        self.assertEqual(main(["encrypt", self.path("nope.txt"),
                               self.path("out.mc"), "--key", "pw"]), 1)

    def test_verify_rejects_foreign_file(self):
        foreign = self.write("foreign.txt", "just some text\nmore text\n")
        self.assertEqual(main(["verify", foreign]), 1)

    def test_verify_detects_tampering(self):
        inp = self.write("in.txt", "tamper target")
        main(["encrypt", inp, self.path("out.mc"), "--key", "pw"])
        ct = self.read("out.mc").splitlines()
        parts = ct[1].split()
        parts[0] = str(int(parts[0]) + 3)
        ct[1] = " ".join(parts)
        self.write("out.mc", "\n".join(ct) + "\n")
        self.assertEqual(main(["verify", self.path("out.mc")]), 1)


if __name__ == "__main__":
    unittest.main()
