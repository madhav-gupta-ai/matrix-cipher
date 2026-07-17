import unittest

import matrixcipher as mc
from matrixcipher.errors import FormatError, InputError, IntegrityError


class OriginalRoundTrip(unittest.TestCase):
    CASES = [
        "please output this",
        "",
        "a",
        " ",
        "hello world! 123\nsecond line\n",
        " " * 100,
        "@#()\\n\\t\\\\ punctuation + symbols!",
        "9" * 500,
        "The quick brown fox jumps over the lazy dog. " * 40,
    ]

    def test_round_trip(self):
        for text in self.CASES:
            with self.subTest(text=text[:30]):
                ct = mc.encrypt(text, mode="original")
                self.assertTrue(mc.verify(ct))
                self.assertEqual(mc.decrypt(ct), text)

    def test_ciphertext_differs_between_runs(self):
        # the shuffle is random, so the same text encrypts differently
        text = "same message"
        self.assertNotEqual(mc.encrypt(text, mode="original"),
                            mc.encrypt(text, mode="original"))

    def test_out_of_range_character_rejected(self):
        with self.assertRaises(InputError):
            mc.encrypt("emoji \U0001F510", mode="original")


class OriginalIntegrity(unittest.TestCase):
    def _tamper(self, ct, row, col, delta=1):
        lines = ct.splitlines()
        parts = lines[row].split()
        parts[col] = str(int(parts[col]) + delta)
        lines[row] = " ".join(parts)
        return "\n".join(lines) + "\n"

    def test_tampered_element_detected(self):
        ct = mc.encrypt("do not tamper with this", mode="original")
        for row, col in [(0, 0), (2, 3), (5, 1)]:
            tampered = self._tamper(ct, row, col)
            self.assertFalse(mc.verify(tampered))
            with self.assertRaises(IntegrityError):
                mc.decrypt(tampered)

    def test_tampered_key_row_detected(self):
        ct = mc.encrypt("checksum row", mode="original")
        tampered = self._tamper(ct, len(ct.splitlines()) - 1, 0)
        self.assertFalse(mc.verify(tampered))

    def test_foreign_text_rejected(self):
        for bad in ["not a cipher at all", "1 2 3\n4 5 6\n", "1 2\n3\n"]:
            with self.assertRaises(FormatError):
                mc.decrypt(bad)
            self.assertFalse(mc.verify(bad))


if __name__ == "__main__":
    unittest.main()
