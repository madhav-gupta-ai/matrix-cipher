import unittest

import matrixcipher as mc
from matrixcipher.errors import (FormatError, InputError, IntegrityError,
                                 WrongKeyError)


class KeyedRoundTrip(unittest.TestCase):
    CASES = [
        "please output this",
        "",
        "a",
        "unicode: नमस्ते \U0001F510",
        "\x00\x01 control chars \x7f",
        "long text " * 1000,
    ]

    def test_round_trip(self):
        for text in self.CASES:
            with self.subTest(text=text[:30]):
                ct = mc.encrypt(text, key="hunter2")
                self.assertTrue(mc.verify(ct))
                self.assertEqual(mc.decrypt(ct, key="hunter2"), text)

    def test_binary_round_trip(self):
        for data in [b"", bytes(range(256)), bytes(range(256)) * 40]:
            with self.subTest(size=len(data)):
                ct = mc.encrypt_bytes(data, "k3y")
                self.assertEqual(mc.decrypt_bytes(ct, "k3y"), data)

    def test_salt_makes_ciphertexts_differ(self):
        text = "same message"
        self.assertNotEqual(mc.encrypt(text, key="k"),
                            mc.encrypt(text, key="k"))

    def test_missing_key_rejected(self):
        with self.assertRaises(InputError):
            mc.encrypt("needs a key")
        ct = mc.encrypt("secret", key="k")
        with self.assertRaises(InputError):
            mc.decrypt(ct)


class KeyedSecurity(unittest.TestCase):
    def test_wrong_key_rejected(self):
        ct = mc.encrypt("secret", key="right")
        with self.assertRaises(WrongKeyError):
            mc.decrypt(ct, key="wrong")

    def test_tampered_matrix_detected(self):
        ct = mc.encrypt("do not tamper", key="k")
        lines = ct.splitlines()
        parts = lines[2].split()
        parts[1] = str(int(parts[1]) + 5)
        lines[2] = " ".join(parts)
        tampered = "\n".join(lines) + "\n"
        self.assertFalse(mc.verify(tampered))
        with self.assertRaises(IntegrityError):
            mc.decrypt(tampered, key="k")

    def test_broken_header_rejected(self):
        ct = mc.encrypt("secret", key="k")
        body = ct.partition("\n")[2]
        for bad in ["MATRIXCIPHER2 xx yy\n" + body, "MATRIXCIPHER2\n" + body]:
            with self.assertRaises(FormatError):
                mc.decrypt_bytes(bad, "k")

    def test_decrypt_bytes_on_original_mode_rejected(self):
        ct = mc.encrypt("plain", mode="original")
        with self.assertRaises(FormatError):
            mc.decrypt_bytes(ct, "k")


if __name__ == "__main__":
    unittest.main()
