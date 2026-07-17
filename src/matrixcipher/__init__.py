"""matrix-cipher: a layered, matrix-based text cipher with tamper detection.

Library usage:

    import matrixcipher

    ct = matrixcipher.encrypt("attack at dawn", key="hunter2")   # keyed mode
    pt = matrixcipher.decrypt(ct, key="hunter2")

    ct = matrixcipher.encrypt("attack at dawn", mode="original") # keyless mode
    pt = matrixcipher.decrypt(ct)

    matrixcipher.verify(ct)   # integrity check without decrypting

Binary data goes through encrypt_bytes()/decrypt_bytes() (keyed mode only).
"""

from matrixcipher import keyed as _keyed
from matrixcipher import original as _original
from matrixcipher.errors import (
    FormatError,
    InputError,
    IntegrityError,
    MatrixCipherError,
    WrongKeyError,
)

__version__ = "1.0.0"

__all__ = [
    "encrypt", "decrypt", "verify",
    "encrypt_bytes", "decrypt_bytes",
    "encrypt_file", "decrypt_file", "verify_file",
    "MatrixCipherError", "InputError", "FormatError",
    "IntegrityError", "WrongKeyError",
]


def encrypt(plaintext, key=None, mode="keyed"):
    """Encrypt text and return the ciphertext string.

    mode="keyed" (default) needs a key; mode="original" is keyless.
    """
    if mode == "keyed":
        if key is None:
            raise InputError("keyed mode needs a key")
        return _keyed.encrypt_bytes(plaintext.encode("utf-8"), key)
    if mode == "original":
        return _original.encrypt(plaintext)
    raise InputError(f"unknown mode {mode!r}: use 'keyed' or 'original'")


def decrypt(ciphertext, key=None):
    """Decrypt a ciphertext string (mode auto-detected) and return the text."""
    if _keyed.is_keyed(ciphertext):
        if key is None:
            raise InputError("this ciphertext is keyed: a key is required")
        data = _keyed.decrypt_bytes(ciphertext, key)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise InputError(
                "decrypted data is not text: use decrypt_bytes() for binary data"
            )
    return _original.decrypt(ciphertext)


def verify(ciphertext):
    """Check a ciphertext's integrity property; returns True or False."""
    try:
        if _keyed.is_keyed(ciphertext):
            return _keyed.verify(ciphertext)
        return _original.verify(ciphertext)
    except MatrixCipherError:
        return False


def encrypt_bytes(data, key):
    """Encrypt arbitrary bytes (keyed mode only)."""
    return _keyed.encrypt_bytes(data, key)


def decrypt_bytes(ciphertext, key):
    """Decrypt a keyed ciphertext to bytes."""
    if not _keyed.is_keyed(ciphertext):
        raise FormatError("not a keyed-mode ciphertext")
    return _keyed.decrypt_bytes(ciphertext, key)


def encrypt_file(input_path, output_path, key=None, mode="keyed"):
    """Encrypt a file. Keyed mode handles any file; original mode, text only."""
    if mode == "keyed":
        if key is None:
            raise InputError("keyed mode needs a key")
        with open(input_path, "rb") as f:
            ciphertext = _keyed.encrypt_bytes(f.read(), key)
    elif mode == "original":
        # utf-8-sig strips the BOM that Windows editors often prepend
        with open(input_path, "r", encoding="utf-8-sig", newline="") as f:
            ciphertext = _original.encrypt(f.read())
    else:
        raise InputError(f"unknown mode {mode!r}: use 'keyed' or 'original'")
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(ciphertext)


def decrypt_file(input_path, output_path, key=None):
    """Decrypt a ciphertext file (mode auto-detected)."""
    with open(input_path, "r", encoding="utf-8") as f:
        ciphertext = f.read()
    if _keyed.is_keyed(ciphertext):
        if key is None:
            raise InputError("this ciphertext is keyed: a key is required")
        with open(output_path, "wb") as f:
            f.write(_keyed.decrypt_bytes(ciphertext, key))
    else:
        with open(output_path, "w", encoding="utf-8", newline="") as f:
            f.write(_original.decrypt(ciphertext))


def verify_file(input_path):
    """Check a ciphertext file's integrity property; returns True or False."""
    with open(input_path, "r", encoding="utf-8") as f:
        return verify(f.read())
