"""Exceptions raised by matrixcipher."""


class MatrixCipherError(Exception):
    """Base class for all matrixcipher errors."""


class InputError(MatrixCipherError):
    """The plaintext cannot be handled by the selected mode."""


class FormatError(MatrixCipherError):
    """The input is not a matrix-cipher ciphertext."""


class IntegrityError(MatrixCipherError):
    """The ciphertext failed its integrity check (corrupted or tampered)."""


class WrongKeyError(MatrixCipherError):
    """The supplied key does not match the one used for encryption."""
