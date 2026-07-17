"""Keyed mode: password-based encryption over the same layered pipeline.

The plaintext is handled as UTF-8 bytes, packed into a square matrix, and
pushed through the four layers, with every secret parameter derived from the
key instead of being embedded in the ciphertext:

  Layer 0  matrix construction (random padding) + row/column shuffle, with the
           shuffle orders derived from the key -- nothing is embedded
  Layer 1  "spin the wheel": delta encoding mod 256 (full byte range)
  Layer 2  keyed substitution: a keystream byte derived from the key is added
           to every element mod 256
  Layer 3  the position function f(v, i, j) = (i+1)*v + (j+1) is applied to
           every element and an alternating-sign checksum triple (k, m, median)
           is appended for tamper detection: k must equal m*median - S

Key material comes from SHA-256 over a random per-message salt plus the key;
the salt travels in the ciphertext header, so the same message encrypts
differently every time. A key-check value in the header lets decryption fail
cleanly on a wrong key instead of producing garbage.
"""

import hashlib
import random
import secrets

from matrixcipher.errors import FormatError, IntegrityError, WrongKeyError
from matrixcipher.matrixops import (
    ceil_div,
    ceil_mean,
    format_int_matrix,
    parse_int_matrix,
    unflatten,
)

_MAGIC = "MATRIXCIPHER2"
_SALT_BYTES = 16


def _derived_rng(salt, key, purpose):
    seed = hashlib.sha256(purpose + salt + key.encode("utf-8")).digest()
    return random.Random(int.from_bytes(seed, "big"))


def _key_check(salt, key):
    return hashlib.sha256(b"check" + salt + key.encode("utf-8")).hexdigest()[:16]


def _shuffle_orders(salt, key, x):
    rng = _derived_rng(salt, key, b"perm")
    return rng.sample(range(x), x), rng.sample(range(x), x)


def _keystream(salt, key, count):
    rng = _derived_rng(salt, key, b"stream")
    return [rng.randrange(256) for _ in range(count)]


def _apply_position_function(mat):
    return [[(i + 1) * v + (j + 1) for j, v in enumerate(row)]
            for i, row in enumerate(mat)]


def _alternating_sum(mat):
    return sum((-1) ** (i + j) * ((i + 1) * v + (j + 1))
               for i, row in enumerate(mat) for j, v in enumerate(row))


def _checksum_row(mat):
    s = _alternating_sum(mat)
    median = ceil_mean(mat)  # elements are >= 1 here, so median >= 1
    m = ceil_div(s, median)
    k = m * median - s
    return [k, m, median] + [0] * (len(mat[0]) - 3)


def encrypt_bytes(data, key):
    """Encrypt bytes with the given key; returns the ciphertext as a string."""
    salt = secrets.token_bytes(_SALT_BYTES)
    n = len(data)

    # Layer 0: square matrix with key-derived random padding, keyed shuffle.
    x = 4
    while x * x < n:
        x += 1
    pad_rng = _derived_rng(salt, key, b"pad")
    values = list(data) + [pad_rng.randrange(256) for _ in range(x * x - n)]
    mat = unflatten(x, values)

    rowshuf, colshuf = _shuffle_orders(salt, key, x)
    mat = [mat[rowshuf[i]] for i in range(x)]
    mat = [[mat[i][colshuf[j]] for j in range(x)] for i in range(x)]

    # Layer 1: delta encoding mod 256.
    for row in mat:
        counter = 0
        for a, element in enumerate(row):
            row[a] = (element - counter) % 256
            counter = element

    # Layer 2: keyed substitution.
    stream = _keystream(salt, key, x * x)
    it = iter(stream)
    mat = [[(v + next(it)) % 256 for v in row] for row in mat]

    # Layer 3: position function + integrity checksum.
    mat = _apply_position_function(mat)
    mat.append(_checksum_row(mat))

    header = f"{_MAGIC} {salt.hex()} {n} {x} {_key_check(salt, key)}"
    return header + "\n" + format_int_matrix(mat)


def _parse(ciphertext):
    """Split a keyed ciphertext into (salt, n, x, key_check, matrix)."""
    head, _, body = ciphertext.partition("\n")
    fields = head.split()
    if len(fields) != 5 or fields[0] != _MAGIC:
        raise FormatError("not a keyed-mode matrix-cipher ciphertext")
    try:
        salt = bytes.fromhex(fields[1])
        n, x = int(fields[2]), int(fields[3])
    except ValueError:
        raise FormatError("not a keyed-mode matrix-cipher ciphertext")
    mat = parse_int_matrix(body)
    if len(mat) != x + 1 or len(mat[0]) != x or x < 4 or not 0 <= n <= x * x:
        raise FormatError("not a keyed-mode matrix-cipher ciphertext")
    return salt, n, x, fields[4], mat


def is_keyed(ciphertext):
    return ciphertext.startswith(_MAGIC + " ")


def verify(ciphertext):
    """Check the integrity property without a key and without decrypting."""
    _, _, _, _, mat = _parse(ciphertext)
    checksum = mat.pop()
    return checksum == _checksum_row(mat)


def decrypt_bytes(ciphertext, key):
    """Decrypt a ciphertext produced by encrypt_bytes(); returns the bytes."""
    salt, n, x, check, mat = _parse(ciphertext)
    checksum = mat.pop()
    if checksum != _checksum_row(mat):
        raise IntegrityError("ciphertext corrupted or tampered")
    if check != _key_check(salt, key):
        raise WrongKeyError("wrong key for this ciphertext")

    # Layer 3 inverse: undo the position function.
    rows = []
    for i, row in enumerate(mat):
        rows.append([])
        for j, v in enumerate(row):
            q, rem = divmod(v - (j + 1), i + 1)
            if rem or not 0 <= q < 256:
                raise IntegrityError("ciphertext corrupted or tampered")
            rows[i].append(q)
    mat = rows

    # Layer 2 inverse: subtract the keystream.
    stream = _keystream(salt, key, x * x)
    it = iter(stream)
    mat = [[(v - next(it)) % 256 for v in row] for row in mat]

    # Layer 1 inverse: walk the wheel forward again.
    for row in mat:
        counter = 0
        for a, element in enumerate(row):
            counter = (counter + element) % 256
            row[a] = counter

    # Layer 0 inverse: undo the keyed shuffle, drop the padding.
    rowshuf, colshuf = _shuffle_orders(salt, key, x)
    unshuffled = [[0] * x for _ in range(x)]
    for i in range(x):
        for j in range(x):
            unshuffled[rowshuf[i]][colshuf[j]] = mat[i][j]

    flat = [v for row in unshuffled for v in row]
    return bytes(flat[:n])
