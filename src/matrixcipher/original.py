"""Original mode: keyless, self-contained ciphertext.

The pipeline turns text into a square matrix of character codes and pushes it
through four layers:

  Layer 0  matrix construction + random row/column shuffle; the shuffle orders
           are hidden as the middle row and middle column of the matrix
  Layer 1  "spin the wheel": each element is delta-encoded against the previous
           one on a 0..254 wheel
  Layer 2  each element is written in binary and every digit is shifted by an
           offset chosen from the parity of the digit string
  Layer 3  first/last row swaps (matrix-rank many times), the trace is added to
           and the rank subtracted from every element; both values are hidden at
           random positions in an appended row
  Layer 4  the position function f(v, i, j) = (i+1)*v + (j+1) is applied to
           every element and an alternating-sign checksum triple (k, m, median)
           is appended, giving the ciphertext a tamper-detection property:
           k must equal m*median - S, where S is recomputable from the matrix

Everything needed to decrypt is embedded in the ciphertext, so this mode
obfuscates rather than protects: it is keyless by design. Use keyed mode for
password-based encryption.
"""

import random

from matrixcipher.errors import FormatError, InputError, IntegrityError
from matrixcipher.matrixops import (
    ceil_div,
    ceil_mean,
    format_int_matrix,
    parse_int_matrix,
    rank,
    swap_first_last,
    trace,
    transpose,
    unflatten,
)

# Character codes live on a 0..254 wheel (see layer 1), so code 255 is out of range.
_MAX_CODE = 254
_WHEEL = 255


def _to_square_matrix(codes):
    """Pack codes into an x-by-x matrix, x even and at least 4, zero-padded."""
    x = 0
    while x * x < len(codes):
        x += 1
    if x % 2 != 0:
        x += 1
    x = max(x, 4)
    padded = list(codes) + [0] * (x * x - len(codes))
    return unflatten(x, padded)


def _layer0_shuffle(mat):
    """Shuffle rows and columns; embed the orders as the middle row and column."""
    x = len(mat)
    rowshuf = random.sample(range(x), x)
    mat = [mat[rowshuf[i]] for i in range(x)]

    mat = transpose(mat)
    colshuf = random.sample(range(x), x)
    mat = [mat[colshuf[i]] for i in range(x)]
    mat = transpose(mat)

    mid = x // 2
    for i, row in enumerate(mat):
        row.insert(mid, colshuf[i])
    filler = random.randint(0, x - 1)
    hidden_row = rowshuf[:mid] + [filler] + rowshuf[mid:]
    mat.insert(mid, hidden_row)
    return mat


def _layer1_delta(mat):
    """Delta-encode each row on the 0..254 wheel, skipping the hidden row/column."""
    mid = len(mat) // 2
    for b, row in enumerate(mat):
        counter = 0
        for a, element in enumerate(row):
            if a != mid and b != mid:
                steps = element - counter
                if steps < 0:
                    steps += _WHEEL
                counter = element
                row[a] = steps


def _substitute(value):
    """Layer 2 forward substitution for a single element."""
    negative = value < 0
    digits = format(abs(value), "b")
    if len(digits) % 2 == 0:
        evens = sum(1 for d in digits if d in "02468")
        offset = 3 if evens % 2 == 0 else 1
    else:
        odds = sum(1 for d in digits if d in "13579")
        offset = 2 if odds % 2 == 0 else 4
    out = int("".join(str(int(d) + offset) for d in digits))
    return -out if negative else out


def _unsubstitute(value):
    """Layer 2 inverse substitution for a single element."""
    negative = value < 0
    digits = str(abs(value))
    odds = sum(1 for d in digits if d in "13579")
    if len(digits) % 2 == 0:
        offset = 3 if odds % 2 == 0 else 1
    else:
        offset = 2 if odds % 2 == 0 else 4
    binary = "".join(str(int(d) - offset) for d in digits)
    if any(d not in "01" for d in binary):
        raise IntegrityError("ciphertext corrupted or tampered")
    out = int(binary, 2)
    return -out if negative else out


def _layer3_rank_trace(mat):
    """Row swaps + trace/rank arithmetic; hide both values in an appended row."""
    n = len(mat)
    r = rank(mat)
    if r % 2:
        swap_first_last(mat)
    t = trace(mat) // 100000
    mat = [[v + t - r for v in row] for row in mat]

    stored = [random.randint(0, n - 1) for _ in range(n)]
    rank_at = random.randrange(n - 2)
    trace_at = random.randrange(n - 2)
    while trace_at == rank_at:
        trace_at = random.randrange(n - 2)
    stored[rank_at] = r
    stored[trace_at] = t
    stored[-1] = rank_at
    stored[-2] = trace_at
    mat.append(stored)
    return mat


def _apply_position_function(mat):
    return [[(i + 1) * v + (j + 1) for j, v in enumerate(row)]
            for i, row in enumerate(mat)]


def _alternating_sum(mat):
    return sum((-1) ** (i + j) * ((i + 1) * v + (j + 1))
               for i, row in enumerate(mat) for j, v in enumerate(row))


def _layer4_checksum(mat):
    """Apply the position function and append the checksum triple (k, m, median)."""
    width = len(mat[0])
    mat = _apply_position_function(mat)
    s = _alternating_sum(mat)
    median = ceil_mean(mat)
    if median == 0:
        median = 1
    m = ceil_div(s, median)
    k = m * median - s
    mat.append([k, m, median] + [0] * (width - 3))
    return mat


def encrypt(plaintext):
    """Encrypt text; returns the ciphertext as a printable string."""
    codes = []
    for ch in plaintext:
        code = ord(ch)
        if code > _MAX_CODE:
            raise InputError(
                f"character {ch!r} is out of range for original mode "
                "(codes above 254); use keyed mode for full Unicode"
            )
        codes.append(code)

    mat = _to_square_matrix(codes)
    mat = _layer0_shuffle(mat)
    _layer1_delta(mat)
    mat = [[_substitute(v) for v in row] for row in mat]
    mat = _layer3_rank_trace(mat)
    mat = _layer4_checksum(mat)
    return format_int_matrix(mat)


def _split_ciphertext(ciphertext):
    """Parse and shape-check a ciphertext; returns (k, m, median, matrix)."""
    mat = parse_int_matrix(ciphertext)
    width = len(mat[0])
    if len(mat) != width + 2 or width < 5 or width % 2 == 0:
        raise FormatError("not an original-mode matrix-cipher ciphertext")
    k, m, median = mat[-1][0], mat[-1][1], mat[-1][2]
    return k, m, median, mat[:-1]


def _checksum_ok(k, m, median, mat):
    return k == m * median - _alternating_sum(mat)


def verify(ciphertext):
    """Check the layer-4 integrity property without decrypting."""
    k, m, median, mat = _split_ciphertext(ciphertext)
    return _checksum_ok(k, m, median, mat)


def decrypt(ciphertext):
    """Decrypt a ciphertext produced by encrypt(); returns the plaintext."""
    k, m, median, mat = _split_ciphertext(ciphertext)
    if not _checksum_ok(k, m, median, mat):
        raise IntegrityError("ciphertext corrupted or tampered")
    try:
        return _decrypt_layers(mat)
    except (ValueError, IndexError, OverflowError):
        raise IntegrityError("ciphertext corrupted or tampered")


def _decrypt_layers(mat):
    n = len(mat) - 1  # side of the layer-0..3 square matrix

    # Layer 4 inverse: undo the position function.
    values = []
    for i, row in enumerate(mat):
        for j, v in enumerate(row):
            q, rem = divmod(v - (j + 1), i + 1)
            if rem:
                raise IntegrityError("ciphertext corrupted or tampered")
            values.append(q)
    mat = unflatten(n, values)

    # Layer 3 inverse: recover rank and trace from the storage row, undo the
    # arithmetic, then undo the row swaps.
    storage = mat.pop()
    rank_at, trace_at = storage[-1], storage[-2]
    if not (0 <= rank_at < n and 0 <= trace_at < n):
        raise IntegrityError("ciphertext corrupted or tampered")
    r, t = storage[rank_at], storage[trace_at]
    mat = [[v + r - t for v in row] for row in mat]
    if r % 2:
        swap_first_last(mat)

    # Layer 2 inverse: undo the digit substitution.
    mat = [[_unsubstitute(v) for v in row] for row in mat]

    # Layer 1 inverse: walk the wheel forward again.
    mid = n // 2
    for b, row in enumerate(mat):
        counter = 0
        for a, element in enumerate(row):
            if a != mid and b != mid:
                counter = (counter + element) % _WHEEL
                row[a] = counter

    # Layer 0 inverse: extract the hidden orders and unshuffle. Popping the
    # middle column also removes the hidden row's center filler element.
    colshuf = [row.pop(mid) for row in mat]
    rowshuf = mat.pop(mid)
    colshuf.pop(mid)

    mat = [row for _, row in sorted(zip(rowshuf, mat), key=lambda p: p[0])]
    mat = transpose(mat)
    mat = [row for _, row in sorted(zip(colshuf, mat), key=lambda p: p[0])]
    mat = transpose(mat)

    return "".join(chr(v) for row in mat for v in row if v != 0)
