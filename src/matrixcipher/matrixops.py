"""Small matrix helpers shared by both cipher modes (pure standard library)."""

import math

from matrixcipher.errors import FormatError

# Large prime used for computing matrix rank by Gaussian elimination over GF(p).
_RANK_PRIME = 2147483647


def unflatten(width, values):
    """Split a flat list into rows of the given width (last row may be short)."""
    return [values[i:i + width] for i in range(0, len(values), width)]


def transpose(mat):
    return [list(row) for row in zip(*mat)]


def swap_first_last(mat):
    """Swap the first and last rows in place and return the matrix."""
    mat[0], mat[-1] = mat[-1], mat[0]
    return mat


def trace(mat):
    return sum(mat[i][i] for i in range(min(len(mat), len(mat[0]))))


def rank(mat):
    """Rank of an integer matrix, via Gaussian elimination over GF(p)."""
    p = _RANK_PRIME
    rows = [[v % p for v in row] for row in mat]
    n_cols = len(rows[0]) if rows else 0
    r = 0
    for col in range(n_cols):
        pivot = next((i for i in range(r, len(rows)) if rows[i][col]), None)
        if pivot is None:
            continue
        rows[r], rows[pivot] = rows[pivot], rows[r]
        inv = pow(rows[r][col], -1, p)
        rows[r] = [(v * inv) % p for v in rows[r]]
        base = rows[r]
        for i in range(r + 1, len(rows)):
            f = rows[i][col]
            if f:
                rows[i] = [(a - f * b) % p for a, b in zip(rows[i], base)]
        r += 1
        if r == len(rows):
            break
    return r


def ceil_mean(mat):
    """Ceiling of the mean of the row means (equal-width rows: the overall mean)."""
    row_means = [sum(row) / len(row) for row in mat]
    return math.ceil(sum(row_means) / len(row_means))


def ceil_div(a, b):
    return -(-a // b)


def format_int_matrix(mat):
    """Serialize an integer matrix as lines of space-separated numbers."""
    return "\n".join(" ".join(str(v) for v in row) for row in mat) + "\n"


def parse_int_matrix(text):
    """Parse lines of space-separated integers into a matrix of equal-width rows."""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            rows.append([int(tok) for tok in line.split()])
        except ValueError:
            raise FormatError("not a matrix-cipher ciphertext: non-numeric content")
    if not rows:
        raise FormatError("not a matrix-cipher ciphertext: no data")
    width = len(rows[0])
    if any(len(row) != width for row in rows):
        raise FormatError("not a matrix-cipher ciphertext: ragged rows")
    return rows
