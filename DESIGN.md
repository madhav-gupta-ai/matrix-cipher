# matrix-cipher — design

This document walks through both cipher modes layer by layer, specifies the
ciphertext formats, and lists the cipher's limitations.

## The pipeline

Both modes share the same shape: pack the plaintext into a square matrix, then
apply four layers (shuffle, delta, substitution, checksum). They differ in
where the secret material lives: **original mode** hides it inside the matrix
itself, **keyed mode** derives it from a password so nothing secret is stored.

```
plaintext ──> square matrix ──> [0] shuffle ──> [1] delta ──> [2] substitution ──> [3/4] checksum ──> ciphertext
```

## Original mode (keyless)

A worked example, encrypting `"Hi!"` (character codes `72 105 33`).

### Packing

The codes are packed row-by-row into an x-by-x matrix, zero-padded, with x
even and at least 4 (`x = 4` here):

```
 72 105  33   0
  0   0   0   0
  0   0   0   0
  0   0   0   0
```

Character codes must be 0–254 (see layer 1), which is why this mode is
text-only. Zeros are padding, dropped again at decryption.

### Layer 0 — shuffle

Rows are shuffled by a random permutation `rowshuf`, then columns by
`colshuf`. The permutations are then *hidden inside the matrix*: `colshuf` is
inserted as the middle column and `rowshuf` as the middle row (their crossing
point is a meaningless random filler), growing the matrix to 5×5:

```
  0   0   0   0   0
 72  33   2   0 105        <- middle column (2, 0, ...) holds colshuf
  2   0   0   1   3        <- this middle row holds rowshuf + filler
  0   0   3   0   0
  0   0   1   0   0
```

Decryption pops the middle row and column back out and sorts the rows and
columns back into their original order.

### Layer 1 — delta ("spin the wheel")

Within each row, every element (except the hidden middle row/column) is
replaced by the number of steps from the previous element on a wheel of size
255, i.e. `steps = (element − previous) mod 255`:

```
  0   0   0   0   0
 72 216   2 222 105        <- 33-72 = -39 -> 216 steps around the wheel
  2   0   0   1   3
  0   0   3   0   0
  0   0   1   0   0
```

### Layer 2 — binary digit substitution

Each element is written in binary, and every digit is shifted by an offset
picked from the digit string's parity structure: for even-length strings,
+3 if the count of even digits is even else +1; for odd-length strings, +2 if
the count of odd digits is even else +4. The offset is recoverable from the
result, so no extra information needs to be stored:

```
      2       2   2        2       2
3223222 44344333  21 44344443 3323223     <- 216 = 11011000 -> digits+3
     21       2   2        5      44
      2       2  44        2       2
      2       2   5        2       2
```

### Layer 3 — rank and trace arithmetic

The matrix **rank** `r` is computed (by Gaussian elimination); the first and
last rows are swapped `r` times. The (scaled-down) **trace** `t` is added to
every element and `r` subtracted from it. Both values are then hidden at
random positions in an appended storage row, whose last two cells record
*where* they are:

```
    441     441  441      441     441
3223661 44344772 460 44344882 3323662
    460     441  441      444     483
    441     441  483      441     441
    441     441  444      441     441
    443       4    0        0       1     <- storage row: r at index 4, t at
                                             index 0; last two cells say so
```

### Layer 4 — position function and checksum

The position function `f(v, i, j) = (i+1)·v + (j+1)` is applied to every
element (0-based indices), then the alternating sum
`S = Σ (−1)^(i+j) · f(v, i, j)` is computed over the *result*. With
`median = ceil(mean of the matrix)`, the smallest `m` with `m·median ≥ S`
gives `k = m·median − S`, and `(k, m, median)` is appended as the final row:

```
    442     443     444      445     446
6447323 88689546    923 88689768 6647329
   1381    1325    1326     1336    1454
   1765    1766    1935     1768    1769
   2206    2207    2223     2209    2210
   2659      26       3        4      11
1651709      52 6350224        0       0     <- k, m, median
```

Any reader can recompute `S` and check `k = m·median − S`. The checksum
identifies the file as a matrix-cipher ciphertext and detects modification,
without decrypting and without any key.

Decryption runs the layers in reverse: verify the checksum, invert `f`
(an inexact division is itself an integrity failure), recover rank
and trace from the storage row, undo the arithmetic and row swaps, undo the
digit substitution, walk the delta wheel forward, and unshuffle using the
hidden permutations.

Everything needed to decrypt travels inside the ciphertext, so anyone who
knows the algorithm can reverse it. The mode demonstrates the transposition,
substitution, and integrity mechanics, and shows why embedding the key
material in the ciphertext is not encryption. Keyed mode fixes that.

## Keyed mode

Keyed mode keeps the pipeline but moves every secret parameter out of the
ciphertext and into a password:

- **Key derivation.** A random 16-byte salt is drawn per message. Independent
  generators are seeded with `SHA-256(purpose ‖ salt ‖ key)` for each purpose
  (`pad`, `perm`, `stream`), so the same key never reuses randomness across
  purposes, and the salt makes every encryption of the same message different.
- **Packing.** The plaintext is UTF-8 bytes (so any text or binary data
  works), packed into an x-by-x matrix and padded with *key-derived random
  bytes* instead of zeros; the true length `n` travels in the header.
- **Layer 0.** Row and column permutations come from the key. Nothing is
  embedded in the matrix.
- **Layer 1.** Delta encoding mod 256, over the full byte range with no
  excluded row or column.
- **Layer 2.** A key-derived keystream byte is added to every element mod 256.
- **Layers 3/4.** The same position function + `(k, m, median)` checksum row
  as original mode.
- **Key check.** The header carries `SHA-256("check" ‖ salt ‖ key)[:16]`, so a
  wrong key fails cleanly (`WrongKeyError`) instead of decrypting to garbage.

### Ciphertext formats

Both formats are plain text: lines of space-separated integers.

**Original mode** has no header: identification *is* the checksum property.
The matrix is (x+3)×(x+1): the shuffled/transformed square plus the storage
row plus the checksum row.

**Keyed mode** starts with a header line:

```
MATRIXCIPHER2 <salt hex> <n> <x> <key-check hex>
```

followed by the (x+1)×x matrix (the transformed square plus the checksum row).

## Limitations

- **The checksum is not a MAC.** `S` is linear in the matrix elements, so an
  active attacker who understands the format can craft compensating changes
  that keep `k = m·median − S` while altering content. It reliably detects
  accidental corruption and naive tampering, not a determined attacker.
- **The key check enables offline guessing.** Since the salt and check value
  are public, passwords can be brute-forced offline against the header. A real
  design would use a slow KDF such as scrypt or argon2; that is out of scope
  here.
- **No formal diffusion/confusion claims.** The layers were designed by
  reasoning, not cryptanalysis. Python's `random.Random` (Mersenne Twister) is
  not a cryptographic generator, even seeded from SHA-256.
- **Original mode is keyless by design.** Anyone with the algorithm can
  decrypt it; it exists to demonstrate the pipeline and its own weakness.
- **Performance.** Layer 3's matrix rank is O(n³) in the matrix side, which
  limits original mode to ~100 KB inputs in practice. Keyed mode has no rank
  computation and handles megabyte inputs in seconds.
