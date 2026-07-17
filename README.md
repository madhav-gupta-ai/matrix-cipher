# matrix-cipher

A layered, matrix-based cipher with built-in tamper detection, written in pure
Python with **zero dependencies**. Ships as an installable library
(`matrixcipher`) with a command-line tool (`matrix-cipher`).

Course project for **CSIT303 Fundamentals of Computer Security (2022)** at
FLAME University, Pune, India.

> ⚠️ **Security disclaimer.** This is an educational cipher, designed and
> implemented from scratch to explore how layered transformations, key
> derivation, and integrity checking fit together. It has **not** been
> cryptanalyzed, it is **not** cryptographically secure, and it must never be
> used to protect real data. For real work, use a vetted library such as
> `cryptography` (AES-GCM) — never a homemade cipher.

## How it works

Plaintext is packed into a square matrix and pushed through four layers:

1. **Shuffle** — rows and columns are permuted
2. **Delta** — each element is delta-encoded against the previous one
   ("spin the wheel")
3. **Substitution** — element values are rewritten (binary digit substitution,
   or a key-derived stream, depending on mode)
4. **Checksum** — a position function `f(v, i, j) = (i+1)·v + (j+1)` is applied
   and an alternating-sign checksum triple `(k, m, median)` is appended,
   giving every ciphertext a verifiable integrity property:
   `k = m·median − S`, where `S` is recomputable from the matrix alone

The checksum means any ciphertext can be **verified without decrypting it**
(and without the key): corrupted or tampered ciphertexts are rejected instead
of silently decrypting to garbage.

Two modes share this pipeline:

| | `keyed` (default) | `original` |
|---|---|---|
| Key | password; all shuffle orders and substitution streams are derived from it via SHA-256 + a per-message salt | none — the shuffle orders are hidden *inside* the matrix |
| Input | any bytes (full Unicode, binary files) | text (character codes 0–254) |
| Wrong key | detected, clean error | — |
| Point | actual key-based encryption | pure obfuscation: shows why embedding the key material in the ciphertext is not encryption |

## Install

Requires Python 3.10+. No dependencies.

```
git clone https://github.com/madhav-gupta-ai/matrix-cipher
cd matrix-cipher
pip install .
```

## Library usage

```python
import matrixcipher

# keyed mode (default)
ct = matrixcipher.encrypt("attack at dawn", key="hunter2")
matrixcipher.verify(ct)                      # True, no key needed
matrixcipher.decrypt(ct, key="hunter2")      # "attack at dawn"
matrixcipher.decrypt(ct, key="wrong")        # raises WrongKeyError

# keyless original mode
ct = matrixcipher.encrypt("attack at dawn", mode="original")
matrixcipher.decrypt(ct)                     # "attack at dawn"

# binary data (keyed mode)
ct = matrixcipher.encrypt_bytes(open("photo.png", "rb").read(), "hunter2")
data = matrixcipher.decrypt_bytes(ct, "hunter2")
```

Errors are typed: `InputError`, `FormatError` (not a matrix-cipher file),
`IntegrityError` (corrupted/tampered), `WrongKeyError` — all subclasses of
`MatrixCipherError`.

## Command line

```
matrix-cipher encrypt examples/sample.txt sample.enc --key "my secret"
matrix-cipher verify  sample.enc
matrix-cipher decrypt sample.enc decrypted.txt --key "my secret"

matrix-cipher encrypt notes.txt notes.enc --mode original   # keyless
matrix-cipher decrypt notes.enc notes.out.txt               # mode auto-detected
```

`python -m matrixcipher ...` works identically. Exit codes: `0` success,
`1` failure (wrong key, tampered, missing file), `2` usage error.

## Tests and evaluation

```
python -m unittest discover -s tests     # 23 tests: round-trips, tampering,
                                         # wrong keys, malformed input, CLI
python scripts/evaluate.py               # 16 input categories, capped at 100 KB
python scripts/evaluate.py --full        # keyed mode at full sizes (up to 1.1 MB)
```

The evaluation harness round-trips 16 input categories — empty input, pure
whitespace, punctuation, digit blocks, hex, essay-like text, and random binary
— and additionally checks that a one-element tamper in every ciphertext is
detected. Current result: **16/16 pass** in both modes.

Measured on one mid-range Windows machine (Python 3.14): keyed mode encrypts
and decrypts 1 MB in ~1–2 s each way. Original mode computes a matrix rank in
layer 3, which is O(n³) in the matrix side, so it is practical up to roughly
100 KB (~0.4–6 s to encrypt depending on content); the evaluation harness caps
it there.

## Repository layout

```
src/matrixcipher/      the library
  original.py            keyless mode (self-contained ciphertext)
  keyed.py               password-based mode
  matrixops.py           shared matrix helpers (incl. pure-Python rank)
  __main__.py            CLI
tests/                 unit tests (stdlib unittest)
scripts/evaluate.py    evaluation harness
examples/sample.txt    try-it-out file
DESIGN.md              layer-by-layer walkthrough with a worked example
```

See [DESIGN.md](DESIGN.md) for the full algorithm walkthrough, ciphertext
format specification, and key limitations.

## License

[MIT](LICENSE) © 2022 Madhav Gupta
