# matrix-cipher

matrix-cipher encrypts text and files with a four-layer, matrix-based cipher.
Every ciphertext carries a checksum, so a corrupted or tampered file is
rejected instead of decrypting to garbage, and anyone can check integrity
without the key. It is written in pure Python with no dependencies and
installs as a library (`matrixcipher`) with a command-line tool
(`matrix-cipher`).

Course project for **CSIT303 Fundamentals of Computer Security (2022)** at **FLAME University, Pune**.

## How it works

Plaintext is packed into a square matrix and pushed through four layers:

1. **Shuffle.** Rows and columns are permuted.
2. **Delta.** Each element is rewritten as its distance from the previous one
   ("spin the wheel").
3. **Substitution.** Element values are rewritten: binary digit substitution
   in original mode, a key-derived stream in keyed mode.
4. **Checksum.** A position function `f(v, i, j) = (i+1)·v + (j+1)` is applied
   and an alternating-sign triple `(k, m, median)` is appended, so every
   ciphertext satisfies `k = m·median − S`, where `S` is recomputable from
   the matrix alone.

Two modes share this pipeline:

| | `keyed` (default) | `original` |
|---|---|---|
| Key | password; all shuffle orders and substitution streams are derived from it via SHA-256 + a per-message salt | none — the shuffle orders are hidden *inside* the matrix |
| Input | any bytes (full Unicode, binary files) | text (character codes 0–254) |
| Wrong key | detected, clean error | — |
| Point | actual key-based encryption | pure obfuscation: shows why embedding the key material in the ciphertext is not encryption |

[DESIGN.md](DESIGN.md) walks through every layer on a worked example,
specifies the ciphertext formats, and lists the cipher's limitations.

## Setup

Requires Python 3.10+. There are no dependencies beyond the standard library.

```
git clone https://github.com/madhav-gupta-ai/matrix-cipher
cd matrix-cipher
pip install .
```

## Usage

```
matrix-cipher encrypt examples/sample.txt sample.enc --key "my secret"
matrix-cipher verify  sample.enc                                # no key needed
matrix-cipher decrypt sample.enc decrypted.txt --key "my secret"

matrix-cipher encrypt examples/sample.txt keyless.enc --mode original
matrix-cipher decrypt keyless.enc decrypted.txt                 # mode auto-detected
```

`python -m matrixcipher ...` works identically. Exit codes: `0` success,
`1` failure (wrong key, tampering, missing file), `2` usage error.

| Option | Meaning |
| --- | --- |
| `-m, --mode` | `encrypt` only: `keyed` (default: any file, needs a key) or `original` (keyless, text with character codes 0–254) |
| `-k, --key` | the key; required to encrypt in keyed mode and to decrypt keyed ciphertexts |

The package also works as a library:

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
`IntegrityError` (corrupted or tampered), `WrongKeyError`, all subclasses of
`MatrixCipherError`.

## Results

```
python -m unittest discover -s tests     # 23 tests
python scripts/evaluate.py               # 16 input categories, capped at 100 KB
python scripts/evaluate.py --full        # keyed mode at full sizes (up to 1.1 MB)
```

The test suite covers round-trips, tamper detection, wrong keys, malformed
input, and the CLI. The evaluation harness regenerates 16 input categories
(empty input, pure whitespace, punctuation, digit blocks, hex, essay-like
text, random binary), round-trips each one in both modes, and confirms the
cipher catches a one-element tamper in every ciphertext. All 23 tests and all
16 categories pass.

On one mid-range Windows machine (Python 3.14), keyed mode encrypts and
decrypts 1 MB in 1–2 s each way. Original mode computes a matrix rank in
layer 3, which is O(n³) in the matrix side, so it stays practical up to about
100 KB (0.4–6 s to encrypt, depending on content); the harness caps it there.

## Repository layout

```
src/matrixcipher/    the library: both cipher modes, matrix helpers, CLI
tests/               unit tests (stdlib unittest)
scripts/             evaluation harness
examples/            sample plaintext to try the CLI on
DESIGN.md            layer-by-layer walkthrough with a worked example
```

## Disclaimer on responsible use

matrix-cipher is a from-scratch cipher built to study how layered
transformations, key derivation, and integrity checking fit together. It has
not been cryptanalyzed and is not cryptographically secure. Do not use it to
protect real data; for that, use a vetted library such as
[cryptography](https://pypi.org/project/cryptography/) (AES-GCM).

## License

[MIT](LICENSE) © 2022 Madhav Gupta
