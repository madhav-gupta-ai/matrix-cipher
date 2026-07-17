#!/usr/bin/env python
"""Evaluation harness for matrix-cipher.

Regenerates the project's 16 test-case categories (empty input, whitespace,
punctuation, digits, hex, essay-like text, random binary, ...) and runs each
through encrypt -> decrypt -> byte-compare, plus a tamper-detection check,
for both cipher modes. Prints a PASS/FAIL table with timings.

Usage, from the repository root:

    python scripts/evaluate.py            # sizes capped at 100 KB
    python scripts/evaluate.py --full     # keyed mode at full sizes (up to 1.1 MB)

Original mode is always capped at 100 KB: its layer 3 computes the matrix
rank, which is O(n^3) in the matrix side. Capped sizes are marked with '*'.
"""

import argparse
import random
import sys
import time
from pathlib import Path

try:
    import matrixcipher as mc
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    import matrixcipher as mc

CAP = 100_000
KEY = "evaluation-key"

_rng = random.Random(2022)


def _repeat_to(unit, size):
    return (unit * (size // len(unit) + 1))[:size]


def _essay(size):
    words = ["the", "quick", "brown", "fox", "jumps", "over", "a", "lazy",
             "dog", "while", "seventeen", "students", "watch", "quietly"]
    out = []
    total = 0
    while total < size:
        sentence = " ".join(_rng.choice(words) for _ in range(12)) + ". "
        out.append(sentence)
        total += len(sentence)
    return "".join(out)[:size]


# (name, kind, nominal size, generator) -- mirrors the original tcs.txt list
CATEGORIES = [
    ("empty file", "text", 0, lambda n: ""),
    ("words, spaces, !s and +s", "text", 5_000,
     lambda n: _repeat_to("some thing + more things!! ", n)),
    ("only spaces", "text", 1_000_000, lambda n: " " * n),
    ("punctuation @#()\\n\\t\\\\", "text", 1_000_000,
     lambda n: _repeat_to("@#()\n\t\\", n)),
    ("quoted spaces", "text", 1_000_000, lambda n: _repeat_to("' '", n)),
    ("repeating digit block", "text", 1_000_000,
     lambda n: _repeat_to("100000009999900006789999", n)),
    ("one space", "text", 1, lambda n: " "),
    ("one big number", "text", 134, lambda n: "9" + "0" * (n - 1)),
    ("an equation", "text", 25, lambda n: "E = m*c^2 + (a+b)^2 - 4ac"),
    ("a newline", "text", 1, lambda n: "\n"),
    ("random binary 200 KB", "binary", 200_000, None),
    ("random binary 1.1 MB", "binary", 1_100_000, None),
    ("hex characters", "text", 1_000_000,
     lambda n: _repeat_to("0123456789abcdef", n)),
    ("essay-like text", "text", 900_000, _essay),
    ("random digits", "text", 1_000_000,
     lambda n: "".join(_rng.choice("0123456789") for _ in range(n))),
    ("random binary 500 KB", "binary", 512_000, None),
]


def _tamper(ciphertext):
    """Bump one matrix element; returns the modified ciphertext."""
    lines = ciphertext.splitlines()
    target = len(lines) // 2 or 1
    parts = lines[target].split()
    parts[0] = str(int(parts[0]) + 1)
    lines[target] = " ".join(parts)
    return "\n".join(lines) + "\n"


def _run_mode(payload, encrypt, decrypt):
    """Returns (encrypt s, decrypt s, round trip ok, tamper detected)."""
    t0 = time.perf_counter()
    ct = encrypt(payload)
    t1 = time.perf_counter()
    out = decrypt(ct)
    t2 = time.perf_counter()
    return t1 - t0, t2 - t1, out == payload, not mc.verify(_tamper(ct))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--full", action="store_true",
                        help="run keyed mode at full category sizes")
    args = parser.parse_args()

    print(f"{'#':>2}  {'category':<28} {'size':>9}  "
          f"{'original enc/dec':>17}  {'keyed enc/dec':>15}  result")
    print("-" * 92)

    failures = 0
    for idx, (name, kind, nominal, gen) in enumerate(CATEGORIES, start=1):
        keyed_size = nominal if args.full else min(nominal, CAP)
        orig_size = min(nominal, CAP)

        if kind == "binary":
            payload = bytes(_rng.randrange(256) for _ in range(keyed_size))
            ke, kd, k_ok, k_tamper = _run_mode(
                payload, lambda p: mc.encrypt_bytes(p, KEY),
                lambda c: mc.decrypt_bytes(c, KEY))
            orig_cell = "(binary: n/a)"
            ok = k_ok and k_tamper
            orig_size = keyed_size
        else:
            text = gen(orig_size)
            oe, od, o_ok, o_tamper = _run_mode(
                text, lambda p: mc.encrypt(p, mode="original"), mc.decrypt)
            orig_cell = f"{oe:6.2f}s /{od:6.2f}s"

            text = gen(keyed_size) if keyed_size != orig_size else text
            ke, kd, k_ok, k_tamper = _run_mode(
                text, lambda p: mc.encrypt(p, key=KEY),
                lambda c: mc.decrypt(c, key=KEY))
            ok = o_ok and o_tamper and k_ok and k_tamper

        capped = "*" if keyed_size < nominal or orig_size < nominal else " "
        result = "PASS" if ok else "FAIL"
        failures += result == "FAIL"
        print(f"{idx:>2}  {name:<28} {max(keyed_size, orig_size):>8}{capped}  "
              f"{orig_cell:>17}  {ke:6.2f}s /{kd:6.2f}s  {result}")

    print("-" * 92)
    print("* size capped (original mode is always capped at 100 KB: "
          "layer 3's matrix rank is O(n^3))")
    print(f"\n{len(CATEGORIES) - failures}/{len(CATEGORIES)} categories passed "
          "(round trip + tamper detection)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
