"""Command-line interface: matrix-cipher (or python -m matrixcipher)."""

import argparse
import sys

import matrixcipher
from matrixcipher.errors import MatrixCipherError


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="matrix-cipher",
        description="A layered, matrix-based cipher with tamper detection. "
                    "Educational project: do not use for sensitive data.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="encrypt a file")
    enc.add_argument("input", help="file to encrypt")
    enc.add_argument("output", help="where to write the ciphertext")
    enc.add_argument("-m", "--mode", choices=["keyed", "original"],
                     default="keyed",
                     help="keyed (default, any file, needs --key) or "
                          "original (keyless, text only)")
    enc.add_argument("-k", "--key", help="encryption key (keyed mode)")

    dec = sub.add_parser("decrypt", help="decrypt a ciphertext file")
    dec.add_argument("input", help="ciphertext file")
    dec.add_argument("output", help="where to write the decrypted data")
    dec.add_argument("-k", "--key", help="decryption key (keyed ciphertexts)")

    ver = sub.add_parser("verify", help="check a ciphertext's integrity")
    ver.add_argument("input", help="ciphertext file")

    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "encrypt":
            if args.mode == "keyed" and args.key is None:
                print("error: keyed mode needs --key "
                      "(or use --mode original for the keyless cipher)",
                      file=sys.stderr)
                return 2
            matrixcipher.encrypt_file(args.input, args.output,
                                      key=args.key, mode=args.mode)
            print(f"encrypted -> {args.output}")
        elif args.command == "decrypt":
            matrixcipher.decrypt_file(args.input, args.output, key=args.key)
            print(f"decrypted -> {args.output}")
        elif args.command == "verify":
            if matrixcipher.verify_file(args.input):
                print("OK: integrity check passed")
            else:
                print("FAILED: ciphertext corrupted or tampered")
                return 1
    except FileNotFoundError as exc:
        print(f"error: no such file: {exc.filename}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("error: input is not a text file "
              "(original mode encrypts text only; use keyed mode)",
              file=sys.stderr)
        return 1
    except MatrixCipherError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
