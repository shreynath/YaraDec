"""Local CLI: no secret arguments, stdout plaintext, implicit key lookup, or network."""

from __future__ import annotations

import argparse
import errno
import getpass
import json
import os
import stat
import sys
import tempfile
import warnings
from pathlib import Path

from .analysis import analyze_code, analyze_yara
from .core import MAX_INPUT, MAX_KEY, CryptoError, decrypt, strict_json
from .inspect import inspect_artifact, transform


def read_local(path: Path, limit: int, *, secret: bool = False) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise CryptoError("INPUT_LIMIT_OR_NOT_REGULAR_FILE")
        if secret and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
            raise CryptoError("KEY_FILE_MUST_BE_OWNED_AND_MODE_0600")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise CryptoError("INPUT_LIMIT")
        return data


def write_private(path: Path, data: bytes) -> None:
    # Stage privately on the same filesystem. Link publishes the complete inode
    # atomically and refuses an existing destination, unlike replace/rename.
    with tempfile.TemporaryDirectory(prefix=".yaradec-output-", dir=path.parent) as raw:
        staged = Path(raw) / "content"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(staged, path, follow_symlinks=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline crypto inspection and supplied-key decryption"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "analyze", "yara", "decode", "decrypt", "explain"):
        sub = commands.add_parser(name)
        sub.add_argument("input", type=Path)
        if name in ("decode", "decrypt"):
            sub.add_argument("--output", type=Path, required=True)
        if name == "explain":
            sub.add_argument("--model-directory", type=Path, required=True)
        if name == "decode":
            sub.add_argument("--encoding", choices=("base64", "hex", "gzip"), required=True)
        if name == "analyze":
            sub.add_argument("--language", choices=("python", "text", "yara"), default="python")
        if name == "decrypt":
            sub.add_argument("--key-file", type=Path)
            sub.add_argument(
                "--authorize", action="store_true", help="Attest authorization for this input/key"
            )
            sub.add_argument("--ask-key-password", action="store_true")
            sub.add_argument("--allow-unauthenticated", action="store_true")
    demo = commands.add_parser("demo", help="create disposable benign test files")
    demo.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            from .demo import create_demo

            print(json.dumps(create_demo(args.output_dir), indent=2))
            return 0
        data = read_local(args.input, MAX_INPUT)
        if args.command == "inspect":
            result = inspect_artifact(data)
        elif args.command == "analyze":
            result = analyze_code(data, language=args.language)
        elif args.command == "explain":
            from .local_model import explain

            result = explain(strict_json(data), model_directory=args.model_directory)
        elif args.command == "yara":
            result = analyze_yara(data)
        elif args.command == "decode":
            write_private(args.output, transform(data, args.encoding))
            result = {"status": "DECODED_NOT_DECRYPTED"}
        else:
            if not args.authorize:
                print(json.dumps({"status": "AUTHORIZATION_REQUIRED"}))
                return 2
            key = read_local(args.key_file, MAX_KEY, secret=True) if args.key_file else None
            password = None
            if args.ask_key_password:
                if not sys.stdin.isatty():
                    raise CryptoError("INTERACTIVE_PASSWORD_REQUIRED")
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("Private-key password: ").encode()
            output = decrypt(
                data,
                key=key,
                authorized=True,
                password=password,
                allow_unauthenticated=args.allow_unauthenticated,
            )
            if output.plaintext is not None:
                write_private(args.output, output.plaintext)
            result = {
                "status": output.status,
                "authenticated": output.authenticated,
                "output_written": output.plaintext is not None,
            }
            print(json.dumps(result))
            return 0 if output.authenticated else 3 if output.plaintext is not None else 2
        print(json.dumps(result, indent=2))
        return 0
    except FileExistsError:
        print(json.dumps({"status": "OUTPUT_EXISTS", "message": "Choose a new output path."}))
        return 2
    except CryptoError as exc:
        print(
            json.dumps({"status": str(exc), "message": "Check the documented input requirements."})
        )
        return 2
    except OSError as exc:
        # Classify correctable storage failures without exposing exception text or paths.
        status, message = {
            errno.ENOSPC: ("STORAGE_FULL", "Free disk space and retry with a new output path."),
            errno.EDQUOT: ("STORAGE_FULL", "Check the storage quota before retrying."),
            errno.EACCES: ("PERMISSION_DENIED", "Check input and destination permissions."),
            errno.EPERM: ("PERMISSION_DENIED", "Check input and destination permissions."),
            errno.EROFS: ("READ_ONLY_STORAGE", "Choose a writable destination."),
            errno.ENOENT: ("PATH_NOT_FOUND", "Check input files and destination directory."),
        }.get(
            exc.errno or 0,
            ("OPERATION_REJECTED", "Check the local input and storage configuration."),
        )
        print(json.dumps({"status": status, "message": message}))
        return 2
    except (ImportError, getpass.GetPassWarning):
        # Do not print path-bearing exceptions or supplied material.
        print(json.dumps({"status": "OPERATION_REJECTED"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
