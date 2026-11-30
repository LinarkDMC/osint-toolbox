"""Small utility modules: hashing and (de)fanging indicators."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from typing import Any, Dict

from ..core import Module, ModuleError, Result, register
from ..utils import csv_list, defang, refang

_ALGORITHMS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"]


def _new_hash(name: str):
    if name in ("md5", "sha1"):
        return hashlib.new(name, usedforsecurity=False)
    return hashlib.new(name)


@register
class HashModule(Module):
    name = "hash"
    help = "Compute hashes of text or files (md5, sha1, sha256, sha512, ...)."
    category = "analysis"
    target_arg = {"metavar": "TEXT", "help": "Text(s) to hash (use --file for files)", "nargs": "*"}
    defaults = {"algorithms": ["md5", "sha1", "sha256", "sha512"]}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-a", "--algorithms", dest="algorithms", type=csv_list, metavar="md5,sha256",
                            help="algorithms to use, or 'all' (available: %s)" % ", ".join(_ALGORITHMS))
        parser.add_argument("--file", dest="file", metavar="PATH", help="hash this file instead of text")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        names = [a.lower() for a in opts["algorithms"]]
        if "all" in names:
            names = list(_ALGORITHMS)
        bad = [n for n in names if n not in _ALGORITHMS]
        if bad:
            raise ModuleError(f"Unsupported algorithm(s): {', '.join(bad)}")
        digests = {n: _new_hash(n) for n in names}
        file_arg = opts.get("file")
        if file_arg:
            path = Path(file_arg).expanduser()
            if not path.is_file():
                raise ModuleError(f"File not found: {file_arg}")
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    for digest in digests.values():
                        digest.update(chunk)
            result.data["input"] = {"file": str(path), "size_bytes": path.stat().st_size}
        elif target:
            data = target.encode("utf-8")
            for digest in digests.values():
                digest.update(data)
            result.data["input"] = {"text_length": len(target)}
        else:
            raise ModuleError("Provide text or --file")
        result.data["hashes"] = {n: d.hexdigest() for n, d in digests.items()}


@register
class DefangModule(Module):
    name = "defang"
    help = "Defang (or refang) URLs, domains, IPs and e-mails so they are safe to share."
    category = "analysis"
    target_arg = {"metavar": "TEXT", "help": "Text(s) to transform", "nargs": "+"}
    defaults = {"refang": False}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--refang", dest="refang", action="store_true", default=None,
                            help="reverse the operation (hxxp -> http, [.] -> .)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        converted = refang(target) if opts.get("refang") else defang(target)
        result.data["operation"] = "refang" if opts.get("refang") else "defang"
        result.data["output"] = converted
