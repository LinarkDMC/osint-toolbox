"""IOC module: extract indicators (IPs, domains, URLs, e-mails, hashes...) from text."""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core import Module, ModuleError, Result, register
from ..utils import defang as defang_text
from ..utils import refang

_MAX_BYTES = 50_000_000

_GENERIC_TLDS = (
    "com net org edu gov mil int info biz name pro mobi asia tel travel jobs museum coop aero xyz online site "
    "tech store app dev cloud blog shop club top vip live life world today space website email link click page "
    "network systems solutions agency digital media news group company center services academy zone works social "
    "tools expert bank onion"
).split()
_CC_TLDS = (
    "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca "
    "cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr "
    "ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm "
    "jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc me mg mh mk ml mm mn mo mp mq "
    "mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pm pn pr ps pt pw qa re "
    "ro ru rw sa sb sc sd se sg si sk sl sm sn sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv "
    "tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw"
).split()
#: TLDs that are also very common file extensions; excluded unless --all-tlds.
_AMBIGUOUS_TLDS = {"py", "sh", "pl", "md", "rs", "cc", "zip", "mov"}
_TLDS = set(_GENERIC_TLDS) | set(_CC_TLDS)

_PATTERNS = {
    "urls": re.compile(r"\bhttps?://[^\s<>\"'`)\]}]+", re.IGNORECASE),
    "emails": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
    "domains": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b", re.IGNORECASE),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ipv6": re.compile(r"(?<![\w:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![\w:])"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "bitcoin": re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    "mac": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
}


def extract(text: str, public_only: bool = False, all_tlds: bool = False) -> Dict[str, List[str]]:
    """Return ``{indicator_type: sorted unique values}`` for ``text``."""
    found: Dict[str, Set[str]] = {key: set() for key in _PATTERNS}
    for key, pattern in _PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(0)
            if key == "domains":
                tld = match.group(1).lower()
                if tld not in _TLDS or (tld in _AMBIGUOUS_TLDS and not all_tlds):
                    continue
                value = value.lower()
            elif key in ("ipv4", "ipv6"):
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if public_only and not address.is_global:
                    continue
                value = str(address)
            elif key in ("md5", "sha1", "sha256", "cve"):
                value = value.lower() if key != "cve" else value.upper()
            found[key].add(value)
    return {key: sorted(values) for key, values in found.items() if values}


@register
class IocModule(Module):
    name = "ioc"
    help = "Extract indicators (IPs, domains, URLs, e-mails, hashes, CVEs, ...) from files or text."
    category = "analysis"
    target_arg = {"metavar": "FILE", "help": "File(s) to scan; '-' reads standard input", "nargs": "*"}
    defaults = {"refang": True, "public_only": False, "all_tlds": False, "defang_output": False}

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--text", dest="text", metavar="TEXT", help="scan this text instead of a file")
        parser.add_argument("--refang", dest="refang", action=argparse.BooleanOptionalAction, default=None,
                            help="undo defanging such as hxxp and [.] before extraction")
        parser.add_argument("--public-only", dest="public_only", action="store_true", default=None,
                            help="drop private, loopback and reserved IP addresses")
        parser.add_argument("--all-tlds", dest="all_tlds", action="store_true", default=None,
                            help="also accept TLDs that look like file extensions (py, sh, md, ...)")
        parser.add_argument("--defang", dest="defang_output", action="store_true", default=None,
                            help="defang extracted URLs, domains, IPs and e-mails in the output")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        inline = opts.get("text")
        if inline is not None:
            source, text = "<text>", inline
        elif target == "-" or (not target and not sys.stdin.isatty()):
            source, text = "<stdin>", sys.stdin.read(_MAX_BYTES)
        elif target:
            path = Path(target).expanduser()
            if not path.is_file():
                raise ModuleError(f"File not found: {target}")
            if path.stat().st_size > _MAX_BYTES:
                raise ModuleError("File is larger than 50 MB")
            source, text = str(path), path.read_text(encoding="utf-8", errors="replace")
        else:
            raise ModuleError("Provide a file, '-' for stdin, or --text")

        if opts.get("refang"):
            text = refang(text)
        indicators = extract(text, bool(opts.get("public_only")), bool(opts.get("all_tlds")))
        if opts.get("defang_output"):
            for key in ("urls", "domains", "ipv4", "ipv6", "emails"):
                if key in indicators:
                    indicators[key] = [defang_text(v) for v in indicators[key]]
        result.data["source"] = source
        result.data["summary"] = {key: len(values) for key, values in indicators.items()}
        result.data["indicators"] = indicators
