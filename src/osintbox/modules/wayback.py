"""Wayback Machine module: archived snapshots and historical URLs (CDX API)."""
from __future__ import annotations

import argparse
from typing import Any, Dict, List

from ..core import Module, ModuleError, Result, register
from ..utils import get_json, http_session, normalize_domain

CDX = "https://web.archive.org/cdx/search/cdx"
INTERESTING = (".sql", ".bak", ".old", ".zip", ".tar", ".gz", ".7z", ".rar", ".env", ".config", ".conf", ".ini",
               ".log", ".xml", ".json", ".yml", ".yaml", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".key",
               ".pem", ".git", ".htpasswd", ".swp", ".backup", ".db", ".sqlite")


def _rows(payload: Any) -> List[Dict[str, str]]:
    if not isinstance(payload, list) or len(payload) < 2:
        return []
    header = payload[0]
    return [dict(zip(header, row)) for row in payload[1:]]


def _snapshot(row: Dict[str, str]) -> Dict[str, Any]:
    ts = row.get("timestamp", "")
    return {
        "timestamp": ts,
        "status": row.get("statuscode"),
        "mime": row.get("mimetype"),
        "url": row.get("original"),
        "archive_link": f"https://web.archive.org/web/{ts}/{row.get('original', '')}",
    }


@register
class WaybackModule(Module):
    name = "wayback"
    help = "Find archived snapshots or historical URLs of a site in the Wayback Machine."
    category = "web"
    target_arg = {"metavar": "URL|DOMAIN", "help": "URL(s) or domain(s)", "nargs": "+"}
    defaults = {"mode": "snapshots", "limit": 20, "timeout": 30.0}
    epilog = "Modes: 'snapshots' (first/last/recent captures) or 'urls' (unique archived URLs of a domain)."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-m", "--mode", dest="mode", choices=["snapshots", "urls"],
                            help="what to retrieve (default: snapshots)")
        parser.add_argument("-l", "--limit", dest="limit", type=int, metavar="N",
                            help="maximum number of entries (default: 20)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        session = http_session(opts)
        timeout = float(opts["timeout"])
        limit = max(1, min(int(opts["limit"]), 10_000))
        mode = opts["mode"]
        fields = "timestamp,original,statuscode,mimetype"

        if mode == "urls":
            domain = normalize_domain(target)
            payload = get_json(session, CDX, timeout, params={
                "url": domain, "matchType": "domain", "output": "json", "fl": "original",
                "collapse": "urlkey", "limit": str(limit * 5)})
            urls = sorted({row["original"] for row in _rows(payload) if row.get("original")})
            interesting = [u for u in urls if u.lower().split("?")[0].endswith(INTERESTING)]
            result.data.update({
                "domain": domain,
                "unique_urls": len(urls),
                "interesting_files": interesting[:200],
                "urls": urls[:limit],
            })
            return

        query = target.strip()
        if not query:
            raise ModuleError("Empty target")
        first = _rows(get_json(session, CDX, timeout, params={"url": query, "output": "json", "fl": fields, "limit": "1"}))
        if not first:
            result.data.update({"target": query, "archived": False})
            return
        recent = _rows(get_json(session, CDX, timeout, params={
            "url": query, "output": "json", "fl": fields, "limit": str(-limit), "collapse": "timestamp:8"}))
        recent.reverse()
        result.data.update({
            "target": query,
            "archived": True,
            "first_capture": _snapshot(first[0]),
            "last_capture": _snapshot(recent[0]) if recent else None,
            "recent_captures": [_snapshot(r) for r in recent],
        })
