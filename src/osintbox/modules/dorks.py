"""Dorks module: generate search-engine queries (no requests are sent)."""
from __future__ import annotations

import argparse
import re
from typing import Any, Dict, List
from urllib.parse import quote_plus

from ..core import Module, ModuleError, Result, register

ENGINES = {
    "google": "https://www.google.com/search?q=",
    "bing": "https://www.bing.com/search?q=",
    "duckduckgo": "https://duckduckgo.com/?q=",
}

TEMPLATES: Dict[str, List[tuple]] = {
    "domain": [
        ("documents", 'site:{t} (ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx OR ext:ppt OR ext:pptx)'),
        ("confidential", 'site:{t} (intext:"confidential" OR intext:"internal use only")'),
        ("directory listings", 'site:{t} intitle:"index of"'),
        ("config and backups", 'site:{t} (ext:env OR ext:cfg OR ext:conf OR ext:ini OR ext:log OR ext:bak OR ext:sql)'),
        ("login pages", 'site:{t} (inurl:login OR inurl:admin OR inurl:signin OR inurl:portal)'),
        ("subdomains", 'site:*.{t} -site:www.{t}'),
        ("error messages", 'site:{t} ("sql syntax" OR "stack trace" OR "Fatal error")'),
        ("e-mail addresses", '"@{t}" -site:{t}'),
        ("GitHub mentions", 'site:github.com "{t}"'),
        ("GitLab mentions", 'site:gitlab.com "{t}"'),
        ("paste sites", '(site:pastebin.com OR site:paste.ee OR site:ghostbin.com) "{t}"'),
        ("cloud storage", '(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "{t}"'),
        ("shared documents", '(site:docs.google.com OR site:drive.google.com OR site:trello.com) "{t}"'),
    ],
    "person": [
        ("exact name", '"{t}"'),
        ("LinkedIn", '"{t}" site:linkedin.com/in'),
        ("resume / CV", '"{t}" (resume OR CV OR curriculum) filetype:pdf'),
        ("social networks", '"{t}" (site:facebook.com OR site:instagram.com OR site:x.com OR site:twitter.com)'),
        ("contact details", '"{t}" (email OR contact OR "@gmail.com" OR "@outlook.com")'),
        ("code", '"{t}" (site:github.com OR site:gitlab.com)'),
    ],
    "email": [
        ("exact address", '"{t}"'),
        ("excluding LinkedIn", '"{t}" -site:linkedin.com'),
        ("paste sites", '(site:pastebin.com OR site:paste.ee) "{t}"'),
        ("code hosting", '(site:github.com OR site:gitlab.com) "{t}"'),
        ("documents", '"{t}" (filetype:pdf OR filetype:doc OR filetype:xls)'),
    ],
    "username": [
        ("exact", '"{t}"'),
        ("in URLs", 'inurl:"{t}"'),
        ("code hosting", '(site:github.com OR site:gitlab.com OR site:bitbucket.org) "{t}"'),
        ("forums", '"{t}" (intitle:profile OR intitle:user OR inurl:member)'),
        ("social networks", '"{t}" (site:x.com OR site:instagram.com OR site:reddit.com OR site:tiktok.com)'),
    ],
}
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,24}$", re.IGNORECASE)


def detect_kind(text: str) -> str:
    if "@" in text and " " not in text:
        return "email"
    if _DOMAIN_RE.match(text):
        return "domain"
    return "person"


@register
class DorksModule(Module):
    name = "dorks"
    help = "Generate ready-to-open search-engine dorks for a domain, person, e-mail or username."
    category = "search"
    target_arg = {"metavar": "TERM", "help": "Domain, e-mail, username or full name (quote names)", "nargs": "+"}
    defaults = {"engine": "google", "kind": "auto"}
    epilog = "Nothing is sent to search engines; the tool only builds the queries and links."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-e", "--engine", dest="engine", choices=sorted(ENGINES), help="search engine for the links")
        parser.add_argument("-k", "--kind", dest="kind", choices=["auto"] + sorted(TEMPLATES),
                            help="type of target (default: auto-detect)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        term = target.strip().replace('"', "")
        if not term:
            raise ModuleError("Empty search term")
        kind = opts.get("kind", "auto")
        if kind == "auto":
            kind = detect_kind(term)
        engine = opts.get("engine", "google")
        if engine not in ENGINES:
            raise ModuleError(f"Unknown engine {engine!r}")
        result.data["kind"] = kind
        result.data["engine"] = engine
        result.data["dorks"] = [
            {"name": name, "query": template.format(t=term), "url": ENGINES[engine] + quote_plus(template.format(t=term))}
            for name, template in TEMPLATES[kind]
        ]
