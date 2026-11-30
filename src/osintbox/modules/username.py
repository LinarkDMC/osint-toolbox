"""Username module: check where a username exists across public sites."""
from __future__ import annotations

import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import requests

from ..core import Module, ModuleError, Result, register
from ..utils import csv_list, http_session, read_body

#: name -> {"url": template with {}, optional "absent_text" (page says user is missing)}
SITES: Dict[str, Dict[str, str]] = {
    "GitHub": {"url": "https://github.com/{}"},
    "GitLab": {"url": "https://gitlab.com/{}"},
    "Bitbucket": {"url": "https://bitbucket.org/{}/"},
    "Codeberg": {"url": "https://codeberg.org/{}"},
    "Keybase": {"url": "https://keybase.io/{}"},
    "Dev.to": {"url": "https://dev.to/{}"},
    "Hacker News": {"url": "https://news.ycombinator.com/user?id={}", "absent_text": "No such user"},
    "Medium": {"url": "https://medium.com/@{}"},
    "PyPI": {"url": "https://pypi.org/user/{}/"},
    "Docker Hub": {"url": "https://hub.docker.com/v2/users/{}/"},
    "Replit": {"url": "https://replit.com/@{}"},
    "Kaggle": {"url": "https://www.kaggle.com/{}"},
    "Gravatar": {"url": "https://en.gravatar.com/{}.json"},
    "Reddit": {"url": "https://www.reddit.com/user/{}/about.json"},
    "Steam": {"url": "https://steamcommunity.com/id/{}", "absent_text": "The specified profile could not be found"},
    "SoundCloud": {"url": "https://soundcloud.com/{}"},
    "Vimeo": {"url": "https://vimeo.com/{}"},
    "Flickr": {"url": "https://www.flickr.com/people/{}/"},
    "About.me": {"url": "https://about.me/{}"},
    "Linktree": {"url": "https://linktr.ee/{}"},
    "Chess.com": {"url": "https://www.chess.com/member/{}"},
    "Lichess": {"url": "https://lichess.org/api/user/{}"},
    "Last.fm": {"url": "https://www.last.fm/user/{}"},
    "Letterboxd": {"url": "https://letterboxd.com/{}/"},
    "Dribbble": {"url": "https://dribbble.com/{}"},
    "Behance": {"url": "https://www.behance.net/{}"},
    "Pastebin": {"url": "https://pastebin.com/u/{}"},
    "Pinterest": {"url": "https://www.pinterest.com/{}/"},
    "Speaker Deck": {"url": "https://speakerdeck.com/{}"},
    "Hashnode": {"url": "https://hashnode.com/@{}"},
}
_USERNAME_RE = re.compile(r"^[\w.\-]{1,64}$")


def load_sites(path: Optional[str]) -> Dict[str, Dict[str, str]]:
    if not path:
        return dict(SITES)
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ModuleError(f"Cannot read sites file: {exc}") from exc
    if not isinstance(data, dict):
        raise ModuleError("Sites file must be a JSON object {name: {url, absent_text?}}")
    for name, spec in data.items():
        url = spec.get("url", "") if isinstance(spec, dict) else ""
        if not (url.startswith(("http://", "https://")) and "{}" in url):
            raise ModuleError(f"Site {name!r}: 'url' must start with http(s):// and contain {{}}")
    return data


def check_site(session, name: str, spec: Dict[str, str], username: str, timeout: float) -> Dict[str, Any]:
    url = spec["url"].replace("{}", quote(username, safe=""))
    try:
        response = session.get(url, timeout=timeout, stream=True, allow_redirects=True)
    except requests.RequestException as exc:
        return {"site": name, "url": url, "state": "unknown", "detail": type(exc).__name__}
    status = response.status_code
    if status in (404, 410):
        response.close()
        return {"site": name, "url": url, "state": "not_found"}
    if status == 200:
        body = read_body(response, 200_000).decode("utf-8", errors="replace")
        absent = spec.get("absent_text")
        if absent and absent.lower() in body.lower():
            return {"site": name, "url": url, "state": "not_found"}
        return {"site": name, "url": url, "state": "found"}
    response.close()
    return {"site": name, "url": url, "state": "unknown", "detail": f"HTTP {status}"}


@register
class UsernameModule(Module):
    name = "username"
    help = "Check a username on ~30 public sites (profile existence)."
    category = "identity"
    target_arg = {"metavar": "USERNAME", "help": "Username(s) to search", "nargs": "+"}
    defaults = {"sites": [], "sites_file": None, "threads": 10, "timeout": 8.0}
    epilog = ("Results can include false positives/negatives because sites change. "
              "Add your own sites with --sites-file (JSON). Every site receives a request.")

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("-s", "--sites", dest="sites", type=csv_list, metavar="github,gitlab",
                            help="only check these sites (case-insensitive names)")
        parser.add_argument("--sites-file", dest="sites_file", metavar="FILE",
                            help="JSON file with custom sites {name: {url, absent_text}}")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        username = target.strip().lstrip("@")
        if not _USERNAME_RE.match(username):
            raise ModuleError("Usernames may only contain letters, digits, '.', '_' and '-' (max 64)")
        sites = load_sites(opts.get("sites_file"))
        wanted = {s.lower() for s in opts.get("sites") or []}
        if wanted:
            sites = {n: s for n, s in sites.items() if n.lower() in wanted}
            if not sites:
                raise ModuleError("None of the requested sites are known")
        session = http_session(opts)
        timeout = float(opts["timeout"])
        with ThreadPoolExecutor(max_workers=max(1, int(opts["threads"]))) as pool:
            checks = list(pool.map(lambda item: check_site(session, item[0], item[1], username, timeout), sites.items()))
        found = [{"site": c["site"], "url": c["url"]} for c in checks if c["state"] == "found"]
        unknown = [{"site": c["site"], "detail": c.get("detail", "")} for c in checks if c["state"] == "unknown"]
        result.data.update({
            "username": username,
            "checked": len(checks),
            "found_count": len(found),
            "found": found,
            "not_found": sum(1 for c in checks if c["state"] == "not_found"),
            "inconclusive": unknown,
        })
