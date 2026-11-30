"""GitHub module: public profile intelligence, organisations, repos and commit identities."""
from __future__ import annotations

import argparse
import os
import re
from collections import Counter
from typing import Any, Dict, List, Optional

import requests

from ..core import Module, ModuleError, Result, register
from ..utils import clean_text, http_session

API = "https://api.github.com"
_USER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def _api(session, path: str, token: Optional[str], timeout: float, params: Optional[Dict[str, Any]] = None,
         missing_ok: bool = False) -> Any:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = session.get(f"{API}{path}", headers=headers, params=params, timeout=timeout)
    except requests.RequestException as exc:
        raise ModuleError(f"GitHub request failed: {type(exc).__name__}") from exc
    if response.status_code == 404:
        if missing_ok:
            return None
        raise ModuleError("GitHub user not found")
    if response.status_code in (403, 429):
        raise ModuleError("GitHub API rate limit reached; set a token (config: github.token or env GITHUB_TOKEN)")
    if response.status_code == 401:
        raise ModuleError("GitHub rejected the token (HTTP 401)")
    if response.status_code >= 400:
        raise ModuleError(f"GitHub API returned HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError:
        raise ModuleError("GitHub returned invalid JSON") from None


@register
class GithubModule(Module):
    name = "github"
    help = "Public GitHub profile intelligence: profile, orgs, repos, languages, commit e-mails."
    category = "identity"
    target_arg = {"metavar": "USERNAME", "help": "GitHub username(s)", "nargs": "+"}
    defaults = {"token": None, "repos": 100}
    epilog = "Without a token the API allows 60 requests/hour. Token: config github.token or env GITHUB_TOKEN."

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--token", dest="token", metavar="TOKEN",
                            help="GitHub token (prefer the config file or GITHUB_TOKEN env var)")
        parser.add_argument("--repos", dest="repos", type=int, metavar="N",
                            help="number of recent repositories to inspect (max 100)")

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        user = target.strip().lstrip("@")
        if not _USER_RE.match(user):
            raise ModuleError("Invalid GitHub username")
        session = http_session(opts)
        timeout = float(opts["timeout"])
        token = opts.get("token") or os.environ.get("GITHUB_TOKEN")

        profile = _api(session, f"/users/{user}", token, timeout)
        result.data["profile"] = {
            k: clean_text(v) if isinstance(v, str) else v
            for k, v in {
                "login": profile.get("login"), "id": profile.get("id"), "type": profile.get("type"),
                "name": profile.get("name"), "company": profile.get("company"), "blog": profile.get("blog"),
                "location": profile.get("location"), "email": profile.get("email"), "bio": profile.get("bio"),
                "twitter": profile.get("twitter_username"), "created_at": profile.get("created_at"),
                "updated_at": profile.get("updated_at"), "followers": profile.get("followers"),
                "following": profile.get("following"), "public_repos": profile.get("public_repos"),
                "public_gists": profile.get("public_gists"), "url": profile.get("html_url"),
            }.items() if v not in (None, "")
        }

        for key, path in (("organizations", f"/users/{user}/orgs"),):
            try:
                orgs = _api(session, path, token, timeout, missing_ok=True) or []
                result.data[key] = [o.get("login") for o in orgs]
            except ModuleError as exc:
                result.errors.append(f"{key}: {exc}")

        try:
            repos = _api(session, f"/users/{user}/repos", token, timeout,
                         params={"per_page": min(max(int(opts["repos"]), 1), 100), "sort": "pushed"}) or []
            languages = Counter(r.get("language") for r in repos if r.get("language"))
            top = sorted(repos, key=lambda r: r.get("stargazers_count", 0), reverse=True)[:10]
            result.data["repositories"] = {
                "inspected": len(repos),
                "forks": sum(1 for r in repos if r.get("fork")),
                "languages": dict(languages.most_common(10)),
                "top_by_stars": [
                    {"name": r.get("name"), "stars": r.get("stargazers_count"), "language": r.get("language"),
                     "fork": r.get("fork"), "pushed_at": r.get("pushed_at"),
                     "description": clean_text(r.get("description") or "")[:120] or None}
                    for r in top
                ],
            }
        except ModuleError as exc:
            result.errors.append(f"repositories: {exc}")

        try:
            keys = _api(session, f"/users/{user}/keys", token, timeout, missing_ok=True) or []
            result.data["ssh_keys"] = {"count": len(keys), "types": sorted({k.get("key", "").split(" ")[0] for k in keys})}
        except ModuleError as exc:
            result.errors.append(f"ssh_keys: {exc}")

        try:
            events = _api(session, f"/users/{user}/events/public", token, timeout, params={"per_page": 100}) or []
            identities: Dict[str, Dict[str, Any]] = {}
            for event in events:
                if event.get("type") != "PushEvent":
                    continue
                for commit in (event.get("payload") or {}).get("commits", []):
                    author = commit.get("author") or {}
                    email = (author.get("email") or "").lower()
                    if email:
                        identities.setdefault(email, {
                            "email": email,
                            "name": clean_text(author.get("name") or ""),
                            "github_noreply": email.endswith("@users.noreply.github.com"),
                        })
            result.data["recent_activity"] = {
                "public_events_analysed": len(events),
                "commit_identities": sorted(identities.values(), key=lambda i: i["email"]),
            }
        except ModuleError as exc:
            result.errors.append(f"events: {exc}")
