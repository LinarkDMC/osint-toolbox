"""Common export system shared by every module.

All modules return :class:`osintbox.core.Result` objects, so a single set of
exporters (JSON, JSON Lines, CSV, Markdown, HTML and plain text) serves them all.
"""
from __future__ import annotations

import csv
import html
import io
import json
import sys
from pathlib import Path
from typing import Any, Iterator, List, Sequence, Tuple

from . import __version__
from .core import ExportError, Result, utc_now_iso
from .output import render_results, scalar_text

FORMATS = ("json", "jsonl", "csv", "md", "html", "txt")
_EXTENSIONS = {
    ".json": "json",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".csv": "csv",
    ".md": "md",
    ".markdown": "md",
    ".html": "html",
    ".htm": "html",
    ".txt": "txt",
}


def infer_format(path: str, explicit: str = None) -> str:
    """Pick the export format from ``explicit`` or the file extension."""
    if explicit:
        return explicit
    return _EXTENSIONS.get(Path(path).suffix.lower(), "json")


def flatten(value: Any, prefix: str = "") -> Iterator[Tuple[str, Any]]:
    """Yield ``(dotted.path[index], scalar)`` pairs for nested data."""
    if isinstance(value, dict):
        if not value and prefix:
            yield prefix, ""
        for key, item in value.items():
            yield from flatten(item, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, (list, tuple)):
        if not value and prefix:
            yield prefix, ""
        for index, item in enumerate(value):
            yield from flatten(item, f"{prefix}[{index}]")
    else:
        yield prefix, value


def _envelope(results: Sequence[Result]) -> dict:
    return {
        "tool": "osintbox",
        "version": __version__,
        "generated_at": utc_now_iso(),
        "results": [r.to_dict() for r in results],
    }


# ------------------------------------------------------------------- JSON
def to_json(results: Sequence[Result]) -> str:
    return json.dumps(_envelope(results), indent=2, ensure_ascii=False, default=str) + "\n"


def to_jsonl(results: Sequence[Result]) -> str:
    return "".join(
        json.dumps(r.to_dict(), ensure_ascii=False, default=str) + "\n" for r in results
    )


# -------------------------------------------------------------------- CSV
def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in string cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def to_csv(results: Sequence[Result]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["module", "target", "key", "value"])
    for result in results:
        for key, value in flatten(result.data):
            writer.writerow([result.module, _csv_safe(result.target), key, _csv_safe(value)])
        for error in result.errors:
            writer.writerow([result.module, _csv_safe(result.target), "_error", _csv_safe(error)])
    return buffer.getvalue()


# --------------------------------------------------------------- Markdown
def _md_code(value: Any) -> str:
    text = scalar_text(value).replace("`", "'")
    return f"`{text}`" if text else "-"


def _md_lines(value: Any, level: int = 0) -> List[str]:
    pad = "  " * level
    out: List[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            label = f"**{scalar_text(key)}:**"
            if not isinstance(item, (dict, list, tuple)):
                out.append(f"{pad}- {label} {_md_code(item)}")
            elif not item:
                out.append(f"{pad}- {label} -")
            elif isinstance(item, (list, tuple)) and all(
                not isinstance(i, (dict, list, tuple)) for i in item
            ) and len(item) <= 8:
                out.append(f"{pad}- {label} " + ", ".join(_md_code(i) for i in item))
            else:
                out.append(f"{pad}- {label}")
                out.extend(_md_lines(item, level + 1))
    elif isinstance(value, (list, tuple)):
        for item in value:
            if not isinstance(item, (dict, list, tuple)):
                out.append(f"{pad}- {_md_code(item)}")
            else:
                out.append(f"{pad}-")
                out.extend(_md_lines(item, level + 1))
    return out


def to_markdown(results: Sequence[Result]) -> str:
    lines = [
        "# OSINT Toolbox report",
        "",
        f"_Generated {utc_now_iso()} by osintbox {__version__}_",
        "",
    ]
    for result in results:
        status = "ok" if result.ok else "errors"
        lines.append(f"## {result.module}: {scalar_text(result.target)}")
        lines.append("")
        lines.append(f"Status: **{status}** | duration: {result.duration:.2f}s | started: {result.started_at}")
        lines.append("")
        lines.extend(_md_lines(result.data))
        if result.errors:
            lines.append("")
            lines.append("**Errors**")
            lines.append("")
            lines.extend(f"- {scalar_text(e)}" for e in result.errors)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------------- HTML
_HTML_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1d2330;--muted:#667085;--card:#f6f7f9;--line:#d8dce3;--accent:#1565c0;--bad:#c62828}
@media (prefers-color-scheme:dark){:root{--bg:#10141c;--fg:#e4e8ef;--muted:#98a2b3;--card:#171c26;--line:#2a3140;--accent:#64b5f6;--bad:#ef9a9a}}
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0 auto;max-width:960px;padding:24px 16px}
h1{margin:0 0 4px}.meta{color:var(--muted);margin-bottom:20px}
table{border-collapse:collapse;width:100%;margin-bottom:24px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:12px 0;padding:8px 14px}
summary{cursor:pointer;font-weight:600}ul{margin:2px 0;padding-left:20px}li{margin:1px 0;overflow-wrap:anywhere}
.k{color:var(--accent);font-weight:600}.empty,.dim{color:var(--muted)}.err{color:var(--bad)}.bad{color:var(--bad)}
"""


def _html_tree(value: Any) -> str:
    esc = html.escape
    if isinstance(value, dict):
        if not value:
            return '<span class="empty">-</span>'
        items = "".join(
            f'<li><span class="k">{esc(scalar_text(k))}</span>: {_html_tree(v)}</li>'
            for k, v in value.items()
        )
        return f"<ul>{items}</ul>"
    if isinstance(value, (list, tuple)):
        if not value:
            return '<span class="empty">-</span>'
        if all(not isinstance(i, (dict, list, tuple)) for i in value) and len(value) <= 6:
            return esc(", ".join(scalar_text(i) for i in value))
        return "<ul>" + "".join(f"<li>{_html_tree(i)}</li>" for i in value) + "</ul>"
    return esc(scalar_text(value))


def to_html(results: Sequence[Result]) -> str:
    esc = html.escape
    rows = []
    sections = []
    for index, result in enumerate(results, 1):
        status = "ok" if result.ok else '<span class="bad">errors</span>'
        rows.append(
            f"<tr><td>{index}</td><td>{esc(result.module)}</td>"
            f"<td>{esc(scalar_text(result.target))}</td><td>{status}</td>"
            f"<td>{result.duration:.2f}s</td></tr>"
        )
        errors = "".join(f'<li class="err">{esc(scalar_text(e))}</li>' for e in result.errors)
        err_block = f"<ul>{errors}</ul>" if errors else ""
        sections.append(
            f"<details open><summary>{esc(result.module)} &mdash; {esc(scalar_text(result.target))}</summary>"
            f"{_html_tree(result.data)}{err_block}</details>"
        )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>OSINT Toolbox report</title>"
        f"<style>{_HTML_CSS}</style></head><body>"
        "<h1>OSINT Toolbox report</h1>"
        f"<div class=\"meta\">Generated {esc(utc_now_iso())} by osintbox {esc(__version__)}</div>"
        "<table><thead><tr><th>#</th><th>Module</th><th>Target</th><th>Status</th><th>Time</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        f"{''.join(sections)}</body></html>\n"
    )


def to_text(results: Sequence[Result]) -> str:
    return render_results(results, color=False) + "\n"


_RENDERERS = {
    "json": to_json,
    "jsonl": to_jsonl,
    "csv": to_csv,
    "md": to_markdown,
    "html": to_html,
    "txt": to_text,
}


def render(results: Sequence[Result], fmt: str) -> str:
    """Render ``results`` in ``fmt`` and return the text."""
    try:
        renderer = _RENDERERS[fmt]
    except KeyError:
        raise ExportError(f"Unknown export format {fmt!r}. Choose from: {', '.join(FORMATS)}") from None
    return renderer(results)


def export_results(results: Sequence[Result], path: str, fmt: str = None) -> str:
    """Write ``results`` to ``path`` (``-`` means stdout). Returns the path."""
    chosen = infer_format(path, fmt)
    text = render(results, chosen)
    if path == "-":
        sys.stdout.write(text)
        return "-"
    target = Path(path).expanduser()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    except OSError as exc:
        raise ExportError(f"Cannot write {target}: {exc}") from exc
    return str(target)
