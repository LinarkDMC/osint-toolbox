"""Human-readable rendering of results for the terminal and ``txt`` export."""
from __future__ import annotations

import os
import re
import sys
from typing import Any, List, Optional, Sequence, Tuple

from .core import Result

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
CYAN = "\033[36m"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_INLINE_LIMIT = 100

Line = Tuple[str, Optional[str], str]  # (prefix, key, text)


def supports_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def sanitize(text: str) -> str:
    """Remove control characters so untrusted data cannot drive the terminal."""
    return _CONTROL.sub(" ", text)


def scalar_text(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return sanitize(str(value))


def _is_scalar(value: Any) -> bool:
    return not isinstance(value, (dict, list, tuple))


def _lines(value: Any, indent: int) -> List[Line]:
    pad = "  " * indent
    out: List[Line] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key = sanitize(str(key))
            if _is_scalar(item):
                out.append((pad, key, scalar_text(item)))
            elif not item:
                out.append((pad, key, "-"))
            elif isinstance(item, (list, tuple)) and all(_is_scalar(i) for i in item):
                joined = ", ".join(scalar_text(i) for i in item)
                if len(joined) <= _INLINE_LIMIT:
                    out.append((pad, key, joined))
                else:
                    out.append((pad, key, ""))
                    out.extend(_lines(item, indent + 1))
            else:
                out.append((pad, key, ""))
                out.extend(_lines(item, indent + 1))
    elif isinstance(value, (list, tuple)):
        for item in value:
            if _is_scalar(item):
                out.append((pad + "- ", None, scalar_text(item)))
                continue
            sub = _lines(item, indent + 1)
            if not sub:
                out.append((pad + "- ", None, "-"))
                continue
            first = sub[0]
            sub[0] = (pad + "- " + first[0][len(pad) + 2:], first[1], first[2])
            out.extend(sub)
    else:
        out.append((pad, None, scalar_text(value)))
    return out


def format_tree(value: Any, indent: int = 0, color: bool = False) -> str:
    """Render nested dict/list data as an indented tree."""
    rendered = []
    for prefix, key, text in _lines(value, indent):
        if key is None:
            rendered.append(f"{prefix}{text}")
            continue
        label = f"{BLUE}{key}{RESET}" if color else key
        rendered.append(f"{prefix}{label}:" + (f" {text}" if text else ""))
    return "\n".join(rendered)


def render_result(result: Result, color: bool = False) -> str:
    title = f"[{result.module}] {sanitize(result.target)}"
    timing = f"({result.duration:.2f}s)"
    if color:
        title = f"{BOLD}{CYAN}{title}{RESET}"
        timing = f"{DIM}{timing}{RESET}"
    parts = [f"{title}  {timing}"]
    body = format_tree(result.data, indent=1, color=color)
    if body:
        parts.append(body)
    for error in result.errors:
        message = f"  ! {sanitize(error)}"
        parts.append(f"{RED}{message}{RESET}" if color else message)
    return "\n".join(parts)


def render_results(results: Sequence[Result], color: bool = False) -> str:
    return "\n\n".join(render_result(r, color) for r in results)
