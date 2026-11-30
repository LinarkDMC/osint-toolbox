"""Configuration handling.

Settings are resolved in this order (highest priority first):

1. command-line options
2. environment variables ``OSINTBOX_<SECTION>_<KEY>``
3. the JSON configuration file
4. built-in defaults

The configuration file stores *overrides* only; ``osintbox config init``
writes a complete file for easy editing.
"""
from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

from . import DEFAULT_USER_AGENT
from .core import ConfigError

log = logging.getLogger("osintbox")

GLOBAL_DEFAULTS: Dict[str, Any] = {
    "timeout": 10.0,
    "user_agent": DEFAULT_USER_AGENT,
    "proxy": None,
    "threads": 20,
    "verify_tls": True,
    "color": True,
}

_TRUE = {"1", "true", "yes", "on", "y"}
_FALSE = {"0", "false", "no", "off", "n"}
_SECRET_HINTS = ("token", "key", "secret", "password")


def default_config_path() -> Path:
    """Location of the configuration file (``OSINTBOX_CONFIG`` overrides it)."""
    env = os.environ.get("OSINTBOX_CONFIG")
    if env:
        return Path(env).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "osintbox" / "config.json"


def coerce(raw: str, current: Any) -> Any:
    """Convert a string to the type of ``current`` (the default value)."""
    text = raw.strip()
    if isinstance(current, bool):
        low = text.lower()
        if low in _TRUE:
            return True
        if low in _FALSE:
            return False
        raise ConfigError(f"Expected a boolean (true/false), got {raw!r}")
    if isinstance(current, int):
        try:
            return int(text)
        except ValueError:
            raise ConfigError(f"Expected an integer, got {raw!r}") from None
    if isinstance(current, float):
        try:
            return float(text)
        except ValueError:
            raise ConfigError(f"Expected a number, got {raw!r}") from None
    if isinstance(current, list):
        if text.startswith("["):
            try:
                value = json.loads(text)
            except ValueError:
                raise ConfigError(f"Invalid JSON list: {raw!r}") from None
            if not isinstance(value, list):
                raise ConfigError(f"Expected a list, got {raw!r}")
            return value
        return [part.strip() for part in text.split(",") if part.strip()]
    if current is None and text.lower() in ("", "null", "none"):
        return None
    return text


def mask_secrets(section: Dict[str, Any]) -> Dict[str, Any]:
    masked = {}
    for key, value in section.items():
        if value and any(hint in key.lower() for hint in _SECRET_HINTS):
            masked[key] = "********"
        else:
            masked[key] = value
    return masked


class Config:
    """Layered configuration for the global section and every module."""

    def __init__(
        self,
        path: Path,
        defaults: Dict[str, Dict[str, Any]],
        overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        self.path = Path(path)
        self.defaults = defaults
        self.overrides: Dict[str, Dict[str, Any]] = overrides or {}

    # ------------------------------------------------------------------ I/O
    @classmethod
    def load(cls, defaults, path=None) -> "Config":
        cfg_path = Path(path).expanduser() if path else default_config_path()
        overrides: Dict[str, Dict[str, Any]] = {}
        if cfg_path.exists():
            try:
                raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Cannot read config file {cfg_path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise ConfigError(f"Config file {cfg_path} must contain a JSON object")
            overrides = {k: v for k, v in raw.items() if isinstance(v, dict)}
        return cls(cfg_path, defaults, overrides)

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(
                json.dumps(self.overrides, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            try:
                os.chmod(tmp, 0o600)  # the file may hold API tokens
            except OSError:
                pass
            os.replace(tmp, self.path)
        except OSError as exc:
            raise ConfigError(f"Cannot write config file {self.path}: {exc}") from exc

    # -------------------------------------------------------------- reading
    def sections(self):
        return list(self.defaults)

    def section(self, name: str) -> Dict[str, Any]:
        """Effective settings of one section (defaults < file < environment)."""
        if name not in self.defaults:
            raise ConfigError(self._unknown_section(name))
        merged = copy.deepcopy(self.defaults[name])
        for key, value in self.overrides.get(name, {}).items():
            if key in merged:
                merged[key] = value
        for key, default in self.defaults[name].items():
            env_value = os.environ.get(f"OSINTBOX_{name}_{key}".upper())
            if env_value is not None:
                try:
                    merged[key] = coerce(env_value, default)
                except ConfigError as exc:
                    log.warning("Ignoring invalid environment override for %s.%s: %s", name, key, exc)
        return merged

    def module_settings(self, name: str, cli: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Global settings + module settings + non-``None`` CLI overrides."""
        settings = self.section("global")
        settings.update(self.section(name))
        for key, value in (cli or {}).items():
            if value is not None:
                settings[key] = value
        return settings

    def dump(self, section: Optional[str] = None, mask: bool = True) -> Dict[str, Any]:
        names = [section] if section else self.sections()
        out = {}
        for name in names:
            values = self.section(name)
            out[name] = mask_secrets(values) if mask else values
        return out

    def is_enabled(self, name: str) -> bool:
        return bool(self.section(name).get("enabled", True))

    # -------------------------------------------------------------- writing
    def _unknown_section(self, name: str) -> str:
        return f"Unknown section {name!r}. Available: {', '.join(sorted(self.defaults))}"

    def _split(self, dotted: str):
        section, _, key = dotted.partition(".")
        if not key:
            raise ConfigError("Use the form SECTION.KEY (for example: dns.timeout)")
        if section not in self.defaults:
            raise ConfigError(self._unknown_section(section))
        if key not in self.defaults[section]:
            valid = ", ".join(sorted(self.defaults[section]))
            raise ConfigError(f"Unknown key {key!r} in section {section!r}. Valid keys: {valid}")
        return section, key

    def get(self, dotted: str) -> Any:
        section, key = self._split(dotted)
        return self.section(section)[key]

    def set(self, dotted: str, raw: str) -> Any:
        section, key = self._split(dotted)
        value = coerce(raw, self.defaults[section][key])
        self.overrides.setdefault(section, {})[key] = value
        return value

    def unset(self, dotted: str) -> None:
        section, key = self._split(dotted)
        self.overrides.get(section, {}).pop(key, None)
        if not self.overrides.get(section):
            self.overrides.pop(section, None)

    def reset(self) -> None:
        self.overrides = {}

    def fill_with_defaults(self) -> None:
        self.overrides = copy.deepcopy(self.defaults)
