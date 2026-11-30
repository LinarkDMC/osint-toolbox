"""Core primitives: result objects, the module base class and the registry."""
from __future__ import annotations

import argparse
import datetime as _dt
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

log = logging.getLogger("osintbox")


class OsintError(Exception):
    """Base class for all expected (user-facing) errors."""


class ModuleError(OsintError):
    """A module could not complete (bad target, network failure, ...)."""


class ConfigError(OsintError):
    """The configuration is invalid."""


class ExportError(OsintError):
    """Exporting results failed."""


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string (second precision)."""
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


@dataclass
class Result:
    """The outcome of running one module against one target.

    Every module produces a ``Result``. The export system and the terminal
    renderer only ever deal with this structure, which is what keeps the
    output of all modules uniform.
    """

    module: str
    target: str
    data: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    started_at: str = field(default_factory=utc_now_iso)
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "started_at": self.started_at,
            "duration_seconds": round(self.duration, 3),
            "ok": self.ok,
            "errors": list(self.errors),
            "data": self.data,
        }


class Module:
    """Base class for every OSINT module.

    Subclasses set the class attributes below, implement :meth:`run` and are
    registered with the :func:`register` decorator. See the README section
    "Writing a module" for a complete example.
    """

    #: Command name, also the configuration section name.
    name: str = ""
    #: One-line description shown in ``--help`` and ``osintbox modules``.
    help: str = ""
    #: Free-form grouping used by ``osintbox modules``.
    category: str = "misc"
    #: Whether ``osintbox scan DOMAIN`` runs this module.
    in_domain_scan: bool = False
    #: Positional argument definition (``None`` = module defines its own).
    target_arg: Optional[Dict[str, Any]] = {
        "metavar": "TARGET",
        "help": "Target to analyse (several allowed)",
        "nargs": "+",
    }
    #: Default settings of the module (also the valid configuration keys).
    defaults: Dict[str, Any] = {}
    #: Extra text appended to ``--help``.
    epilog: Optional[str] = None

    def all_defaults(self) -> Dict[str, Any]:
        merged: Dict[str, Any] = {"enabled": True}
        merged.update(self.defaults)
        return merged

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        """Declare module-specific command-line options.

        Options meant to override a configuration value must use
        ``default=None`` and a ``dest`` equal to the configuration key.
        """

    def run(self, target: str, opts: Dict[str, Any], result: Result) -> None:
        """Do the work. Fill ``result.data``; raise ``ModuleError`` if fatal.

        Non-fatal problems should be appended to ``result.errors``.
        """
        raise NotImplementedError

    def execute(self, target: str, settings: Dict[str, Any]) -> Result:
        """Run the module and always return a :class:`Result`."""
        result = Result(module=self.name, target=str(target))
        started = time.monotonic()
        try:
            if not settings.get("enabled", True):
                raise ModuleError(
                    f"Module '{self.name}' is disabled "
                    f"(enable it with: osintbox config enable {self.name})"
                )
            self.run(target, settings, result)
        except ModuleError as exc:
            result.errors.append(str(exc))
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # pragma: no cover - safety net
            log.debug("Unexpected error in module %s", self.name, exc_info=True)
            result.errors.append(f"Unexpected error: {type(exc).__name__}: {exc}")
        result.duration = time.monotonic() - started
        return result


_REGISTRY: Dict[str, Module] = {}


def register(cls):
    """Class decorator that instantiates and registers a module."""
    instance = cls()
    if not instance.name:
        raise ValueError(f"{cls.__name__} has no name")
    _REGISTRY[instance.name] = instance
    return cls


def get_modules() -> Dict[str, Module]:
    """Return all registered modules, sorted by name."""
    from . import modules  # noqa: F401  (importing registers the modules)

    return dict(sorted(_REGISTRY.items()))
