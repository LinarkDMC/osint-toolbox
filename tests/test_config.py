import json
import os
import tempfile
from pathlib import Path

import pytest

from osintbox.cli import build_defaults
from osintbox.config import Config, coerce
from osintbox.core import ConfigError, get_modules


def make_config(tmp: Path) -> Config:
    return Config.load(build_defaults(get_modules()), tmp / "config.json")


def test_coerce_types():
    assert coerce("true", False) is True
    assert coerce("off", True) is False
    assert coerce("5", 1) == 5
    assert coerce("2.5", 1.0) == 2.5
    assert coerce("a, b ,c", []) == ["a", "b", "c"]
    assert coerce('["x", "y"]', []) == ["x", "y"]
    assert coerce("null", None) is None
    assert coerce("hello", None) == "hello"
    with pytest.raises(ConfigError):
        coerce("maybe", True)
    with pytest.raises(ConfigError):
        coerce("abc", 1)


def test_set_get_unset_roundtrip(tmp_path):
    cfg = make_config(tmp_path)
    assert cfg.get("dns.dnssec") is True
    cfg.set("dns.dnssec", "false")
    cfg.set("dns.record_types", "A,MX")
    cfg.save()
    reloaded = make_config(tmp_path)
    assert reloaded.get("dns.dnssec") is False
    assert reloaded.get("dns.record_types") == ["A", "MX"]
    reloaded.unset("dns.dnssec")
    assert reloaded.get("dns.dnssec") is True


def test_unknown_keys_are_rejected(tmp_path):
    cfg = make_config(tmp_path)
    with pytest.raises(ConfigError):
        cfg.set("dns.nope", "1")
    with pytest.raises(ConfigError):
        cfg.set("nosuchmodule.x", "1")
    with pytest.raises(ConfigError):
        cfg.set("dns", "1")


def test_priority_cli_over_env_over_file(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.set("whois.server", "file.example.net")
    assert cfg.module_settings("whois")["server"] == "file.example.net"
    monkeypatch.setenv("OSINTBOX_WHOIS_SERVER", "env.example.net")
    assert cfg.module_settings("whois")["server"] == "env.example.net"
    assert cfg.module_settings("whois", {"server": "cli.example.net"})["server"] == "cli.example.net"
    assert cfg.module_settings("whois", {"server": None})["server"] == "env.example.net"


def test_secrets_are_masked(tmp_path):
    cfg = make_config(tmp_path)
    cfg.set("github.token", "ghp_secret")
    assert cfg.dump("github")["github"]["token"] == "********"


def test_invalid_file_raises(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{not json")
    with pytest.raises(ConfigError):
        Config.load(build_defaults(get_modules()), path)
