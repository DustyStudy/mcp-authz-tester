"""The TOML config: which server, which tokens, which calls must be refused."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

KINDS = ("audience", "scope", "cross_user")
_TOP = {"url", "audience", "tokens", "check"}
_CHECK = {"kind", "tool", "args", "allowed", "denied", "marker"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Check:
    kind: str
    tool: str
    allowed: str  # name of the token whose call must work
    denied: str  # name of the token whose call must be refused
    marker: str  # text only a successful call returns
    args: dict[str, Any] = field(default_factory=dict)
    line: int = 1  # where its [[check]] is in the config file


@dataclass(frozen=True)
class Config:
    url: str
    audience: str | None
    tokens: dict[str, str] = field(repr=False)
    checks: tuple[Check, ...] = ()


def load(path: Path) -> Config:
    try:
        source = path.read_text(encoding="utf-8")
        doc = tomllib.loads(source)
    except (OSError, ValueError, RecursionError) as e:  # bad UTF-8 and bad TOML are ValueErrors
        raise ConfigError(f"cannot read {path}: {e}") from None
    _only(doc, _TOP, "config")
    url = _text(doc, "url", "config")
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = urlsplit("")
    # A user name in the URL would replace the token with basic authentication.
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        raise ConfigError("url must be an http or https URL without a user name")
    names = doc.get("tokens")
    if not isinstance(names, dict) or not names:
        raise ConfigError("[tokens] must map each token name to an environment variable")
    tokens = {name: _token(name, variable) for name, variable in names.items()}
    entries = doc.get("check")
    if not isinstance(entries, list) or not entries:
        raise ConfigError("at least one [[check]] is required")
    headers = r"[ \t]*\[\[[ \t]*check[ \t]*\]\]"
    lines = [n for n, text in enumerate(source.split("\n"), 1) if re.match(headers, text)]
    if len(lines) != len(entries):  # written another way, such as an inline array
        lines = [1] * len(entries)
    checks = tuple(
        _check(entry, i, tokens, line)
        for i, (entry, line) in enumerate(zip(entries, lines, strict=True), 1)
    )
    audience = _text(doc, "audience", "config") if "audience" in doc else None
    if audience is None and any(c.kind == "audience" for c in checks):
        raise ConfigError(
            "an audience check needs a top-level audience: the aud this server expects"
        )
    return Config(url, audience, tokens, checks)


def _check(entry: Any, number: int, tokens: dict[str, str], line: int) -> Check:
    where = f"check {number}"
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    _only(entry, _CHECK, where)
    args = entry.get("args", {})
    if not isinstance(args, dict):
        raise ConfigError(f"{where}: args must be a table")
    texts = {k: _text(entry, k, where) for k in sorted(_CHECK - {"args"})}
    check = Check(args=args, line=line, **texts)
    if check.kind not in KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(KINDS)}")
    for name in (check.allowed, check.denied):
        if name not in tokens:
            raise ConfigError(f"{where}: allowed and denied must be names from [tokens]")
    if tokens[check.allowed] == tokens[check.denied]:
        raise ConfigError(f"{where}: allowed and denied are the same token")
    # A refusal often repeats the arguments, which would read as a successful call.
    try:
        sent = json.dumps(args, ensure_ascii=False, default=str)
    except RecursionError:
        raise ConfigError(f"{where}: args are nested too deeply") from None
    if json.dumps(check.marker, ensure_ascii=False)[1:-1] in sent:
        raise ConfigError(f"{where}: marker must not appear in args")
    if check.marker in check.tool:
        raise ConfigError(f"{where}: marker must not appear in the tool name")
    return check


def _only(table: dict[str, Any], known: set[str], where: str) -> None:
    if unknown := sorted(set(table) - known):
        raise ConfigError(f"{where}: unknown key {', '.join(map(repr, unknown))}")


def _text(table: dict[str, Any], key: str, where: str) -> str:
    value = table.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: {key} must be a non-empty string")
    if not value.isprintable():  # a line break could forge log lines or CI commands
        raise ConfigError(f"{where}: {key} must not hold line breaks or control characters")
    return value


def _token(name: str, variable: Any) -> str:
    if not isinstance(variable, str) or not variable:
        raise ConfigError(f"token {name!r}: give the name of an environment variable")
    value = os.environ.get(variable, "").strip()
    if not value:
        # Do not echo the value given: someone may have pasted the token itself here.
        raise ConfigError(f"token {name!r}: its environment variable is not set")
    return value
