"""The TOML config: which server, which tokens, which calls must be refused."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

KINDS = ("audience", "scope", "cross_user", "token")
_TOP = {"url", "audience", "roles", "tokens", "check", "tool"}
_CHECK = {"kind", "tool", "args", "allowed", "denied", "marker"}
_TOKEN_CHECK = {"kind", "tool", "args", "allowed", "expired", "marker"}
_TOOL = {"name", "allow", "args", "marker"}
_UNTESTED_TOOL = {"name", "allow", "untested"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Check:
    kind: str
    tool: str
    allowed: str  # name of the token whose call must work
    denied: str  # name of the token whose call must be refused; a token check may have none
    marker: str  # text only a successful call returns
    args: dict[str, Any] = field(default_factory=dict)
    line: int = 1  # where its [[check]] is in the config file


@dataclass(frozen=True)
class Tool:
    """One line of the access policy: which roles may call this tool."""

    name: str
    allow: tuple[str, ...]
    marker: str | None  # None when the tool is listed but not called
    args: dict[str, Any] = field(default_factory=dict)
    line: int = 1


@dataclass(frozen=True)
class Config:
    url: str
    audience: str | None
    tokens: dict[str, str] = field(repr=False)
    checks: tuple[Check, ...] = ()
    roles: tuple[str, ...] = ()  # token names the policy decides about
    tools: tuple[Tool, ...] = ()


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
    entries, policy = _tables(doc, "check"), _tables(doc, "tool")
    if not entries and not policy:
        raise ConfigError("at least one [[check]] or [[tool]] is required")
    checks = tuple(
        _check(entry, f"check {i}", tokens, line)
        for i, (entry, line) in enumerate(_with_lines(source, "check", entries), 1)
    )
    roles = _names(doc, "roles", "config", tokens) if policy or "roles" in doc else ()
    if len({tokens[role] for role in roles}) != len(roles):
        raise ConfigError("roles must not repeat a token")
    if bool(roles) != bool(policy):
        raise ConfigError("an access policy needs both roles and [[tool]] entries")
    tools = tuple(
        _tool(entry, f"tool {i}", roles, line)
        for i, (entry, line) in enumerate(_with_lines(source, "tool", policy), 1)
    )
    if len({tool.name for tool in tools}) != len(tools):
        raise ConfigError("each tool may have only one [[tool]] entry")
    audience = _text(doc, "audience", "config") if "audience" in doc else None
    if audience is None and any(c.kind == "audience" for c in checks):
        raise ConfigError(
            "an audience check needs a top-level audience: the aud this server expects"
        )
    return Config(url, audience, tokens, checks, roles, tools)


def _tables(doc: dict[str, Any], key: str) -> list[Any]:
    value = doc.get(key, [])
    if not isinstance(value, list):
        raise ConfigError(f"write each {key} as [[{key}]]")
    return value


def _with_lines(source: str, key: str, entries: list[Any]) -> list[tuple[Any, int]]:
    """Each entry with the line its [[key]] header is on."""
    header = rf"[ \t]*\[\[[ \t]*{key}[ \t]*\]\]"
    lines = [n for n, text in enumerate(source.split("\n"), 1) if re.match(header, text)]
    if len(lines) != len(entries):  # written another way, such as an inline array
        lines = [1] * len(entries)
    return list(zip(entries, lines, strict=True))


def _check(entry: Any, where: str, tokens: dict[str, str], line: int) -> Check:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    kind = _text(entry, "kind", where)
    if kind not in KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(KINDS)}")
    _only(entry, _TOKEN_CHECK if kind == "token" else _CHECK, where)
    tool, allowed = _text(entry, "tool", where), _text(entry, "allowed", where)
    if kind != "token":
        denied = _text(entry, "denied", where)
    else:
        denied = _text(entry, "expired", where) if "expired" in entry else ""
    if allowed not in tokens or (denied and denied not in tokens):
        # Do not echo the value given: someone may have pasted the token itself here.
        raise ConfigError(f"{where}: allowed, denied and expired must be names from [tokens]")
    if denied and tokens[allowed] == tokens[denied]:
        raise ConfigError(f"{where}: both names stand for the same token")
    args, marker = _args_and_marker(entry, tool, where)
    return Check(kind, tool, allowed, denied, marker, args, line)


def _tool(entry: Any, where: str, roles: tuple[str, ...], line: int) -> Tool:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    _only(entry, _UNTESTED_TOOL if "untested" in entry else _TOOL, where)
    name, allow = _text(entry, "name", where), _names(entry, "allow", where, roles)
    if "untested" in entry:
        _text(entry, "untested", where)  # the reason, for whoever reads the policy
        return Tool(name, allow, None, {}, line)
    if not allow:
        raise ConfigError(
            f"{where}: a call can only be tested if a role may make it. Otherwise give the "
            "reason in untested, without args and marker"
        )
    args, marker = _args_and_marker(entry, name, where)
    return Tool(name, allow, marker, args, line)


def _names(table: dict[str, Any], key: str, where: str, known: Collection[str]) -> tuple[str, ...]:
    value = table.get(key)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: {key} must be a list of names")
    if len(set(value)) != len(value) or not set(value) <= set(known):
        source = "roles" if key == "allow" else "[tokens]"
        raise ConfigError(f"{where}: {key} must hold different names from {source}")
    return tuple(value)


def _args_and_marker(entry: dict[str, Any], tool: str, where: str) -> tuple[dict[str, Any], str]:
    args, marker = entry.get("args", {}), _text(entry, "marker", where)
    if not isinstance(args, dict):
        raise ConfigError(f"{where}: args must be a table")
    # A refusal often repeats the arguments, which would read as a successful call.
    try:
        sent = json.dumps(args, ensure_ascii=False, default=str)
    except RecursionError:
        raise ConfigError(f"{where}: args are nested too deeply") from None
    if json.dumps(marker, ensure_ascii=False)[1:-1] in sent:
        raise ConfigError(f"{where}: marker must not appear in args")
    if marker in tool:
        raise ConfigError(f"{where}: marker must not appear in the tool name")
    return args, marker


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
