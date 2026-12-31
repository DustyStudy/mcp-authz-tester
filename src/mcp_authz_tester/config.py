"""The TOML config: which server, which tokens, which calls must be refused."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tomllib
from collections.abc import Collection
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

KINDS = ("audience", "scope", "cross_user", "token")
RULES = ("only_after", "blocked_after")
UNIQUE = "{unique}"  # in a check with an effect: replaced by a new ID for each call
_TOP = {
    "url",
    "audience",
    "session_header",
    "roles",
    "tokens",
    "claims",
    "check",
    "tool",
    "sequence",
}
_CHECK = {"kind", "tool", "args", "allowed", "denied", "marker"}
# An audience or token check is refused by HTTP status.
_REFUSAL_KINDS = ("scope", "cross_user")
_TOKEN_CHECK = {"kind", "tool", "args", "allowed", "expired", "marker"}
_EFFECT = {"token", "tool", "args", "marker", "wait"}
_TOOL = {"name", "allow", "args", "marker", "refusal", "effect"}
_UNTESTED_TOOL = {"name", "allow", "untested"}
_SEQUENCE = {"rule", "token", "steps", "tool", "args", "marker", "refusal", "bypass", "other_args"}
_STEP = {"tool", "args", "marker"}
# Headers the MCP client or the tester sets itself.
_RESERVED_HEADER = re.compile(
    r"(authorization|cookie|host|connection|accept|content-|mcp-|proxy-|transfer-|te$|trailer|upgrade"
    r"|origin|user-agent|last-event-id)",
    re.I,
)


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Effect:
    """How to see whether a call changed something, whatever its reply says."""

    read: Check  # its marker is text the tool returns only after the change; allowed is the reader
    wait: float = 2.0  # seconds from the call's reply until the change must show


@dataclass(frozen=True)
class Check:
    kind: str
    tool: str
    allowed: str  # name of the token whose call must work
    denied: str  # name of the token whose call must be refused; a token check may have none
    marker: str  # text only a successful call returns
    args: dict[str, Any] = field(default_factory=dict)
    line: int = 1  # where its [[check]] is in the config file
    refusal: str = ""  # text only an authorization error returns, if the config gives it
    steps: tuple[Check, ...] = ()  # calls that must work first, on the same connection
    effect: Effect | None = None


@dataclass(frozen=True)
class Tool:
    """One line of the access policy: which roles may call this tool."""

    name: str
    allow: tuple[str, ...]
    marker: str | None  # None when the tool is listed but not called
    args: dict[str, Any] = field(default_factory=dict)
    line: int = 1
    refusal: str = ""
    untested: str = ""  # why it is not called
    effect: Effect | None = None


@dataclass(frozen=True)
class Sequence:
    """A rule about call order: the tool works only after the steps, or is blocked after them."""

    rule: str
    check: Check  # with the steps
    bypass: bool = False  # also try a way around the rule
    other_args: dict[str, Any] | None = None  # the steps must not allow the call with these


@dataclass(frozen=True)
class Config:
    url: str
    audience: str | None
    tokens: dict[str, str] = field(repr=False)
    checks: tuple[Check, ...] = ()
    roles: tuple[str, ...] = ()  # token names the policy decides about
    tools: tuple[Tool, ...] = ()
    sha256: str = ""  # of the config file
    sequences: tuple[Sequence, ...] = ()
    session_header: str = ""  # gets a new random ID on every connection
    deployed: frozenset[str] | None = None  # every tool the build or gateway says it deployed
    deployed_sha256: str = ""  # of the file that lists them


def load(path: Path, expected_url: str | None = None) -> Config:
    try:
        content = path.read_bytes()
        source = content.decode("utf-8")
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
    # Before any token is read, or a changed config could still learn about them from the errors.
    if expected_url is not None and url != expected_url:
        raise ConfigError("url is not the expected one, so no token was sent")
    names = doc.get("tokens")
    if not isinstance(names, dict) or not names:
        raise ConfigError("[tokens] must map each token name to an environment variable")
    if not all(name.isprintable() for name in names):
        raise ConfigError("token names must not hold line breaks or control characters")
    tokens = {name: _token(name, variable) for name, variable in names.items()}
    if "claims" in doc:
        _identities(doc["claims"], tokens)
    entries, policy = _tables(doc, "check"), _tables(doc, "tool")
    ordered = _tables(doc, "sequence")
    if not entries and not policy and not ordered:
        raise ConfigError("at least one [[check]], [[tool]] or [[sequence]] is required")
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
        _tool(entry, f"tool {i}", roles, tokens, line)
        for i, (entry, line) in enumerate(_with_lines(source, "tool", policy), 1)
    )
    if len({tool.name for tool in tools}) != len(tools):
        raise ConfigError("each tool may have only one [[tool]] entry")
    audience = _text(doc, "audience", "config") if "audience" in doc else None
    if audience is None and any(c.kind == "audience" for c in checks):
        raise ConfigError(
            "an audience check needs a top-level audience: the aud this server expects"
        )
    sequences = tuple(
        _sequence(entry, f"sequence {i}", tokens, line)
        for i, (entry, line) in enumerate(_with_lines(source, "sequence", ordered), 1)
    )
    _separate(sequences, checks, tools, roles, tokens)
    header = _text(doc, "session_header", "config") if "session_header" in doc else ""
    if header and (not re.fullmatch(r"[A-Za-z0-9_-]+", header) or _RESERVED_HEADER.match(header)):
        raise ConfigError("session_header must be the name of a header that MCP does not use")
    digest = hashlib.sha256(content).hexdigest()
    return Config(url, audience, tokens, checks, roles, tools, digest, sequences, header)


def add_deployed(config: Config, path: Path) -> Config:
    """The config, with the names of the deployed tools from a file: one on each line."""
    if not config.tools:
        raise ConfigError("a list of deployed tools needs an access policy to compare it with")
    try:
        content = path.read_bytes()
        lines = content.decode("utf-8-sig").split("\n")  # PowerShell may write a BOM
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read the deployed tools: {e}") from None
    names = frozenset(name for line in lines if (name := line.strip(" \t\r")))
    if not names:
        raise ConfigError("the list of deployed tools is empty")
    if not all(name.isprintable() for name in names):
        raise ConfigError("the names of deployed tools must not hold control characters")
    if any(name[0] in "[]{}\"'" for name in names):
        raise ConfigError("the deployed tools must be plain names, one on each line, not JSON")
    return replace(config, deployed=names, deployed_sha256=hashlib.sha256(content).hexdigest())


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
    known = _TOKEN_CHECK if kind == "token" else _CHECK
    _only(entry, known | ({"refusal", "effect"} if kind in _REFUSAL_KINDS else set()), where)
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
    args, marker, refusal = _call(entry, tool, where)
    effect = _effect(entry, tool, where, tokens, (allowed,))
    return Check(kind, tool, allowed, denied, marker, args, line, refusal, effect=effect)


def _tool(
    entry: Any, where: str, roles: tuple[str, ...], tokens: dict[str, str], line: int
) -> Tool:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    _only(entry, _UNTESTED_TOOL if "untested" in entry else _TOOL, where)
    name, allow = _text(entry, "name", where), _names(entry, "allow", where, roles)
    if "untested" in entry:
        return Tool(name, allow, None, {}, line, untested=_text(entry, "untested", where))
    if not allow:
        raise ConfigError(
            f"{where}: a call can only be tested if a role may make it. Otherwise give the "
            "reason in untested, without args and marker"
        )
    args, marker, refusal = _call(entry, name, where)
    effect = _effect(entry, name, where, tokens, allow)
    if effect and len(allow) == len(roles):
        raise ConfigError(f"{where}: effect needs a role that must be refused")
    return Tool(name, allow, marker, args, line, refusal, effect=effect)


def _effect(
    entry: dict[str, Any], tool: str, where: str, tokens: dict[str, str], allowed: tuple[str, ...]
) -> Effect | None:
    if "effect" not in entry:
        return None
    effect, where = entry["effect"], f"{where}, effect"
    if not isinstance(effect, dict):
        raise ConfigError(f"{where} must be a table")
    _only(effect, _EFFECT, where)
    token, read = _text(effect, "token", where), _text(effect, "tool", where)
    if token not in tokens:  # not echoed: someone may have pasted the token itself here
        raise ConfigError(f"{where}: token must be a name from [tokens]")
    if read == tool:
        raise ConfigError(f"{where}: tool must be another tool, one that only reads")
    wait = effect.get("wait", 2.0)
    if type(wait) not in (int, float) or not 0 <= wait <= 60:
        raise ConfigError(f"{where}: wait must be a number of seconds from 0 to 60")
    if tokens[token] in [tokens[name] for name in allowed]:
        raise ConfigError(
            f"{where}: token must be of a user who may not make the call, or it would only show "
            "that users see their own changes"
        )
    # Without it, any other error of the denied call would look like the refusal.
    _text(entry, "refusal", where)
    args, marker, _ = _call(effect, read, where)
    if UNIQUE not in marker or UNIQUE not in json.dumps(entry.get("args", {}), default=str):
        raise ConfigError(
            f"{where}: put {UNIQUE} in the args of the call and in the marker of the effect"
        )
    return Effect(Check("effect", read, token, "", marker, args), float(wait))


def _sequence(entry: Any, where: str, tokens: dict[str, str], line: int) -> Sequence:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    _only(entry, _SEQUENCE, where)
    rule, token, tool = (_text(entry, key, where) for key in ("rule", "token", "tool"))
    if rule not in RULES:
        raise ConfigError(f"{where}: rule must be one of {', '.join(RULES)}")
    if token not in tokens:  # not echoed: someone may have pasted the token itself here
        raise ConfigError(f"{where}: token must be a name from [tokens]")
    bypass, steps = entry.get("bypass", False), []
    if not isinstance(bypass, bool):
        raise ConfigError(f"{where}: bypass must be true or false")
    if not isinstance(entry.get("steps"), list) or not entry["steps"]:
        raise ConfigError(f"{where}: steps must be a list of at least one call")
    for i, step in enumerate(entry["steps"], 1):
        place = f"{where}, step {i}"
        if not isinstance(step, dict):
            raise ConfigError(f"{place} must be a table")
        _only(step, _STEP, place)
        name = _text(step, "tool", place)
        args, marker, _ = _call(step, name, place)
        steps.append(Check("step", name, token, "", marker, args, line))
    if rule == "only_after" and tool in [step.tool for step in steps]:
        raise ConfigError(f"{where}: a tool that works only after itself could never be called")
    # The same call must work at another time, so only its text shows why it was refused.
    _text(entry, "refusal", where)
    args, marker, refusal = _call(entry, tool, where)
    check = Check("sequence", tool, token, "", marker, args, line, refusal, tuple(steps))
    if "other_args" not in entry:
        return Sequence(rule, check, bypass)
    if rule != "only_after":
        raise ConfigError(f"{where}: other_args works only with the rule only_after")
    other, _, _ = _call({**entry, "args": entry["other_args"]}, tool, f"{where}, other_args")
    if set(other) != set(args):  # a missing one could be why the call is refused
        raise ConfigError(f"{where}: other_args must repeat every argument in args")
    if other == args:
        raise ConfigError(f"{where}: other_args must differ from args")
    return Sequence(rule, check, bypass, other)


def _separate(
    sequences: tuple[Sequence, ...],
    checks: tuple[Check, ...],
    tools: tuple[Tool, ...],
    roles: tuple[str, ...],
    tokens: dict[str, str],
) -> None:
    """A server may keep history per user, so another test's calls could decide a rule's result."""
    others = {name for c in checks for name in (c.allowed, c.denied) if name} | set(roles)
    others |= {c.effect.read.allowed for c in (*checks, *tools) if c.effect}
    taken = {tokens[name] for name in others}
    called: set[tuple[str, str]] = set()
    for i, sequence in enumerate(sequences, 1):
        check, token = sequence.check, tokens[sequence.check.allowed]
        if token in taken:
            raise ConfigError(
                f"sequence {i}: use the token of a test user that no check, role or effect uses"
            )
        steps = {(token, step.tool) for step in check.steps}
        if steps & called:
            raise ConfigError(
                f"sequence {i}: an earlier sequence calls one of its steps, so use another test "
                "user's token"
            )
        called |= steps | {(token, check.tool)}


def _names(table: dict[str, Any], key: str, where: str, known: Collection[str]) -> tuple[str, ...]:
    value = table.get(key)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: {key} must be a list of names")
    if len(set(value)) != len(value) or not set(value) <= set(known):
        source = "roles" if key == "allow" else "[tokens]"
        raise ConfigError(f"{where}: {key} must hold different names from {source}")
    return tuple(value)


def _call(entry: dict[str, Any], tool: str, where: str) -> tuple[dict[str, Any], str, str]:
    """The arguments of a call, and the texts that tell its success and its refusal."""
    args, marker = entry.get("args", {}), _text(entry, "marker", where)
    refusal = _text(entry, "refusal", where) if "refusal" in entry else ""
    if not isinstance(args, dict):
        raise ConfigError(f"{where}: args must be a table")
    # An error often repeats the arguments or the tool name, which would then prove something.
    try:
        sent = json.dumps(args, ensure_ascii=False, default=str)
    except RecursionError:
        raise ConfigError(f"{where}: args are nested too deeply") from None
    for key, text in (("marker", marker), ("refusal", refusal)):
        if text and json.dumps(text, ensure_ascii=False)[1:-1] in sent:
            raise ConfigError(f"{where}: {key} must not appear in args")
        if text and text in tool:
            raise ConfigError(f"{where}: {key} must not appear in the tool name")
    if refusal and (marker in refusal or refusal in marker):
        raise ConfigError(f"{where}: marker and refusal must not hold each other")
    return args, marker, refusal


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
    # A server refuses such a value whatever it checks, and that would look like a good refusal.
    if not re.fullmatch(r"[!-~]+", value) or re.search("[\"'`]", value):
        raise ConfigError(
            f"token {name!r}: its environment variable must hold only the token, without quotes, "
            "spaces or a Bearer prefix"
        )
    return value


def _identities(expected: Any, tokens: dict[str, str]) -> None:
    """Stop before any call if a token is not for the user the config says it is for."""
    # Values are never echoed: they come from a token, or someone may have pasted one here.
    if not isinstance(expected, dict) or not expected or not set(expected) <= set(tokens):
        raise ConfigError("claims must be tables named after [tokens], such as [claims.alice]")
    for name, wanted in expected.items():
        if not isinstance(wanted, dict) or not wanted:
            raise ConfigError(f"claims of token {name!r} must be a table with at least one claim")
        claims = _claims(tokens[name])
        if claims is None:
            raise ConfigError(f"token {name!r} is not a JWT, so its claims cannot be compared")
        for claim, value in wanted.items():
            if not isinstance(value, str | int) or value == "":
                raise ConfigError(
                    f"claims of token {name!r}: {ascii(claim)} must be text, a whole number or "
                    "true or false"
                )
            held = claims.get(claim)
            # Compared with the type, because Python takes true for 1.
            if not any(
                type(item) is type(value) and item == value
                for item in (held if isinstance(held, list) else [held])
            ):
                raise ConfigError(
                    f"token {name!r} does not have the expected identity: its claim {ascii(claim)} "
                    "is missing or has another value or type"
                )


def _decode(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """A JWT's header and claims, or None for any other token.

    Unverified: they only describe the operator's own test tokens, and the tester has no key.
    A JWT library would reject unusual headers, and the token would then pass for an opaque one.
    """
    # Python skips characters that are not base64url. A server refuses the token for them.
    if not re.fullmatch(r"[\w-]+=*\.[\w-]+=*\.([\w-]+=*)?", token, re.ASCII):
        return None
    parts = token.split(".")
    try:
        header, claims = (
            json.loads(
                base64.urlsafe_b64decode(part.rstrip("=") + "=" * (-len(part.rstrip("=")) % 4)),
                object_pairs_hook=_no_repeats,
            )
            for part in parts[:2]
        )
    except (ValueError, RecursionError):
        return None
    return (header, claims) if isinstance(header, dict) and isinstance(claims, dict) else None


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """The server may read the other one of two claims with the same name."""
    table = dict(pairs)
    if len(table) != len(pairs):
        raise ValueError("repeated name")
    return table


def _claims(token: str) -> dict[str, Any] | None:
    decoded = _decode(token)
    return decoded[1] if decoded else None
