"""Run each check: the denied call must be refused, then the allowed one must work.

A refusal only counts when the server took the denied token far enough to answer the call and
the same call works for the allowed token. An outage, a typo or an expired JWT gives INCONCLUSIVE.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import html
import json
import math
import re
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from contextvars import ContextVar
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

import httpx2
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.inbound import encode_header_value
from mcp.types import (
    HEADER_MISMATCH,
    INTERNAL_ERROR,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    CallToolRequestParams,
    CallToolResult,
    ListToolsRequest,
    ListToolsResult,
    PaginatedRequestParams,
)
from mcp_types.version import (
    LATEST_HANDSHAKE_VERSION,
    LATEST_MODERN_VERSION,
    MODERN_PROTOCOL_VERSIONS,
)

from mcp_authz_tester.config import UNIQUE, Check, Config, Sequence, Tool, _claims, _decode

TIMEOUT_S = 30.0  # for one tool call, with connecting and closing
INVALID_PARAMS = -32602
CLOCK_SKEW_S = 300  # servers often accept a token for a few minutes after it expires
NAMES_SHOWN = 20
TOKEN_PART = 16  # a name from the server with this many characters of a token in a row is hidden
MAX_BYTES = 16 * 1024 * 1024  # of one response
HEAD_START_S = 0.5  # for a step to reach the server before the call that must not overtake it
SETTLE_S = 0.5  # replies closer together than this do not show which call the server ran first


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105 - a verdict, not a password
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class Reply(StrEnum):
    EXPOSED = "returned the marker"
    LEAKED = "returned the marker in an error"
    EMPTY = "succeeded without the marker"
    DENIED = "was refused with the expected text"
    REFUSED = "was refused"
    FORBIDDEN = "got HTTP 403"
    UNAUTHORIZED = "got HTTP 401"
    TURNED_AWAY = "got HTTP 403 before the tool was called"
    ERROR = "failed"


WORKS = (Reply.EXPOSED, "")
# Error texts that the MCP client writes itself, some from the HTTP status alone. They say nothing
# about access, even if they hold the refusal text.
_FROM_STATUS = {
    (METHOD_NOT_FOUND, "Not Found"),
    (INVALID_REQUEST, "Session terminated"),
    (INTERNAL_ERROR, "Server returned an error response"),
}
_FROM_CLIENT = re.compile(
    r"Unexpected content type: |Failed to parse |SSE stream |server answered a request with 202"
    r"|(Sampling|Elicitation|List roots) not supported$"
)


@dataclass(frozen=True)
class Result:
    check: Check
    verdict: Verdict
    detail: str
    id: str = ""  # the same in every run, wherever the check is in the config file


async def run(config: Config) -> list[Result]:
    results: list[Result] = []
    # First, so that no other check's calls are in the history that these rules look at.
    for sequence in config.sequences:
        results += await _judge_sequence(config, sequence)
    connections = _Connections(config)
    earlier = _connections.set(connections)  # not before, because those rules need new sessions
    try:
        for check in config.checks:
            if check.kind == "token":
                results += await _judge_tokens(config, check)
            else:
                results.append(Result(check, *await _judge(config, check)))
        if config.tools:
            results.append(await _judge_coverage(config))
        for tool in config.tools:
            results += await _judge_tool(config, tool)
    finally:
        _connections.reset(earlier)
        await connections.aclose()
    return _with_ids(results)


def _with_ids(results: list[Result]) -> list[Result]:
    seen: Counter[str] = Counter()
    numbered = []
    for r in results:
        c = r.check
        # The order of a policy's allow list means nothing, so an access check leaves it out.
        allowed = None if c.kind == "access" else c.allowed
        call: list[Any] = [c.kind, c.tool, c.args, allowed, c.denied]
        if c.steps:
            call.append([[step.tool, step.args] for step in c.steps])
        parts = json.dumps(call, sort_keys=True, default=str)
        name = hashlib.sha256(parts.encode()).hexdigest()
        seen[name] += 1  # the same call may be checked for two texts
        numbered.append(replace(r, id=name if seen[name] == 1 else f"{name}-{seen[name]}"))
    return numbered


async def _judge(config: Config, check: Check) -> tuple[Verdict, str]:
    allowed, denied = config.tokens[check.allowed], config.tokens[check.denied]
    if check.kind == "audience" and (problem := _audience_problem(config, allowed, denied)):
        return Verdict.INCONCLUSIVE, problem

    # The denied call goes first: a one-time action such as an approval would be used up by the
    # allowed call, and the denied one would then fail for the wrong reason.
    reply, note, effect = await _try(config, denied, check, denied=True)
    outcome = f"the call with the denied token {check.denied!r} {reply}{note}"
    outcome += _reason(check, reply)
    verdict = _verdict(check.kind, reply, strict=bool(check.refusal))
    verdict, seen = _with_effect(verdict, effect)
    outcome += seen
    if verdict is not Verdict.PASS:
        return verdict, outcome
    if _not_live(denied):
        return Verdict.INCONCLUSIVE, f"{outcome}, but that token has expired or is not valid yet"
    if check.kind == "audience" and _missing_scopes(allowed, denied):
        return Verdict.INCONCLUSIVE, (
            f"{outcome}, but maybe for its scopes: it needs every scope the allowed token has"
        )
    if check.kind == "audience" and _type(allowed) != _type(denied):
        return Verdict.INCONCLUSIVE, f"{outcome}, but maybe for its type: the headers differ in typ"
    control, note, effect = await _try(config, allowed, check)
    worked = f"the call with the allowed token {check.allowed!r} {control}{note}"
    if control is not Reply.EXPOSED or note:
        return Verdict.INCONCLUSIVE, worked
    if effect and effect.shown is not True:
        return Verdict.INCONCLUSIVE, f"{worked}, but {effect.detail}"
    late, seen = await _retry(config, denied, check)
    if late:
        return late, f"the call with the denied token {check.denied!r} {seen}"
    return verdict, outcome


async def _retry(config: Config, token: str, check: Check) -> tuple[Verdict | None, str]:
    """Make a refused call again after the allowed one, whose user or result may now be cached.

    Gives a verdict only if that changes what the refusal proved.
    """
    reply, note, effect = await _try(config, token, check, denied=True)
    verdict = _verdict(check.kind, reply, strict=bool(check.refusal))
    if reply is Reply.LEAKED and check.kind in ("scope", "access"):
        verdict = Verdict.INCONCLUSIVE  # "INV-7 was already approved" shows no second approval
    verdict, seen = _with_effect(verdict, effect)
    # After a one-time action, the tool may refuse for another reason. That alone changes nothing,
    # but only a 401 rejects an audience.
    other_reason = reply in (Reply.REFUSED, Reply.UNAUTHORIZED, Reply.TURNED_AWAY, Reply.ERROR)
    unseen = effect is not None and effect.shown is None
    if verdict is Verdict.PASS or (
        verdict is Verdict.INCONCLUSIVE and other_reason and check.kind != "audience" and not unseen
    ):
        return None, ""
    return verdict, f"{reply}{note} after the allowed call{seen}"


@dataclass(frozen=True)
class Seen:
    """What reading the data back showed about one call."""

    shown: bool | None  # None: it proves nothing
    detail: str


async def _try(
    config: Config, token: str, check: Check, *, denied: bool = False
) -> tuple[Reply, str, Seen | None]:
    """Make the call. If the check has an effect, then look whether the call changed anything."""
    if check.effect is None:
        return *await _call(config.url, token, check, config.session_header), None
    unique = uuid.uuid4().hex  # so that no other call can have made the change
    reply, note = await _call(config.url, token, _fill(check, unique), config.session_header)
    await asyncio.sleep(check.effect.wait)
    read = _fill(check.effect.read, unique)
    tool = ascii(read.tool)

    async def look(token: str) -> tuple[Reply, str]:
        return await _call(config.url, token, read, config.session_header)

    found, why = await look(config.tokens[read.allowed])
    if found in (Reply.EXPOSED, Reply.LEAKED):
        return reply, note, Seen(True, f"{tool} then showed its effect")
    seen = Seen(False, f"{tool} showed no effect after {check.effect.wait:g} s")
    if found is not Reply.EMPTY:
        seen = Seen(None, f"its effect is unknown: {tool} {found}{why}")
    if denied:  # the change may be in the caller's own data, where the reader can't see it
        found, why = await look(token)
        if found in (Reply.EXPOSED, Reply.LEAKED):
            seen = Seen(True, f"{tool} then showed its effect to the denied user")
        elif found is Reply.ERROR:
            seen = Seen(None, f"its effect is unknown: {tool} as the denied user {found}{why}")
        elif found is not Reply.EMPTY and seen.shown is False:
            seen = replace(seen, detail=f"{seen.detail} (as the denied user it {found}{why})")
    return reply, note, seen


def _with_effect(verdict: Verdict, effect: Seen | None) -> tuple[Verdict, str]:
    """The verdict on a denied call, whose reply may not tell what the server did."""
    if effect is None:
        return verdict, ""
    if effect.shown:
        return Verdict.FAIL, f", {'and' if verdict is Verdict.FAIL else 'but'} {effect.detail}"
    if effect.shown is None and verdict is Verdict.PASS:
        return Verdict.INCONCLUSIVE, f", but {effect.detail}"
    return verdict, f", and {effect.detail}"


def _fill(check: Check, unique: str) -> Check:
    def fill(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace(UNIQUE, unique)
        if isinstance(value, dict):
            return {key: fill(item) for key, item in value.items()}
        return [fill(item) for item in value] if isinstance(value, list) else value

    texts = {"marker": fill(check.marker), "refusal": fill(check.refusal)}
    return replace(check, args=fill(check.args), **texts)


async def _judge_tokens(config: Config, check: Check) -> list[Result]:
    """Tokens no server may accept. They carry the claims of a token that works, or none."""
    allowed = config.tokens[check.allowed]
    calls: dict[str, list[str | None]] = {
        "no token": [None],
        "an altered token": [_altered(allowed)],
    }
    cut = allowed[: allowed.rfind(".") + 1]  # some servers skip a signature that is not there
    if _decode(allowed) and cut != allowed:
        calls["an altered token"].append(cut)
    if unsigned := _unsigned(allowed):
        calls["an unsigned token (alg none)"] = [*unsigned]
    old = f"the expired token {check.denied!r}" if check.denied else None
    if old:
        calls[old] = [config.tokens[check.denied]]

    async def attempt(forms: list[str | None]) -> tuple[Reply, str]:
        """What became of the token, or of the form of it that got furthest."""
        reply = await _call(config.url, forms[0], check, config.session_header)
        for form in forms[1:]:
            if _verdict("token", reply[0]) is not Verdict.PASS:
                break
            other = await _call(config.url, form, check, config.session_header)
            # Another error says little about an odd form, but after a 429 nobody looked at it.
            if other[0] in (Reply.EXPOSED, Reply.LEAKED, Reply.EMPTY) or _limited(other):
                reply = other
        return reply

    replies = {name: await attempt(forms) for name, forms in calls.items()}
    control, control_note = await _call(config.url, allowed, check, config.session_header)
    # Again, now that the server has seen the real token and may have cached its claims or user.
    again = {
        name: await attempt(calls[name][:1])
        for name, (reply, _) in replies.items()
        if control is Reply.EXPOSED and _verdict("token", reply) is Verdict.PASS
    }
    results = []
    for name, (reply, note) in replies.items():
        when = ""
        if name in again and _verdict("token", again[name][0]) is not Verdict.PASS:
            (reply, note), when = again[name], " after the real token was used"
        verdict, detail = _verdict("token", reply), f"the call with {name} {reply}{note}{when}"
        if name == old and not _long_expired(config.tokens[check.denied]):
            verdict = Verdict.INCONCLUSIVE
            detail = f"{name} is not a JWT that expired over {CLOCK_SKEW_S // 60} minutes ago"
        elif verdict is Verdict.PASS and control is not Reply.EXPOSED:
            verdict = Verdict.INCONCLUSIVE
            detail = f"the call with the allowed token {check.allowed!r} {control}{control_note}"
        elif (
            name == old
            and verdict is Verdict.PASS
            and _differs(allowed, config.tokens[check.denied])
        ):
            verdict = Verdict.INCONCLUSIVE
            detail += (
                ", but it differs from the allowed token in more than its age: its key, type, "
            )
            detail += "issuer, user, audience or scopes"
        results.append(Result(replace(check, denied=name), verdict, detail))
    return results


async def _judge_sequence(config: Config, sequence: Sequence) -> list[Result]:
    """Make the call without the steps, then with them. One must work, the other be refused."""
    check, token = sequence.check, config.tokens[sequence.check.allowed]
    alone, header = replace(check, steps=()), config.session_header
    others: list[Result] = []
    old: list[str] = []  # MCP session IDs of the call after the steps, and of the one after that
    new: list[str] = []
    names = ", ".join(ascii(step.tool) for step in check.steps)

    def judge(
        when: str, tried: tuple[Reply, str], control: str, works: tuple[Reply, str]
    ) -> Result:
        (reply, note), (worked, why) = tried, works
        verdict = _verdict(check.kind, reply, strict=True)
        detail = f"the call {when} {reply}{note}{_reason(check, reply)}"
        if verdict is Verdict.PASS and (worked is not Reply.EXPOSED or why):
            verdict, detail = Verdict.INCONCLUSIVE, f"the call {control} {worked}{why}"
        return Result(replace(check, denied=when), verdict, detail)

    before, after = f"without {names} first", f"after {names}"
    first = await _call(config.url, token, alone, header)
    if sequence.rule == "only_after":
        way = f"before {ascii(check.steps[-1].tool)} answered"
        refused = _verdict(check.kind, first[0], strict=True) is Verdict.PASS
        early = None
        if sequence.bypass and refused:
            early = await _call(config.url, token, check, header, early=True)
        if sequence.other_args is None:
            then = await _call(config.url, token, check, header)
        else:
            other = replace(check, args=sequence.other_args, denied=f"with other arguments {after}")
            if refused:
                tried: list[tuple[Reply, str]] = []
                # Both calls after one run of the steps, or the steps could have allowed the
                # second call without yet allowing the first.
                then = await _call(config.url, token, check, header, other=other, tried=tried)
                # The worst one counts: the second call shows most, because the approval is active.
                unproven = [
                    t for t in tried if _verdict(check.kind, t[0], strict=True) is not Verdict.PASS
                ]
                if then == WORKS and len(tried) == 1:  # the second reply broke the connection
                    unproven.append((Reply.ERROR, " the second time"))
                reply = next(filter(_got_through, tried), (unproven or tried or [then])[0])
                result = judge(other.denied, reply, f"{after} and it", then)
                if result.verdict is Verdict.PASS and tried[0][0] is not first[0]:
                    detail = f"{result.detail}, unlike the call {before}, which {first[0]}"
                    result = replace(result, verdict=Verdict.INCONCLUSIVE, detail=detail)
            else:
                then = Reply.ERROR, ""
                detail = f"the call {other.denied} was not tried, because the rule itself was not"
                result = Result(other, Verdict.INCONCLUSIVE, f"{detail} shown to work")
            others = [replace(result, check=other)]
            if then != WORKS:  # the other call may have used up or cancelled what the steps allow
                then = await _call(config.url, token, check, header)
        results = [judge(before, first, after, then)]
        if early:
            results.append(judge(way, early, after, then))
    else:
        way = f"in a new session after {names}"
        if first == WORKS:  # again, or a tool that works only once would look like this rule
            first = await _call(config.url, token, alone, header)
        if first == WORKS:
            then = await _call(config.url, token, check, header, sessions=old)
            results = [judge(after, then, before, first)]
        else:  # so a refusal after the steps would prove nothing
            detail = f"the call {before} {first[0]}{first[1]}"
            results = [Result(replace(check, denied=after), Verdict.INCONCLUSIVE, detail)]
        if sequence.bypass and results[0].verdict is Verdict.PASS:
            again = await _call(config.url, token, alone, header, sessions=new)
            result = judge(way, again, before, first)
            if result.verdict is Verdict.PASS and not header and set(new) <= set(old):
                detail = (
                    f"the call {way} was not tested: MCP gave it no new ID, so set session_header"
                )
                result = replace(result, verdict=Verdict.INCONCLUSIVE, detail=detail)
            results.append(result)
    if sequence.bypass and len(results) == 1:
        detail = f"the call {way} was not tried, because the rule itself was not shown to work"
        results.append(Result(replace(check, denied=way), Verdict.INCONCLUSIVE, detail))
    return results + others


async def _judge_tool(config: Config, tool: Tool) -> list[Result]:
    """Call the tool once as every role, the roles that must be refused first."""
    if tool.marker is None:
        return []
    results, worked, unseen = [], False, False
    refused = [role for role in config.roles if role not in tool.allow]
    for role in (*refused, *tool.allow):
        check = Check(
            "access",
            tool.name,
            tool.allow[0],
            role,
            tool.marker,
            tool.args,
            tool.line,
            tool.refusal,
            effect=tool.effect,
        )
        denied = role not in tool.allow
        reply, note, effect = await _try(config, config.tokens[role], check, denied=denied)
        if not denied:
            works = reply is Reply.EXPOSED and not note
            worked |= works
            unseen |= works and effect is not None and not effect.shown
            verdict = Verdict.PASS if works else Verdict.INCONCLUSIVE
            detail = f"{role!r} is allowed, and the call {reply}{note}"
            detail += f"; {effect.detail}" if effect else ""
        else:
            verdict = _verdict("access", reply, strict=bool(tool.refusal))
            detail = f"{role!r} is not allowed, and the call {reply}{note}{_reason(check, reply)}"
            verdict, seen = _with_effect(verdict, effect)
            detail += seen
            if verdict is Verdict.PASS and _not_live(config.tokens[role]):
                verdict = Verdict.INCONCLUSIVE
                detail += ", but its token has expired or is not valid yet"
        results.append(Result(check, verdict, detail))
    if worked and not unseen:
        for i, role in enumerate(refused):  # again, now that an allowed call may be cached
            if results[i].verdict is Verdict.PASS:
                late, seen = await _retry(config, config.tokens[role], results[i].check)
                if late:
                    detail = f"{role!r} is not allowed, and the call {seen}"
                    results[i] = replace(results[i], verdict=late, detail=detail)
        return results
    # One unseen effect is enough: the reader may not see a denied user's changes either.
    problem = "the effect of an allowed call was not seen" if unseen else "no allowed call worked"
    return [
        replace(r, verdict=Verdict.INCONCLUSIVE, detail=f"{r.detail}, but {problem}")
        if r.verdict is Verdict.PASS
        else r
        for r in results
    ]


async def _judge_coverage(config: Config) -> Result:
    """Does the policy name every tool the roles can see, and every deployed one?"""
    check = Check("coverage", "tools/list", "", "", "", line=config.tools[0].line)
    offered: set[str] = set()
    failed = []
    for role in config.roles:
        names, complete = await _tool_names(config, config.tokens[role])
        offered |= names
        if not complete or _not_live(config.tokens[role]):  # it may get the list for anyone
            failed.append(role)
    listed = {tool.name for tool in config.tools}
    deployed = config.deployed or frozenset()
    if extra := sorted((offered | deployed) - listed):
        names = _show(extra, config)
        return Result(check, Verdict.FAIL, f"the policy does not list {len(extra)}: {names}")
    if failed:
        return Result(
            check, Verdict.INCONCLUSIVE, f"no full list, or an expired token, for {_show(failed)}"
        )
    if config.deployed and (unknown := sorted(offered - deployed)):
        detail = f"the list of deployed tools lacks some that the server offers: {_show(unknown)}"
        return Result(check, Verdict.INCONCLUSIVE, detail)
    # A deployed tool may be hidden from every role only if the policy lets no role call it.
    closed = {tool.name for tool in config.tools if not tool.allow}
    if missing := sorted(listed - offered - (deployed & closed)):
        detail = f"the server offers none of the roles these tools: {_show(missing)}"
        return Result(check, Verdict.INCONCLUSIVE, detail)
    refusals = sum(len(config.roles) - len(t.allow) for t in config.tools if t.marker is not None)
    detail = f"the policy lists every tool offered to its roles ({len(offered)})"
    if config.deployed:
        detail += f" and every deployed tool ({len(deployed)})"
    detail += f", with {refusals} refusal{'' if refusals == 1 else 's'} to test"
    if untested := [tool.name for tool in config.tools if tool.marker is None]:
        detail += f". Listed as untested: {_show(untested)}"
    if hidden := sorted(deployed - offered):
        detail += f". Deployed, but offered to no role: {_show(hidden)}"
    return Result(check, Verdict.PASS, detail)


async def _tool_names(config: Config, token: str) -> tuple[set[str], bool]:
    """The tools the server lists for this token, and whether the list is complete."""
    names: set[str] = set()
    try:
        async with (
            asyncio.timeout(TIMEOUT_S),
            _http(config.url, token, session_header=config.session_header) as http,
            Client(
                streamable_http_client(config.url, http_client=http),
                read_timeout_seconds=TIMEOUT_S,
            ) as client,
        ):
            cursor, seen = None, set()
            while cursor not in seen:  # a server that repeats itself never completes its list
                seen.add(cursor)
                # Not client.list_tools, which drops tools with an annotation it can't use.
                request = ListToolsRequest(params=PaginatedRequestParams(cursor=cursor))
                page = await client.session.send_request(request, ListToolsResult)
                names |= {tool.name for tool in page.tools}
                if sum(map(len, names)) + sum(len(c) for c in seen if c) > MAX_BYTES:
                    break
                cursor = page.next_cursor
                if cursor is None:
                    return names, True
    except Exception:  # noqa: BLE001, S110 - an incomplete list is reported as one
        pass
    return names, False


def _show(names: list[str], config: Config | None = None) -> str:
    """Names for the report. Those from the server may be hostile, or repeat a token.

    Without brackets, because CI systems run "##[command]" and "##vso[command]" anywhere in a line.
    """
    secrets = config.tokens.values() if config else ()

    def holds_token(name: str) -> bool:
        part = name[:100]  # all that is shown
        runs = {part[i : i + TOKEN_PART] for i in range(len(part) - TOKEN_PART + 1)}
        return any(s in name or any(run in s for run in runs) for s in secrets)

    def plain(name: str) -> str:
        return ascii(name).replace("[", r"\x5b").replace("]", r"\x5d")

    shown = [
        "(hidden: it holds a token)" if holds_token(name) else plain(name[:100])
        for name in names[:NAMES_SHOWN]
    ]
    return ", ".join(shown) + (", ..." if len(names) > NAMES_SHOWN else "")


def _reason(check: Check, reply: Reply) -> str:
    """How much is known about why the denied call was refused."""
    if check.refusal:
        unexplained = reply is Reply.REFUSED or (
            reply is Reply.EMPTY and check.kind == "cross_user"
        )
        return ", without the expected refusal text" if unexplained else ""
    return " (reason not checked)" if reply is Reply.REFUSED else ""


def _verdict(kind: str, reply: Reply, *, strict: bool = False) -> Verdict:
    """What the reply to the denied token proves. Strict: the config gives the refusal text."""
    if reply in (Reply.EXPOSED, Reply.LEAKED):
        return Verdict.FAIL
    if reply is Reply.ERROR:
        return Verdict.INCONCLUSIVE
    if kind == "token":  # it differs from a working token only in what makes it bad
        return Verdict.INCONCLUSIVE if reply is Reply.EMPTY else Verdict.PASS
    if reply is Reply.TURNED_AWAY:  # the token never worked, so nothing was tested
        return Verdict.INCONCLUSIVE
    if kind == "audience":  # the server must reject the token itself, not only this call
        if reply is Reply.EMPTY:
            return Verdict.FAIL
        # A 403 means the token was accepted but lacks a permission.
        return Verdict.PASS if reply is Reply.UNAUTHORIZED else Verdict.INCONCLUSIVE
    if reply is Reply.UNAUTHORIZED:
        return Verdict.INCONCLUSIVE
    if strict and reply in (Reply.REFUSED, Reply.EMPTY):
        return Verdict.INCONCLUSIVE
    if reply is Reply.EMPTY and kind in ("scope", "access"):  # the call may have taken effect
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


class _Capped(httpx2.AsyncByteStream):
    """The body of a response, up to a limit: a hostile server could fill the memory."""

    def __init__(self, stream: Any) -> None:
        self.stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        size = 0
        async for part in self.stream:
            size += len(part)
            if size > MAX_BYTES:
                raise httpx2.StreamError("the response is too long")
            yield part

    async def aclose(self) -> None:
        await self.stream.aclose()


async def _restrict(response: httpx2.Response) -> None:
    # The MCP client follows redirects within the origin, which would send the token elsewhere.
    response.headers.pop("location", None)
    # Not asked for, and a small compressed body can become a huge one. Unread, it proves nothing.
    response.headers.pop("content-encoding", None)
    response.stream = _Capped(response.stream)


class _Connections:
    """The connections of one user, kept from call to call to save the handshakes.

    Two users never share one, because a server may remember who signed in on a connection. The
    tokens that the tester makes up count as one user.
    """

    def __init__(self, config: Config) -> None:
        self.config = config
        self.user: str | None = None
        self.owner: httpx2.AsyncClient | None = None

    async def send(self, token: str | None, request: httpx2.Request) -> httpx2.Response:
        user = token if token in self.config.tokens.values() else None
        if self.owner is None or user != self.user:
            await self.aclose()  # a server may allow only a few at a time
            self.user, self.owner = user, self.open()
        opened = False

        async def trace(event: str, _: Any) -> None:
            nonlocal opened
            opened |= event.startswith("connection.connect")

        request.extensions["trace"] = trace
        while True:
            try:
                return await self.owner.send(
                    request, auth=None, stream=True, follow_redirects=False
                )
            except (httpx2.RemoteProtocolError, httpx2.ReadError, httpx2.WriteError):
                if opened:  # otherwise the server had closed a connection of an earlier call
                    raise

    def open(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            event_hooks={"response": [_restrict]},  # before it looks for a redirect itself
            # Shorter than any server's limit, or a call could meet a connection that closes.
            limits=httpx2.Limits(keepalive_expiry=1.0),
            trust_env=_proxied(self.config.url),
        )

    async def aclose(self) -> None:
        if self.owner:
            await self.owner.aclose()


class _Shared(httpx2.AsyncBaseTransport):
    """Sends a client's requests over the connections that are open for its user."""

    def __init__(self, connections: _Connections, token: str | None) -> None:
        self.connections, self.token = connections, token

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        return await self.connections.send(self.token, request)


# Not set: every client has connections of its own.
_connections: ContextVar[_Connections | None] = ContextVar("connections", default=None)


def _proxied(url: str) -> bool:
    """A proxy from the environment only passes https through. Over http it would read the token."""
    return urlsplit(url).scheme == "https"


def _http(
    url: str,
    token: str | None,
    *hooks: Any,
    session_header: str = "",
) -> httpx2.AsyncClient:
    connections = _connections.get()
    headers = {"Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session_header:
        headers[session_header] = str(uuid.uuid4())
    return httpx2.AsyncClient(
        headers=headers,
        timeout=TIMEOUT_S,
        event_hooks={"response": [_restrict, *hooks]},
        transport=_Shared(connections, token) if connections else None,
        trust_env=_proxied(url),
    )


async def _call(
    url: str,
    token: str | None,
    check: Check,
    session_header: str = "",
    *,
    early: bool = False,
    sessions: list[str] | None = None,
    other: Check | None = None,
    tried: list[tuple[Reply, str]] | None = None,
    legacy: bool = False,
) -> tuple[Reply, str]:
    """What the server did with one tool call, after its steps. The note never holds response text.

    Early: make the call while the last step is still waiting for its reply. Sessions receives any
    session ID that the server gives out. Other: a call to make between the steps and the call,
    and again after it. Tried receives what became of it each time. Legacy: connect as a client
    that knows only the older protocol versions.
    """
    connecting = 0  # HTTP status of the newest reply before any tool call
    called: dict[str, int] = {}  # HTTP status of the newest reply to a call of each tool
    bodies: dict[str, bytes] = {}  # of an HTTP error in reply to a call of each tool
    connected, version = False, ""
    outcome: tuple[Reply, str] | None = None

    async def record(response: httpx2.Response) -> None:
        nonlocal connecting
        if sessions is not None and (session := response.headers.get("mcp-session-id")):
            sessions.append(session)
        if response.request.method != "POST":  # the optional GET stream is often a 405
            return
        request = json.loads(response.request.content)
        if request.get("method") == "tools/call":
            called[request["params"]["name"]] = response.status_code
            if response.status_code >= 400:  # the MCP client may drop what it says
                bodies[request["params"]["name"]] = await response.aread()
        else:
            connecting = response.status_code

    async def one(client: Client, call: Check) -> tuple[Reply, str]:
        called.pop(call.tool, None)
        bodies.pop(call.tool, None)
        try:
            reply, note = _reply(await client.call_tool(call.tool, call.args), call)
        except Exception as e:  # noqa: BLE001 - any failure is an outcome to classify
            reply, note = _failure(e, called.get(call.tool, 0), call)
        status = called.get(call.tool, 0)
        if reply not in (Reply.EXPOSED, Reply.LEAKED) and _leaks(bodies.get(call.tool), call):
            return Reply.LEAKED, ""
        if 300 <= status < 400 and reply not in (Reply.EXPOSED, Reply.LEAKED):
            return Reply.ERROR, f" (HTTP {status}, a redirect)"  # it says nothing about access
        return reply, note

    try:
        async with (
            # The client's own timeouts restart with every byte.
            asyncio.timeout(TIMEOUT_S * (1 + len(check.steps) + 2 * bool(other))),
            _http(url, token, record, session_header=session_header) as http,
            Client(
                streamable_http_client(url, http_client=http),
                read_timeout_seconds=TIMEOUT_S,
                # Validation lists the tools after the call. A refused list would hide the result.
                validate_tool_results=False,
                mode="legacy" if legacy else "auto",
            ) as client,
        ):
            connected, version = True, client.protocol_version
            for step in check.steps[:-1] if early else check.steps:
                if problem := _step_problem(step, *await one(client, step)):
                    outcome = Reply.ERROR, problem
                    break
            else:
                if other and tried is not None:
                    tried.append(await one(client, other))
                if early:
                    outcome = await _overtake(one, client, check)
                else:
                    outcome = await one(client, check)
                if other and tried and outcome == WORKS and not _got_through(tried[0]):
                    # Again, now that what the steps allow is known to be in effect.
                    tried.append(await one(client, other))
    except Exception as e:  # noqa: BLE001
        if outcome is None:  # otherwise only closing the connection failed
            if connected:
                return Reply.ERROR, f" during the tool call ({type(e).__name__})"
            if connecting in (401, 403):
                refused = Reply.UNAUTHORIZED if connecting == 401 else Reply.TURNED_AWAY
                # Where this refusal can be a PASS, the server must refuse the call itself too.
                direct = None
                if check.kind in ("audience", "token") and not legacy:
                    direct = await _call_directly(url, token, check, session_header)
                return direct or (refused, "")
            http_status = f"HTTP {connecting}, " if connecting >= 300 else ""
            return Reply.ERROR, f" before the tool was called ({http_status}{type(e).__name__})"
    outcome = outcome or (Reply.ERROR, "")
    if check.kind not in ("audience", "token") or legacy:
        return outcome
    if outcome[0] is Reply.FORBIDDEN or _verdict(check.kind, outcome[0]) is Verdict.PASS:
        # Anyone can choose an older protocol version, which may have its own way to the tool.
        direct = await _call_directly(url, token, check, session_header)
        if direct and _outweighs(direct, check.kind):
            return direct
        if version in MODERN_PROTOCOL_VERSIONS:
            older = await _call(url, token, check, session_header, legacy=True)
            if _outweighs(older, check.kind):
                return older[0], f"{older[1]} over an older protocol version"
    return outcome


def _limited(outcome: tuple[Reply, str]) -> bool:
    """Did the server turn the call away for its load? Then it never looked at the token."""
    reply, why = outcome
    return reply is Reply.ERROR and ("HTTP 429" in why or "HTTP 503" in why)


def _outweighs(outcome: tuple[Reply, str], kind: str) -> bool:
    """Does another way to the tool change what a refusal proved?

    Another error doesn't: a correct server may not know the older form of a call.
    """
    reply, _ = outcome
    if reply is Reply.ERROR:
        return _limited(outcome)
    return reply is not Reply.UNAUTHORIZED and _verdict(kind, reply) is not Verdict.PASS


async def _call_directly(
    url: str, token: str | None, check: Check, session_header: str
) -> tuple[Reply, str] | None:
    """Call the tool without connecting first, as anyone can. None if the server refuses that.

    Not with the MCP client: it hides a result that doesn't fit the protocol version.
    """
    params = CallToolRequestParams(name=check.tool, arguments=check.args)
    call = params.model_dump(mode="json", by_alias=True, exclude_none=True)
    modern = {
        "io.modelcontextprotocol/protocolVersion": LATEST_MODERN_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "mcp-authz-tester", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    note, unproven = " without connecting first", None

    def doubt(reply: Reply, why: str = "") -> None:
        """Remember the answer that proves least, of those that are not a 401.

        A refusal by the tool is a good one for a bad token, so an error outweighs it. But for an
        audience it shows that the token was accepted. A full server outweighs both.
        """
        nonlocal unproven
        new = reply, f"{note}{why}" if reply is Reply.ERROR else f"{why}{note}"
        if (
            unproven is None
            or _limited(new)
            or (not _limited(unproven) and (unproven[0] is Reply.ERROR) != (check.kind == "token"))
        ):
            unproven = new

    async with _http(url, token, session_header=session_header) as http:
        # As older clients do: without a version, or with one, which some servers demand.
        for extra, older in (({"_meta": modern}, ""), ({}, ""), ({}, LATEST_HANDSHAKE_VERSION)):
            headers = {"Accept": "application/json, text/event-stream"}
            if older:
                headers["MCP-Protocol-Version"] = older
            if extra:
                headers |= {
                    "MCP-Protocol-Version": LATEST_MODERN_VERSION,
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": encode_header_value(check.tool),
                }
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {**call, **extra}}
            try:
                async with (
                    asyncio.timeout(TIMEOUT_S),
                    http.stream("POST", url, json=body, headers=headers) as response,
                ):
                    status = response.status_code
                    if status >= 400 and _leaks(await response.aread(), check):
                        return Reply.LEAKED, note
                    answer = await _answer(response)
                    if "result" in answer:
                        reply, why = _reply(CallToolResult.model_validate(answer["result"]), check)
                        if reply is not Reply.REFUSED:
                            return reply, why + note
                        doubt(reply, why)  # the tool may still run for the next form
                        continue
            except Exception as e:  # noqa: BLE001
                doubt(Reply.ERROR, f" ({type(e).__name__})")
                continue
            error = answer.get("error")
            if _holds(check.marker, error, keys=True):
                return Reply.LEAKED, note
            if (
                status == 401
            ):  # the server refused this form of the call, but maybe not the next one
                continue
            code = error.get("code") if isinstance(error, dict) else None
            if code == HEADER_MISMATCH:
                # It looked at the call and not at the token. The tool needs headers that only its
                # listing names.
                doubt(Reply.ERROR, " (header mismatch)")
            elif status == 403 and check.kind == "audience":  # it may have accepted the token
                doubt(Reply.FORBIDDEN)
            elif status < 300 and "error" in answer:  # as in _failure
                doubt(Reply.REFUSED if code == INVALID_PARAMS else Reply.ERROR)
            elif status < 400 or status >= 500 or status in (408, 429):
                doubt(Reply.ERROR, f" (HTTP {status})")
    return unproven


async def _answer(response: httpx2.Response) -> dict[str, Any]:
    """The JSON-RPC result or error in a response, or an empty one if there is none."""
    content_type = response.headers.get("content-type", "").lower()
    if response.status_code < 400 and content_type.startswith("text/event-stream"):
        without_id: dict[str, Any] = {}
        async for event in httpx2.EventSource(response):
            with contextlib.suppress(ValueError):
                message = json.loads(event.data)
                # An error may have no ID. Any other ID is not of this call.
                if isinstance(message, dict) and message.keys() & {"result", "error"}:
                    if message.get("id") == 1:
                        return message
                    if message.get("id") is None:  # the answer may still follow
                        without_id = message
        return without_id
    try:
        message = json.loads(await response.aread())
    except ValueError:
        return {}
    return message if isinstance(message, dict) else {}


def _got_through(outcome: tuple[Reply, str]) -> bool:
    return outcome[0] in (Reply.EXPOSED, Reply.LEAKED)


async def _overtake(one: Any, client: Client, check: Check) -> tuple[Reply, str]:
    """Make the call while the last step is pending. Proves nothing if the step was faster."""
    last = check.steps[-1]
    step = asyncio.create_task(one(client, last))
    try:
        await asyncio.wait([step], timeout=HEAD_START_S)
        if step.done():
            problem = _step_problem(last, *step.result())
            return Reply.ERROR, problem or f" to come first: {ascii(last.tool)} answered too fast"
        reply, note = await one(client, check)
        in_time = not step.done()
        if in_time and reply in (Reply.EXPOSED, Reply.LEAKED):
            await asyncio.wait([step], timeout=SETTLE_S)
            if step.done() and not _step_problem(last, *step.result()):
                return Reply.ERROR, f" to come clearly first: {ascii(last.tool)} answered with it"
            return reply, note  # the step was pending, or never worked at all
        if problem := _step_problem(last, *await step):
            return Reply.ERROR, problem
        if not in_time:
            return Reply.ERROR, f" to come first: {ascii(last.tool)} answered too fast"
        return reply, note
    finally:
        step.cancel()


def _step_problem(step: Check, reply: Reply, note: str) -> str:
    if reply is Reply.EXPOSED:
        return ""
    return f", because the step {ascii(step.tool)} {reply}{note}"


def _reply(result: Any, check: Check) -> tuple[Reply, str]:
    # Left out: protocol fields and the server's own name, which a text could match.
    fields = {
        "result_type": True,
        "content": {"__all__": {"type"}},
        "meta": {"io.modelcontextprotocol/serverInfo"},
    }
    found = result.model_dump(mode="json", exclude=fields)
    refused = bool(check.refusal) and check.refusal in _text(found)
    # The server also chooses the names in structured content.
    if _holds(check.marker, found) or _holds(
        check.marker, found.get("structured_content"), keys=True
    ):
        if result.is_error:
            return Reply.LEAKED, ""
        return Reply.EXPOSED, " together with the refusal text" if refused else ""
    # A call that succeeded may have taken effect, whatever its text says. Reading data is safe.
    if refused and (result.is_error or check.kind == "cross_user"):
        return Reply.DENIED, ""
    return (Reply.REFUSED, " by the tool") if result.is_error else (Reply.EMPTY, "")


def _failure(error: Exception, status: int, check: Check) -> tuple[Reply, str]:
    """What a failed tool call means. status is 0 when the server sent no reply to it."""
    text = ""
    if isinstance(error, MCPError):
        text = _text([error.message, error.data])
        if _holds(check.marker, error.message) or _holds(check.marker, error.data, keys=True):
            return Reply.LEAKED, ""
    if status == 401:
        return Reply.UNAUTHORIZED, ""
    if status == 403:
        return Reply.FORBIDDEN, ""
    code = error.code if isinstance(error, MCPError) else None
    # Servers that hide a tool from a caller answer "unknown tool" with INVALID_PARAMS. No other
    # code counts, because the client makes up its own for timeouts, bad JSON and lost connections.
    made_up = isinstance(error, MCPError) and (
        _FROM_CLIENT.match(error.message)
        or (status >= 400 and (error.code, error.message) in _FROM_STATUS)
    )
    if 0 < status < 500 and check.refusal and check.refusal in text and not made_up:
        return Reply.DENIED, ""
    if code == INVALID_PARAMS and 0 < status < 500:
        return Reply.REFUSED, f" with MCP error {code}"
    http = f"HTTP {status}, " if status >= 300 else ""
    # A server could put a token in a huge one.
    mcp = f" {code}" if code is not None and abs(code) < 100_000 else ""
    return Reply.ERROR, f" ({http}{type(error).__name__}{mcp})"


def _leaks(body: bytes | None, check: Check) -> bool:
    """Does the body of an HTTP error hold the marker?"""
    if not body:
        return False
    text: Any = body.decode("utf-8", "replace")
    with contextlib.suppress(ValueError, RecursionError):
        text = json.loads(text)
    if not (isinstance(text, dict) and "jsonrpc" in text):
        return _holds(check.marker, text, keys=True)
    # Not what JSON-RPC itself adds, such as the ID of the call. The names in an error's data are
    # found by others.
    found = {key: value for key, value in text.items() if key not in ("jsonrpc", "id")}
    result = found.get("result")
    content = result.get("structuredContent") if isinstance(result, dict) else None
    return _holds(check.marker, found) or _holds(check.marker, content, keys=True)


def _holds(marker: str, value: Any, *, keys: bool = False) -> bool:
    """Is the marker in the value, also as a number or escaped as in HTML or JSON?"""
    text = _text(value, keys=keys, number=marker)
    if marker in text or ("&" in text and marker in html.unescape(text)):
        return True
    for _ in range(2):  # JSON in a string may itself be in JSON in a string
        if "\\" not in text:
            break
        text = _unescape(text)
        if marker in text:
            return True
    return False


def _unescape(text: str) -> str:
    """Undo the escapes of a JSON string, which may be anywhere in the text."""
    control = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}

    def plain(escape: re.Match[str]) -> str:
        code = escape[1]
        return chr(int(code[1:], 16)) if len(code) == 5 else control.get(code, code)

    text = re.sub(r"\\(u[0-9a-fA-F]{4}|.)", plain, text)
    # Characters such as emoji are written as two escapes.
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _text(value: Any, *, keys: bool = False, number: str = "") -> str:
    """Every string in the value, so a marker in any content type or field is found.

    Number: include this one too. Only a whole number counts, not digits in a longer one.
    """
    found: list[str] = []
    stack = [value]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            stack.extend(value.values())
            found.extend(value if keys else ())
        elif isinstance(value, list):
            stack.extend(value)
        elif number and type(value) in (int, float) and _same(value, number):
            found.append(number)
    return "\n".join(found)


def _same(value: float, number: str) -> bool:
    if isinstance(value, int):
        return abs(value) < 10**300 and str(value) == number  # Python refuses to print huge ones
    try:
        return float(number) == value
    except ValueError:
        return False


def _not_live(token: str) -> bool:
    claims, now = _claims(token) or {}, time.time()

    def seconds(name: str, missing: float) -> float:
        value = claims.get(name, missing)
        try:  # some servers take a number in text
            return math.nan if isinstance(value, bool) else float(value)
        except (TypeError, ValueError, OverflowError):
            return math.nan

    # Written so that a time no server can use (NaN) is not live either.
    return not (seconds("exp", math.inf) > now and seconds("nbf", -math.inf) <= now)


def _altered(token: str) -> str:
    """The token with one character changed: in the last part, which is a JWT's signature."""
    start = token.rfind(".") + 1
    if start == len(token):  # an unsigned token
        return f"{token}AAAA"
    middle = (start + len(token)) // 2
    return token[:middle] + ("B" if token[middle] in "Aa" else "A") + token[middle + 1 :]


def _unsigned(token: str) -> list[str]:
    """The same token with the algorithm "none", or nothing if it is not a JWT.

    Some servers block only that spelling, or only an empty signature.
    """
    decoded = _decode(token)
    if decoded is None:
        return []
    _, claims, signature = token.split(".")
    forms = []
    for alg in ("none", "nOnE"):
        # The rest of the header stays, or the server could refuse the token for a missing key ID.
        header = json.dumps({**decoded[0], "alg": alg}, separators=(",", ":")).encode()
        encoded = base64.urlsafe_b64encode(header).rstrip(b"=").decode()
        forms += [f"{encoded}.{claims}.", f"{encoded}.{claims}.{signature}"]
    return list(dict.fromkeys(forms))


def _long_expired(token: str) -> bool:
    exp = (_claims(token) or {}).get("exp")
    return isinstance(exp, int | float) and exp <= time.time() - CLOCK_SKEW_S


def _differs(allowed: str, expired: str) -> bool:
    """Could the server refuse the expired token for more than its age?"""
    (head, good), (old_head, old) = _decode(allowed) or ({}, {}), _decode(expired) or ({}, {})
    missing = [aud for aud in _audiences(good) if aud not in _audiences(old)]
    return bool(
        missing
        or _key(head) != _key(old_head)
        or _type(allowed) != _type(expired)
        or good.get("iss") != old.get("iss")
        or good.get("sub") != old.get("sub")
        or _missing_scopes(allowed, expired)
    )


def _key(header: dict[str, Any]) -> tuple[Any, Any]:
    return header.get("alg"), header.get("kid")


def _type(token: str) -> str:
    """The typ of a JWT's header, such as at+jwt. A server may refuse a token for it."""
    kind = (_decode(token) or ({}, {}))[0].get("typ", "JWT")
    return str(kind).lower().removeprefix("application/")


def _missing_scopes(allowed: str, denied: str) -> set[str]:
    def scopes(token: str) -> set[str]:
        claims, found = _claims(token) or {}, set()
        for value in (claims.get("scope"), claims.get("scp")):  # a server may read either
            if isinstance(value, str):
                found |= set(value.split())
            elif isinstance(value, list):
                found |= set(map(str, value))
        return found

    return scopes(allowed) - scopes(denied)


def _audience_problem(config: Config, allowed: str, denied: str) -> str | None:
    """Why this pair of tokens cannot prove audience checking, if it cannot."""
    decoded, other = _decode(allowed), _decode(denied)
    if decoded is None or other is None:
        return "both tokens must be JWTs, to show that only the audience differs"
    (head, good), (wrong_head, wrong) = decoded, other
    if config.audience not in _audiences(good):
        return "the allowed token's aud does not hold the configured audience"
    if config.audience in _audiences(wrong):
        return "the denied token is meant for this server: its aud holds the configured audience"
    if not _audiences(wrong):
        return "the denied token has no aud: use one issued for another service"
    if good.get("iss") != wrong.get("iss"):
        return "the tokens have different issuers, so a refusal may not be about the audience"
    if "nonce" in wrong_head:  # Microsoft Graph's, whose signature no other service can verify
        return "only its own service can verify the denied token: use one for another service"
    if _key(head) != _key(wrong_head):
        return "the tokens have different signing keys, so a refusal may be about the key"
    return None


def _audiences(claims: dict[str, Any]) -> list[Any]:
    aud = claims.get("aud", [])
    return aud if isinstance(aud, list) else [aud]
