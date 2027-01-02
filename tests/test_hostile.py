"""Servers that misbehave: none of them may turn into a PASS, a hang or a leaked token."""

import asyncio
import contextlib
import gzip
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import jwt
import pytest
import uvicorn

from mcp_authz_tester import checks, cli
from mcp_authz_tester.checks import Verdict
from mcp_authz_tester.config import Check, Config, Sequence, Tool

INIT = {
    "protocolVersion": "2025-11-25",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "x", "version": "1"},
}
JSON = {"content-type": "application/json"}
HIDDEN = {"error": {"code": -32602, "message": "Unknown tool"}}


def text(value, is_error=False):
    return {"result": {"content": [{"type": "text", "text": value}], "isError": is_error}}


OK = text("SECRET")


@contextlib.contextmanager
def serve(answer, paths=None, ids=None, newest=None):
    """answer(method, denied) gives a JSON-RPC result or error, (status, headers, body) or None."""

    async def app(scope, receive, send):
        if paths is not None:
            paths.append(scope["path"])
        body, more = b"", True
        while more:
            message = await receive()
            body, more = body + message.get("body", b""), message.get("more_body", False)
        denied = dict(scope["headers"]).get(b"authorization") == b"Bearer bad-token"
        request = json.loads(body) if scope["method"] == "POST" else {"method": scope["method"]}
        if ids is not None:
            ids.append(request.get("id"))
        if newest is not None:  # what the newest request holds
            token = dict(scope["headers"]).get(b"authorization", b"").decode()
            names = {name.decode() for name, _ in scope["headers"]}
            newest.update(authorization=token, params=request.get("params"), names=names)
            newest.update(client=scope["client"])
        reply = answer(request["method"], denied)
        if reply is None:
            reply = {
                "initialize": {"result": INIT},
                "tools/list": {"result": {"tools": []}},
                "GET": (405, {}, b""),
                "DELETE": (200, {}, b""),
                "notifications/initialized": (202, {}, b""),
            }.get(request["method"], {"error": {"code": -32601, "message": "no"}})
        if isinstance(reply, dict):
            document = {"jsonrpc": "2.0", "id": request.get("id"), **reply}
            reply = (200, {**JSON, "mcp-session-id": "s1"}, json.dumps(document).encode())
        status, headers, content = reply
        raw = [(k.encode(), v.encode()) for k, v in headers.items()]
        await send({"type": "http.response.start", "status": status, "headers": raw})
        for part in content if isinstance(content, list) else [content]:
            await send({"type": "http.response.body", "body": part, "more_body": True})
            if isinstance(content, list):
                await asyncio.sleep(0.2)
        await send({"type": "http.response.body", "body": b""})

    with socket.create_server(("127.0.0.1", 0)) as sock:
        server = uvicorn.Server(uvicorn.Config(app, log_level="critical", lifespan="off"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        while not server.started:
            time.sleep(0.02)
        yield f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        server.should_exit = server.force_exit = True
        thread.join(5)


def verdict(answer, kind="scope", marker="SECRET", ids=None):
    check = Check(kind, "approve", "good", "bad", marker)
    with serve(answer, ids=ids) as url:
        config = Config(url, None, {"good": "good-token", "bad": "bad-token"}, (check,))
        [result] = asyncio.run(checks.run(config))
    return result.verdict


def denied_call(reply):
    return lambda method, denied: (reply if denied else OK) if method == "tools/call" else None


def test_marker_counts_even_if_the_server_refuses_what_follows():
    def answer(method, denied):
        if method == "tools/call":
            return OK
        return (403, {}, b"") if denied and method in ("tools/list", "DELETE") else None

    assert verdict(answer) is Verdict.FAIL


@pytest.mark.parametrize("kind", ["scope", "cross_user"])
@pytest.mark.parametrize("status", [401, 403])
def test_token_refused_before_the_tool_call_proves_nothing(kind, status):
    def answer(method, denied):
        if denied:
            return (status, {}, b"")
        return OK if method == "tools/call" else None

    assert verdict(answer, kind) is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ((403, {}, b""), Verdict.PASS),
        (HIDDEN, Verdict.PASS),
        (text("no", is_error=True), Verdict.PASS),
        (text("no: SECRET", is_error=True), Verdict.FAIL),
        ({"error": {"code": -32602, "message": "no", "data": {"x": ["SECRET"]}}}, Verdict.FAIL),
        ({"error": {"code": -32000, "message": "busy"}}, Verdict.INCONCLUSIVE),
        ((302, {"location": "https://login.example.com/"}, b""), Verdict.INCONCLUSIVE),
        ((200, {"content-type": "text/html"}, b"<html>"), Verdict.INCONCLUSIVE),
        ((200, JSON, b"{oops"), Verdict.INCONCLUSIVE),
        ((200, {"content-type": "text/event-stream"}, b": ping\n\n"), Verdict.INCONCLUSIVE),
        ((503, {}, b""), Verdict.INCONCLUSIVE),
    ],
)
def test_reply_to_the_denied_call(reply, expected, monkeypatch):
    monkeypatch.setattr(checks, "TIMEOUT_S", 3.0)
    assert verdict(denied_call(reply)) is expected


def test_allowed_call_that_errors_proves_nothing():
    def answer(method, denied):
        if method == "tools/call":
            return (403, {}, b"") if denied else text("SECRET missing", is_error=True)
        return None

    assert verdict(answer) is Verdict.INCONCLUSIVE


def test_marker_does_not_match_protocol_fields():
    answer = denied_call((403, {}, b""))
    assert verdict(answer, marker="text") is Verdict.INCONCLUSIVE


def test_slow_close_neither_hangs_nor_loses_the_result(monkeypatch):
    monkeypatch.setattr(checks, "TIMEOUT_S", 1.5)

    def answer(method, _):
        if method == "DELETE":
            return (200, {}, [b"x"] * 100)
        return OK if method == "tools/call" else None

    start = time.monotonic()
    assert verdict(answer) is Verdict.FAIL
    assert time.monotonic() - start < 10


def test_call_that_hangs_is_not_judged_by_an_older_reply(monkeypatch):
    """The server lets the tool run, but answers 401 to the notification before it."""
    monkeypatch.setattr(checks, "TIMEOUT_S", 1.5)

    def answer(method, denied):
        if method == "notifications/initialized" and denied:
            return (401, {}, b"")
        if method == "tools/call":
            return (200, JSON, [b" "] * 100) if denied else OK
        return None

    check = Check("scope", "approve", "good", "bad", "SECRET")
    with serve(answer) as url:
        reply, note = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.ERROR
    assert "during the tool call" in note


def test_echoed_token_is_not_printed(tmp_path):
    """As a real process: pytest's own log handler would hide what Python prints by default."""

    def answer(method, denied):
        token = b'"Bearer bad-token"' if denied else b'"Bearer good-token"'
        return (200, JSON, token) if method == "initialize" else None

    path = tmp_path / "authz.toml"
    with serve(answer) as url:
        path.write_text(
            f'url = "{url}"\n[tokens]\ngood = "GOOD"\nbad = "BAD"\n[[check]]\nkind = "scope"\n'
            'tool = "читать"\nallowed = "good"\ndenied = "bad"\nmarker = "SECRET"\n',
            encoding="utf-8",
        )
        done = subprocess.run(  # noqa: S603 - our own command
            [sys.executable, "-m", "mcp_authz_tester.cli", str(path)],
            env={
                **os.environ,
                "PYTHONPATH": str(Path(cli.__file__).parents[1]),
                "PYTHONIOENCODING": "cp1252",
                "GOOD": "good-token",
                "BAD": "bad-token",
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 2 and "INCONCLUSIVE" in done.stdout
    assert "-token" not in done.stdout + done.stderr


def run(answer, checks_=(), tools=(), tokens=None):
    tokens = tokens or {"good": "good-token", "bad": "bad-token"}
    with serve(answer) as url:
        config = Config(url, None, tokens, checks_, ("bad", "good") if tools else (), tools)
        return asyncio.run(checks.run(config))


def tool_list(*names, cursor=None):
    tools = [{"name": n, "inputSchema": {"type": "object"}} for n in names]
    return {"result": {"tools": tools, **({"nextCursor": cursor} if cursor else {})}}


LISTED = Tool("approve", ("good",), None)


@pytest.mark.parametrize("token", ["good-token", jwt.encode({"exp": 1}, "k" * 32)])
def test_server_that_accepts_any_token_fails_every_row(token):
    tokens = {"good": token, "old": jwt.encode({"exp": 2}, "k" * 32)}
    check = Check("token", "approve", "good", "old", "SECRET")
    results = run(lambda method, _: OK if method == "tools/call" else None, (check,), (), tokens)
    assert len(results) == (4 if "." in token else 3)
    assert {r.verdict for r in results} == {Verdict.FAIL}


def test_bad_token_accepted_only_after_the_real_one_was_seen():
    """A server that caches validated claims without the signature."""
    good = jwt.encode({"sub": "x"}, "k" * 32)
    seen = []

    async def call(_url, token, _check, session_header, **_):
        assert session_header == "x-session"  # a server may need it on every call
        reply = checks.Reply.EXPOSED if token == good or (token and seen) else None
        if token == good:
            seen.append(token)
        return reply or checks.Reply.UNAUTHORIZED, ""

    check = Check("token", "t", "good", "", "SECRET")
    config = Config("", None, {"good": good}, (check,), session_header="x-session")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(checks, "_call", call)
        got = [r.verdict for r in asyncio.run(checks.run(config))]
    assert got == [Verdict.PASS, Verdict.FAIL, Verdict.FAIL]


def test_tool_the_client_would_drop_is_still_covered():
    header = {"type": "object", "properties": {"a": {"type": "object", "x-mcp-header": "a b"}}}
    discover = {
        "supportedVersions": ["2026-07-28"],
        "capabilities": {"tools": {}},
        "serverInfo": INIT["serverInfo"],
        "resultType": "complete",
        "ttlMs": 0,
        "cacheScope": "private",
    }
    listing = {
        "tools": [
            {"name": "approve", "inputSchema": {"type": "object"}},
            {"name": "wipe_all", "inputSchema": header},
        ],
        "resultType": "complete",
        "ttlMs": 0,
        "cacheScope": "private",
    }
    answers = {"server/discover": {"result": discover}, "tools/list": {"result": listing}}
    [coverage] = run(lambda method, _: answers.get(method), tools=(LISTED,))
    assert coverage.verdict is Verdict.FAIL and "wipe_all" in coverage.detail


def test_bad_token_check_needs_a_working_token():
    check = Check("token", "approve", "good", "", "SECRET")
    results = run(lambda method, _: (403, {}, b""), (check,))
    assert {r.verdict for r in results} == {Verdict.INCONCLUSIVE}


def test_new_tool_is_found_on_a_later_page_and_for_one_role_only():
    pages = [tool_list("approve", cursor="2"), tool_list("backdoor")]

    def answer(method, denied):
        if method != "tools/list":
            return None
        return tool_list("approve") if denied else pages.pop(0)

    [coverage] = run(answer, tools=(LISTED,))
    assert coverage.verdict is Verdict.FAIL
    assert "'backdoor'" in coverage.detail


@pytest.mark.parametrize("reply", [(403, {}, b""), (500, {}, b""), (200, JSON, b"{oops")])
def test_missing_tool_list_is_inconclusive(reply, monkeypatch):
    monkeypatch.setattr(checks, "TIMEOUT_S", 3.0)

    def answer(method, denied):
        if method == "tools/list":
            return reply if denied else tool_list("approve")
        return None

    [coverage] = run(answer, tools=(LISTED,))
    assert coverage.verdict is Verdict.INCONCLUSIVE


def test_endless_tool_list_stops(monkeypatch):
    monkeypatch.setattr(checks, "TIMEOUT_S", 1.0)
    answer = {"tools/list": tool_list("approve", cursor="again")}.get
    asked = []

    def count(method, _):
        asked.append(method)
        return answer(method)

    [coverage] = run(count, tools=(LISTED,))
    assert coverage.verdict is Verdict.INCONCLUSIVE
    assert asked.count("tools/list") == 4  # two pages for each of the two roles


def test_tool_names_from_the_server_cannot_forge_output():
    names = tool_list("a\n::error::x", "Bearer good-token", "x" * 5000)
    [coverage] = run(lambda method, _: names if method == "tools/list" else None, tools=(LISTED,))
    assert coverage.verdict is Verdict.FAIL
    assert "\n" not in coverage.detail and "good-token" not in coverage.detail
    assert len(coverage.detail) < 500


def test_policy_calls_refused_roles_first_and_needs_one_working_call():
    seen = []

    def answer(method, denied):
        if method != "tools/call":
            return None
        seen.append("bad" if denied else "good")
        return text("no", is_error=True)

    tool = Tool("approve", ("good",), "SECRET")
    results = [r for r in run(answer, tools=(tool,)) if r.check.kind == "access"]
    assert seen == ["bad", "good"]
    assert [r.verdict for r in results] == [Verdict.INCONCLUSIVE] * 2


UNKNOWN = {"error": {"code": -32602, "message": "x", "data": {"why": ["not allowed"]}}}


@pytest.mark.parametrize("kind", ["scope", "cross_user", "access"])
@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (text("You are not allowed to", is_error=True), Verdict.PASS),
        (UNKNOWN, Verdict.PASS),
        ({"error": {"code": -32003, "message": "not allowed"}}, Verdict.PASS),
        ({"error": {"code": -32003, "message": "busy"}}, Verdict.INCONCLUSIVE),
        ((403, {}, b""), Verdict.PASS),
        (text("KeyError: 'fixture'", is_error=True), Verdict.INCONCLUSIVE),
        (text("nothing found"), Verdict.INCONCLUSIVE),
        (HIDDEN, Verdict.INCONCLUSIVE),
        (text("not allowed: SECRET", is_error=True), Verdict.FAIL),
        (text("not allowed: SECRET"), Verdict.FAIL),
    ],
)
def test_only_the_expected_refusal_counts(kind, reply, expected):
    if kind == "access":
        tool = Tool("approve", ("good",), "SECRET", refusal="not allowed")
        result = next(r for r in run(denied_call(reply), tools=(tool,)) if r.check.denied == "bad")
    else:
        check = Check(kind, "approve", "good", "bad", "SECRET", refusal="not allowed")
        [result] = run(denied_call(reply), (check,))
    assert result.verdict is expected


@pytest.mark.parametrize(
    ("kind", "expected"), [("scope", Verdict.INCONCLUSIVE), ("cross_user", Verdict.PASS)]
)
def test_refusal_text_in_a_successful_reply_counts_only_for_reading(kind, expected):
    check = Check(kind, "approve", "good", "bad", "SECRET", refusal="not allowed")
    done = text("Approved. You are not allowed to undo this.")
    assert run(denied_call(done), (check,))[0].verdict is expected


def test_refusal_text_that_success_also_returns_proves_nothing():
    def answer(method, denied):
        reply = text("welcome", is_error=True) if denied else text("welcome, SECRET")
        return reply if method == "tools/call" else None

    check = Check("scope", "approve", "good", "bad", "SECRET", refusal="welcome")
    tool = Tool("approve", ("good",), "SECRET", refusal="welcome")
    results = [r for r in run(answer, (check,), (tool,)) if r.check.kind != "coverage"]
    assert [r.verdict for r in results] == [Verdict.INCONCLUSIVE] * 3


@pytest.mark.parametrize("redirected", ["initialize", "tools/list", "tools/call"])
def test_token_does_not_follow_a_redirect(redirected):
    paths = []

    def answer(method, denied):
        return (307, {"location": "/collect"}, b"") if method == redirected else None

    with serve(answer, paths) as url:
        check = Check("scope", "approve", "good", "bad", "SECRET")
        tools = (Tool("approve", ("good",), "SECRET"),)
        tokens = {"good": "good-token", "bad": "bad-token"}
        found = asyncio.run(checks.run(Config(url, None, tokens, (check,), ("good", "bad"), tools)))
    assert set(paths) == {"/mcp"}
    assert not any(r.verdict is Verdict.PASS for r in found)
    if redirected != "tools/list":
        assert "HTTP 307" in found[0].detail


def test_proxy_variables_apply_to_https_only(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    assert verdict(denied_call(text("no", is_error=True))) is Verdict.PASS  # not sent to the proxy
    assert checks._http("https://a.example/mcp", "t").trust_env
    assert not checks._http("http://a.example/mcp", "t").trust_env


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (HIDDEN, Verdict.INCONCLUSIVE),
        (text("no", is_error=True), Verdict.INCONCLUSIVE),
        (OK, Verdict.FAIL),
    ],
)
def test_redirect_is_no_refusal_whatever_its_body_says(body, expected):
    def answer(method, denied):
        if method != "tools/call":
            return None
        document = json.dumps({"jsonrpc": "2.0", "id": ids[-1], **body}).encode()
        return (307, {**JSON, "location": "/collect"}, document) if denied else OK

    ids = []
    assert verdict(answer, ids=ids) is expected


@pytest.mark.parametrize(
    ("deployed", "offered", "expected", "reason"),
    [
        ({"approve"}, ["approve"], Verdict.PASS, "every deployed tool (1)"),
        ({"approve", "wipe"}, ["approve"], Verdict.FAIL, "does not list 1: 'wipe'"),
        ({"approve", "wipe"}, None, Verdict.FAIL, "'wipe'"),  # even if the server is down
        ({"approve", "old"}, ["approve"], Verdict.PASS, "offered to no role: 'old'"),
        # The policy lets a role call "approve", which this server hides or does not have.
        ({"approve", "old"}, ["old"], Verdict.INCONCLUSIVE, "these tools: 'approve'"),
        ({"approve"}, [], Verdict.INCONCLUSIVE, "these tools: 'approve'"),
        ({"old"}, ["approve", "old"], Verdict.INCONCLUSIVE, "lacks some that the server"),
        ({"approve"}, None, Verdict.INCONCLUSIVE, "no full list"),
        (None, ["approve"], Verdict.INCONCLUSIVE, "none of the roles these tools: 'old'"),
        ({"approve", "Bearer good-token"}, ["approve"], Verdict.FAIL, "holds a token"),
    ],
)
def test_policy_is_compared_with_the_deployed_tools(deployed, offered, expected, reason):
    policy = (LISTED, Tool("old", (), None)) if "old" in f"{deployed}{reason}" else (LISTED,)

    def answer(method, _):
        if method == "tools/list":
            return (500, {}, b"") if offered is None else tool_list(*offered)
        return None

    names = None if deployed is None else frozenset(deployed)
    with serve(answer) as url:
        tokens = {"good": "good-token", "bad": "bad-token"}
        config = Config(url, None, tokens, (), ("bad", "good"), policy, deployed=names)
        [coverage] = asyncio.run(checks.run(config))
    assert coverage.verdict is expected
    assert reason in coverage.detail and "good-token" not in coverage.detail


def signed(alg="HS256", kid="k1", **claims):
    claims = {"iss": "i", "aud": "api", "scope": "s", **claims}
    return jwt.encode(claims, "k" * 64, algorithm=alg, headers={"kid": kid})


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize(
    ("reply", "audience", "token"),
    [
        (OK, Verdict.FAIL, Verdict.FAIL),
        (text("SECRET", is_error=True), Verdict.FAIL, Verdict.FAIL),
        ({"error": {"code": 1, "message": "x", "data": {"SECRET": 1}}}, Verdict.FAIL, Verdict.FAIL),
        (text("done"), Verdict.FAIL, Verdict.INCONCLUSIVE),
        ((500, {}, b""), Verdict.INCONCLUSIVE, Verdict.INCONCLUSIVE),
        ((200, {}, b"<html>"), Verdict.INCONCLUSIVE, Verdict.INCONCLUSIVE),
        ((401, {}, b""), Verdict.PASS, Verdict.PASS),
        ((400, JSON, b'{"error": {"code": -32600, "message": "no session"}}'), None, None),
        ({"error": {"code": -32020, "message": "x"}}, Verdict.INCONCLUSIVE, Verdict.INCONCLUSIVE),
    ],
)
def test_server_that_checks_the_token_only_while_connecting(status, reply, audience, token):
    good, wrong = signed(), signed(aud="billing")

    def answer(method, _):
        accepted = current["authorization"] == f"Bearer {good}"
        if method == "tools/call":
            return OK if accepted else reply
        return None if accepted or method == "GET" else (status, {}, b"")

    current = {}
    with serve(answer, newest=current) as url:
        tokens = {"good": good, "bad": wrong}
        both = (
            Check("audience", "approve", "good", "bad", "SECRET"),
            Check("token", "approve", "good", "", "SECRET"),
        )
        first, *others = asyncio.run(checks.run(Config(url, "api", tokens, both)))
    if status == 403 and audience in (Verdict.PASS, None):
        audience = Verdict.INCONCLUSIVE  # a 403 never proves an audience check
    assert first.verdict is (audience or Verdict.PASS)
    assert {r.verdict for r in others} == {token or Verdict.PASS}


def test_marker_in_an_event_stream_of_a_direct_call_is_found():
    def answer(method, denied):
        if method == "tools/call" and denied:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, **OK}).encode()
            other = b'data: {"jsonrpc": "2.0", "id": 2, "error": {"code": 1, "message": "x"}}\n\n'
            return (
                200,
                {"content-type": "text/event-stream"},
                b": hi\n\n" + other + b"data: " + body + b"\n\n",
            )
        return (401, {}, b"") if denied else None

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer) as url:
        reply, note = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.EXPOSED and "without connecting" in note


@pytest.mark.parametrize(
    "again",
    [
        text("deletion queued"),
        (500, {}, b""),
        (401, {}, b""),
        text("crash", is_error=True),
        (200, {**JSON, "content-length": "999"}, b"{"),  # the connection breaks
        (999, {}, b""),
    ],
)
def test_second_call_with_other_arguments_must_be_refused_too(again):
    seen = []

    def answer(method, _):
        if method != "tools/call":
            return None
        call = current["params"]
        seen.append((call["name"], call["arguments"].get("item")))
        if call["name"] == "prepare":
            return text("Prepared")
        if call["arguments"]["item"] == "x":
            return OK if ("prepare", None) in seen else text("not now", is_error=True)
        return again if seen.count(("act", "y")) == 2 else text("not now", is_error=True)

    step = Check("step", "prepare", "good", "", "Prepared")
    act = Check("sequence", "act", "good", "", "SECRET", {"item": "x"}, 1, "not now", (step,))
    current = {}
    with serve(answer, newest=current) as url:
        rules = (Sequence("only_after", act, other_args={"item": "y"}),)
        config = Config(url, None, {"good": "good-token"}, sequences=rules)
        rule, other = asyncio.run(checks.run(config))
    assert (rule.verdict, other.verdict) == (Verdict.PASS, Verdict.INCONCLUSIVE)


@pytest.mark.parametrize("compressed", [True, False])
def test_huge_response_is_not_read(compressed, monkeypatch):
    monkeypatch.setattr(checks, "MAX_BYTES", 100_000)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, **text("x" * 1_000_000)}).encode()
    headers = JSON
    if compressed:
        body, headers = gzip.compress(body), {**JSON, "content-encoding": "gzip"}
    check = Check("scope", "approve", "good", "bad", "SECRET")
    with serve(denied_call((200, headers, body))) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.ERROR


def test_token_split_over_tool_names_is_not_printed():
    good = signed()
    names = tool_list(good[:60], good[60:], "export_notes")
    tokens = {"good": good, "bad": "bad-token"}
    [coverage] = run(
        lambda method, _: names if method == "tools/list" else None, (), (LISTED,), tokens
    )
    assert coverage.detail.count("holds a token") == 2 and "'export_notes'" in coverage.detail


@pytest.mark.parametrize("reply", [(404, {}, b""), (200, {"content-type": "Not Found"}, b"")])
def test_refusal_text_that_the_client_wrote_proves_nothing(reply):
    check = Check("cross_user", "approve", "good", "bad", "SECRET", refusal="Not Found")
    assert run(denied_call(reply), (check,))[0].verdict is Verdict.INCONCLUSIVE


def test_marker_in_the_names_of_structured_content_is_found():
    leak = {"result": {"content": [], "structuredContent": {"SECRET": 1}, "isError": False}}
    assert verdict(denied_call(leak), "cross_user") is Verdict.FAIL


def test_direct_call_reaches_a_server_that_knows_only_older_versions():
    def answer(method, denied):
        if method != "tools/call":
            return (401, {}, b"") if denied else None
        return (400, {}, b"") if "mcp-protocol-version" in current["names"] else OK

    current = {}
    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=current) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.EXPOSED


def test_real_not_found_error_counts_as_the_refusal():
    body = json.dumps({"id": None, "jsonrpc": "2.0", "error": {"code": -32001, "message": "Gone"}})
    check = Check("cross_user", "approve", "good", "bad", "SECRET", refusal="Not Found")
    for message, expected in (("Not Found", Verdict.PASS), ("Gone", Verdict.INCONCLUSIVE)):
        reply = (404, JSON, body.replace("Gone", message).encode())
        assert run(denied_call(reply), (check,))[0].verdict is expected


def test_token_in_an_error_code_is_not_printed():
    code = int.from_bytes(b"bad-token")
    check = Check("scope", "approve", "good", "bad", "SECRET")
    [result] = run(denied_call({"error": {"code": code, "message": "x"}}), (check,))
    assert result.verdict is Verdict.INCONCLUSIVE and str(code) not in result.detail


def test_endless_new_tool_names_stop(monkeypatch):
    monkeypatch.setattr(checks, "MAX_BYTES", 50_000)
    asked = []

    def answer(method, _):
        if method != "tools/list":
            return None
        asked.append(method)
        return tool_list(f"{len(asked)}" + "x" * 20_000, cursor=str(len(asked)))

    with serve(answer) as url:
        _, complete = asyncio.run(checks._tool_names(Config(url, None, {}), "good-token"))
    assert not complete and len(asked) == 3
