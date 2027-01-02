"""Servers that let a denied call through in a way that one plain try doesn't show."""

import asyncio
import functools
import html
import json
import socket
import sys
import threading
import time

import demo
import jwt
import notes_server
import pytest
import uvicorn
from test_hostile import HIDDEN, INIT, JSON, LISTED, OK, run, serve, signed, text, tool_list

from mcp_authz_tester import checks, cli
from mcp_authz_tester.checks import Verdict
from mcp_authz_tester.config import Check, Config, Effect, Tool

EVENTS = {"content-type": "text/event-stream"}
UNAUTHORIZED = (401, {}, b"")
REFUSED = text("not allowed", is_error=True)


def bearer(newest):
    return newest["authorization"].removeprefix("Bearer ")


def judge(accepts, kind="token", denied="", refuse=UNAUTHORIZED, **tokens):
    """The verdicts of one check on a server that runs the tool if accepts(token) says so."""
    tokens = {"good": signed(sub="a"), **tokens}
    newest = {}

    def answer(method, _):
        if method == "tools/call":
            return OK if accepts(bearer(newest)) else refuse
        return None

    check = Check(kind, "approve", "good", denied, "SECRET")
    with serve(answer, newest=newest) as url:
        results = asyncio.run(checks.run(Config(url, "api", tokens, (check,))))
    return {r.check.denied: r.verdict for r in results}


def verified(token):
    try:
        return jwt.decode(
            token, "k" * 64, ["HS256"], options={"verify_aud": False, "verify_exp": False}
        )
    except jwt.InvalidTokenError:
        return None


@pytest.mark.parametrize(
    "flaw",
    [
        lambda alg, signature: alg != "none" and alg.lower() == "none",
        lambda alg, signature: alg == "none" and signature,
    ],
)
def test_other_forms_of_an_unsigned_token_are_tried(flaw):
    def accepts(token):
        if not token:
            return False
        alg = jwt.get_unverified_header(token)["alg"]
        return flaw(alg, token.rpartition(".")[2]) or (alg != "none" and verified(token))

    assert judge(accepts) == {
        "no token": Verdict.PASS,
        "an altered token": Verdict.PASS,
        "an unsigned token (alg none)": Verdict.FAIL,
    }


def test_error_on_an_odd_form_of_an_unsigned_token_does_not_undo_the_refusal():
    newest = {}

    def answer(method, _):
        token = bearer(newest)
        if method != "tools/call" or verified(token):
            return OK if method == "tools/call" else None
        odd = token and jwt.get_unverified_header(token)["alg"] == "nOnE"
        return (500, {}, b"") if odd else UNAUTHORIZED

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        results = asyncio.run(checks.run(Config(url, None, {"good": signed()}, (check,))))
    assert {r.verdict for r in results} == {Verdict.PASS}


@pytest.mark.parametrize("kind", ["token", "audience"])
def test_every_bad_token_is_tried_again_after_the_real_one(kind):
    """A server that keeps the signed-in user for whoever comes next."""
    good, seen = signed(sub="a"), []

    def accepts(token):
        if token == good:
            seen.append(token)
        return bool(seen)

    other = signed(sub="a", aud="billing") if kind == "audience" else signed(sub="a", exp=1)
    assert set(judge(accepts, kind, "bad", bad=other).values()) == {Verdict.FAIL}


@pytest.mark.parametrize("kind", ["scope", "cross_user", "access"])
@pytest.mark.parametrize("refusal", ["", "not allowed"])
def test_result_cached_for_everyone_is_found(kind, refusal):
    cache = []

    def answer(method, denied):
        if method == "tools/list":
            return tool_list("approve")
        if method != "tools/call":
            return None
        if not denied:
            cache.append(1)
        return OK if cache else REFUSED

    if kind == "access":
        results = run(answer, tools=(Tool("approve", ("good",), "SECRET", refusal=refusal),))
        assert [r.verdict for r in results] == [Verdict.PASS, Verdict.FAIL, Verdict.PASS]
    else:
        [result] = run(answer, (Check(kind, "approve", "good", "bad", "SECRET", refusal=refusal),))
        assert result.verdict is Verdict.FAIL and "after the allowed call" in result.detail


def test_one_time_action_may_be_refused_for_another_reason_afterwards():
    done = []

    def answer(method, denied):
        if method != "tools/call":
            return None
        if not denied:
            done.append(1)
            return OK
        return text("already approved", is_error=True) if done else REFUSED

    check = Check("scope", "approve", "good", "bad", "SECRET", refusal="not allowed")
    assert run(answer, (check,))[0].verdict is Verdict.PASS


DISCOVER = {
    "supportedVersions": ["2026-07-28"],
    "capabilities": {"tools": {}},
    "serverInfo": INIT["serverInfo"],
    "resultType": "complete",
    "ttlMs": 0,
    "cacheScope": "private",
}


@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize("needs", ["nothing", "version", "session", "version, or a token"])
def test_older_protocol_without_a_token_check_is_found(public, needs):
    """Public: everyone may connect, so only the tool call itself is refused."""
    newest = {}

    def answer(method, denied):
        modern = "_meta" in (newest["params"] or {})
        if method == "server/discover":
            return {"result": DISCOVER} if public or not denied else UNAUTHORIZED
        if method != "tools/call":
            return UNAUTHORIZED if denied and not public else None
        if modern:
            result = {**OK["result"], "resultType": "complete"}
            return UNAUTHORIZED if denied else {"result": result}
        header = {"version": "mcp-protocol-version", "session": "mcp-session-id"}.get(needs)
        if header is None and needs != "nothing":
            return OK if "mcp-protocol-version" in newest["names"] else UNAUTHORIZED
        return OK if header is None or header in newest["names"] else (400, {}, b"")

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    # Without a token check while connecting, a session is easy to get.
    reachable = public or needs != "session"
    assert reply is (checks.Reply.EXPOSED if reachable else checks.Reply.UNAUTHORIZED)


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ((307, {"location": "/x"}, b""), checks.Reply.ERROR),
        ((403, {}, b""), checks.Reply.FORBIDDEN),  # the token may have been accepted
        ({"error": {"code": -32603, "message": "x"}}, checks.Reply.ERROR),
        (HIDDEN, checks.Reply.REFUSED),
        ((401, {}, b"SECRET"), checks.Reply.LEAKED),
        (UNAUTHORIZED, checks.Reply.UNAUTHORIZED),
    ],
)
def test_direct_call_that_proves_nothing_is_no_refusal(reply, expected):
    def answer(method, denied):
        return (reply if method == "tools/call" else UNAUTHORIZED) if denied else None

    check = Check("audience", "approve", "good", "bad", "SECRET")
    with serve(answer) as url:
        got, _ = asyncio.run(checks._call(url, "bad-token", check))
    assert got is expected


def test_result_after_an_error_without_an_id_is_read():
    error = b'data: {"jsonrpc": "2.0", "id": null, "error": {"code": 1, "message": "x"}}\n\n'
    result = json.dumps({"jsonrpc": "2.0", "id": 1, **OK}).encode()

    def answer(method, denied):
        reply = (200, EVENTS, error + b"data: " + result + b"\n\n")
        return (reply if method == "tools/call" else UNAUTHORIZED) if denied else None

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer) as url:
        assert asyncio.run(checks._call(url, "bad-token", check))[0] is checks.Reply.EXPOSED


@pytest.mark.parametrize("change", [{"sub": "b"}, {}])
def test_expired_token_must_be_for_the_same_user(change):
    old = signed(**{"sub": "a", "exp": 1, **change})
    verdicts = judge(lambda t: t == signed(sub="a"), denied="old", old=old)
    expected = Verdict.INCONCLUSIVE if change else Verdict.PASS
    assert verdicts["the expired token 'old'"] is expected


@pytest.mark.parametrize(
    ("accepted", "expected"), [(False, Verdict.INCONCLUSIVE), (True, Verdict.FAIL)]
)
def test_audience_refusal_may_be_about_the_token_type(accepted, expected):
    claims = {"iss": "i", "aud": "billing", "scope": "s", "sub": "a"}
    other = jwt.encode(claims, "k" * 64, headers={"kid": "k1", "typ": "at+jwt"})
    good = signed(sub="a")
    verdicts = judge(lambda t: accepted or t == good, "audience", "bad", bad=other)
    assert verdicts == {"bad": expected}


def test_altered_token_keeps_the_payload_of_a_token_that_cannot_be_read():
    token = "e30." + "A" * 400 + ".c2ln"
    assert checks._altered(token).rpartition(".")[0] == token.rpartition(".")[0]


MARKER = 'Zoë "A/B" \\ 😀'


@pytest.mark.parametrize(
    "escaped",
    [
        json.dumps(MARKER),
        json.dumps(MARKER, ensure_ascii=False),
        json.dumps(MARKER).replace("/", "\\/"),
        json.dumps(MARKER).replace('\\"', "\\u0022").replace("\\u00eb", "\\u00EB"),
        json.dumps(json.dumps({"name": MARKER})),
        html.escape(MARKER),
    ],
)
def test_marker_is_found_when_it_is_escaped(escaped):
    assert checks._holds(MARKER, ["{" + escaped + "}"])
    assert not checks._holds(MARKER, ["{" + escaped.replace("A", "C") + "}"])


@pytest.mark.parametrize(
    ("marker", "value", "found"),
    [
        ("48213", 48213, True),
        ("48213", 1748213999, False),  # a time, not the marker
        ("12.50", 12.5, True),
        ("1", True, False),
        ("x", 10**500, False),
    ],
)
def test_marker_is_found_as_a_whole_number(marker, value, found):
    assert checks._holds(marker, {"data": [value]}) is found


@pytest.mark.parametrize("kind", ["scope", "cross_user", "token"])
@pytest.mark.parametrize("status", [401, 403, 404])
@pytest.mark.parametrize("body", [b"<p>SECRET</p>", b'{"note": ["SECRET"]}', b'{"SECRET": 1}'])
def test_marker_in_the_body_of_an_http_error_is_a_leak(kind, status, body):
    check = Check(kind, "approve", "good", "bad", "SECRET")
    with serve(lambda method, _: (status, JSON, body) if method == "tools/call" else None) as url:
        assert asyncio.run(checks._call(url, "bad-token", check)) == (checks.Reply.LEAKED, "")


def test_tool_list_for_an_expired_token_proves_nothing():
    tokens = {"good": "good-token", "bad": signed(exp=1)}
    listing = {"tools/list": tool_list("approve")}
    [coverage] = run(lambda method, _: listing.get(method), (), (LISTED,), tokens)
    assert coverage.verdict is Verdict.INCONCLUSIVE and "'bad'" in coverage.detail


def test_tool_names_cannot_run_ci_commands_or_become_links():
    names = tool_list("##vso[task.setvariable variable=x]y", "##[add-mask]x", "[a](https://b)")
    answer = {"tools/list": names}.get
    [coverage] = run(lambda method, _: answer(method), tools=(LISTED,))
    assert coverage.verdict is Verdict.FAIL and "add-mask" in coverage.detail
    assert not set("[]") & set(coverage.detail)


def test_endless_large_cursors_stop(monkeypatch):
    monkeypatch.setattr(checks, "MAX_BYTES", 50_000)
    asked = []

    def answer(method, _):
        if method != "tools/list":
            return None
        asked.append(method)
        return tool_list(cursor=f"{len(asked)}" + "x" * 20_000)

    with serve(answer) as url:
        _, complete = asyncio.run(checks._tool_names(Config(url, None, {}), "good-token"))
    assert not complete and len(asked) == 4


def test_old_report_that_cannot_be_deleted_is_emptied(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text("PASS", encoding="utf-8")

    def refuse(_):
        raise PermissionError

    monkeypatch.setattr(type(report), "unlink", refuse)
    monkeypatch.setattr(sys, "argv", ["x", str(tmp_path / "no.toml"), "--json", str(report)])
    assert cli.main() == 2
    assert report.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("option", ["--json", "--sarif", "--summary"])
@pytest.mark.parametrize("name", ["authz.toml", "deployed.txt"])
def test_output_path_cannot_be_an_input(tmp_path, monkeypatch, option, name):
    for each in ("authz.toml", "deployed.txt"):
        (tmp_path / each).write_text("keep", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    inputs = ["authz.toml", "--deployed-tools", "deployed.txt"]
    monkeypatch.setattr(sys, "argv", ["x", *inputs, option, str(tmp_path / name)])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    assert (tmp_path / name).read_text(encoding="utf-8") == "keep"


def test_signature_that_is_left_out_is_tried():
    def accepts(token):
        return token and (not token.rpartition(".")[2] and "none" not in alg(token).lower())

    def alg(token):
        return jwt.get_unverified_header(token)["alg"]

    got = judge(lambda token: accepts(token) or verified(token))
    assert got["an altered token"] is Verdict.FAIL
    assert got["an unsigned token (alg none)"] is Verdict.PASS


TOOL_ERROR = {"result": {**REFUSED["result"], "resultType": "complete"}}


@pytest.mark.parametrize(
    ("first", "public"),
    [
        ((500, {}, b""), False),
        ({"error": {"code": -32020, "message": "x"}}, False),
        ({"result": {"content": "unreadable"}}, False),
        (HIDDEN, False),
        (HIDDEN, True),
        (TOOL_ERROR, False),
        (TOOL_ERROR, True),
    ],
)
@pytest.mark.parametrize("opens", [True, False])
def test_every_form_of_a_direct_call_is_tried(first, public, opens):
    """Only the form without a version runs the tool. If none does, an error stays an error."""
    newest = {}

    def answer(method, denied):
        if not denied:
            return OK if method == "tools/call" else None
        if method != "tools/call":
            return {"result": DISCOVER} if public and method == "server/discover" else UNAUTHORIZED
        if "_meta" in newest["params"]:
            return first
        return OK if opens else HIDDEN

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    if opens:
        assert reply is checks.Reply.EXPOSED
    elif first in (HIDDEN, TOOL_ERROR):
        assert reply is checks.Reply.REFUSED
    else:
        assert reply is checks.Reply.ERROR


@pytest.mark.parametrize("refusal", [HIDDEN, TOOL_ERROR])
def test_session_of_an_older_version_is_tried_after_a_tool_error(refusal):
    newest = {}

    def answer(method, denied):
        modern = "_meta" in (newest["params"] or {})
        if method == "server/discover":
            return {"result": DISCOVER}
        if method != "tools/call":
            return None
        if modern and not denied:
            return {"result": {**OK["result"], "resultType": "complete"}}
        if modern or "mcp-session-id" not in newest["names"]:
            return refusal
        return OK

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        reply, note = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.EXPOSED and "older protocol version" in note


@pytest.mark.parametrize("kind", ["scope", "access"])
@pytest.mark.parametrize(
    ("reply", "writes", "expected"),
    [
        (REFUSED, True, Verdict.FAIL),
        (REFUSED, False, Verdict.PASS),
        (text("done"), False, Verdict.INCONCLUSIVE),
        (text("SECRET already", is_error=True), False, Verdict.INCONCLUSIVE),
        (text("SECRET already", is_error=True), True, Verdict.FAIL),
        (text("already done", is_error=True), False, Verdict.PASS),
    ],
)
def test_second_try_of_a_denied_write_is_judged_by_its_effect(kind, reply, writes, expected):
    written, newest = [], {}

    def answer(method, denied):
        if method != "tools/call":
            return tool_list("approve") if method == "tools/list" else None
        call = newest["params"]
        if call["name"] == "list":
            return text(" ".join(written) or "nothing")
        if denied and not written:
            return REFUSED
        if not denied or writes:
            written.append(call["arguments"]["text"])
        return reply if denied else OK

    read = Check("effect", "list", "reader", "", "{unique}")
    args, effect = {"text": "{unique}"}, Effect(read, 0.01)
    check = Check(kind, "approve", "good", "bad", "SECRET", args, 1, "not allowed", effect=effect)
    tool = Tool("approve", ("good",), "SECRET", args, refusal="not allowed", effect=effect)
    tokens = {"good": "good-token", "bad": "bad-token", "reader": "reader-token"}
    with serve(answer, newest=newest) as url:
        config = Config(url, None, tokens, (check,))
        if kind == "access":
            config = Config(url, None, tokens, (), ("bad", "good"), (tool,))
        results = asyncio.run(checks.run(config))
    assert next(r.verdict for r in results if r.check.denied == "bad") is expected


@pytest.mark.parametrize("marker", ["0", "1", "2", "3", "2.0"])
def test_what_json_rpc_adds_to_an_http_error_is_no_leak(marker):
    ids = []

    def answer(method, denied):
        error = {"jsonrpc": "2.0", "id": ids[-1], "error": {"code": -32001, "message": "no"}}
        if not denied or method != "tools/call":
            return None
        return (403, JSON, json.dumps(error).encode())

    check = Check("scope", "approve", "good", "bad", marker)
    with serve(answer, ids=ids) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    assert reply is checks.Reply.FORBIDDEN


NO_SESSION = {"error": {"code": -32000, "message": "no session"}}


@pytest.mark.parametrize("connect", [None, (403, {}, b"")])
@pytest.mark.parametrize(
    ("modern", "older", "expected"),
    [
        (UNAUTHORIZED, (403, {}, b""), checks.Reply.FORBIDDEN),
        (TOOL_ERROR, (500, {}, b""), checks.Reply.REFUSED),
        (TOOL_ERROR, NO_SESSION, checks.Reply.REFUSED),
        (UNAUTHORIZED, (429, {}, b""), checks.Reply.ERROR),
        (UNAUTHORIZED, UNAUTHORIZED, checks.Reply.UNAUTHORIZED),
        # A correct server need not know the older form of a call.
        (UNAUTHORIZED, NO_SESSION, checks.Reply.UNAUTHORIZED),
    ],
)
def test_audience_accepted_on_another_way_is_no_refusal(connect, modern, older, expected):
    """The call itself gets HTTP 401 after connecting, but another way to the tool does not."""
    newest = {}

    def answer(method, denied):
        if method == "server/discover":
            return {"result": DISCOVER}
        if method == "initialize":
            return connect
        if method != "tools/call" or not denied:
            return OK if method == "tools/call" else None
        calls.append(1)
        if len(calls) == 1:
            return UNAUTHORIZED
        return modern if "_meta" in newest["params"] else older

    calls = []
    check = Check("audience", "approve", "good", "bad", "SECRET")
    with serve(answer, newest=newest) as url:
        reply, _ = asyncio.run(checks._call(url, "bad-token", check))
    if connect and expected is checks.Reply.UNAUTHORIZED:
        expected = checks.Reply.TURNED_AWAY  # with HTTP 403 while connecting as an older client
    assert reply is expected


def test_rate_limit_on_an_odd_form_of_a_token_proves_nothing():
    newest = {}

    def answer(method, _):
        token = bearer(newest)
        if method != "tools/call" or verified(token):
            return OK if method == "tools/call" else None
        odd = token and jwt.get_unverified_header(token)["alg"] == "nOnE"
        return (429, {}, b"") if odd else UNAUTHORIZED

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        results = asyncio.run(checks.run(Config(url, None, {"good": signed()}, (check,))))
    verdicts = {r.check.denied: r.verdict for r in results}
    assert verdicts["an unsigned token (alg none)"] is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(("kind", "denied"), [("token", ""), ("audience", "bad")])
@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("full", [0, 1, 2])
def test_a_full_server_proves_nothing_whatever_it_says_next(kind, denied, status, full):
    """One form of the direct call meets the limit, and the others get another error."""
    newest = {}

    def answer(method, _):
        if method != "tools/call" or bearer(newest) == good:
            return OK if method == "tools/call" else None
        if "mcp-session-id" in newest["names"]:
            return UNAUTHORIZED
        older = 2 if "mcp-protocol-version" in newest["names"] else 1
        form = 0 if "_meta" in newest["params"] else older
        return (status, {}, b"") if form == full else NO_SESSION

    good = signed(sub="a")
    tokens = {"good": good, "bad": signed(sub="a", aud="billing")}
    check = Check(kind, "approve", "good", denied, "SECRET")
    with serve(answer, newest=newest) as url:
        results = asyncio.run(checks.run(Config(url, "api", tokens, (check,))))
    assert {r.verdict for r in results} == {Verdict.INCONCLUSIVE}


@pytest.mark.parametrize(("open_to_all", "expected"), [(False, Verdict.PASS), (True, Verdict.FAIL)])
def test_a_connection_that_the_server_closed_loses_no_call(monkeypatch, open_to_all, expected):
    """The server closes every connection after its answer, and doesn't say so."""
    closing = functools.partial(uvicorn.Config, timeout_keep_alive=0)
    monkeypatch.setattr(uvicorn, "Config", closing)
    newest = {}

    def answer(method, _):
        if method != "tools/call":
            return None
        direct = open_to_all and "mcp-protocol-version" not in newest["names"]
        return OK if direct or verified(bearer(newest)) else UNAUTHORIZED

    check = Check("token", "approve", "good", "", "SECRET")
    with serve(answer, newest=newest) as url:
        results = asyncio.run(checks.run(Config(url, None, {"good": signed()}, (check,))))
    assert {r.verdict for r in results} == {expected}


def test_two_users_never_share_a_connection_or_a_cookie():
    good, used, newest = signed(sub="a"), {}, {}

    def answer(method, _):
        used.setdefault(bearer(newest), set()).add(newest["client"])
        assert "cookie" not in newest["names"]
        if method == "tools/list":
            return tool_list("approve")
        if method != "tools/call":
            return None
        accepted = bearer(newest) == good
        document = json.dumps({"jsonrpc": "2.0", "id": ids[-1], **(OK if accepted else REFUSED)})
        return (200, {**JSON, "set-cookie": "user=1"}, document.encode())

    ids = []
    tokens = {"good": good, "bad": "bad-token"}
    tool = Tool("approve", ("good",), "SECRET")
    checked = (
        Check("token", "approve", "good", "", "SECRET"),
        Check("scope", "approve", "good", "bad", "SECRET"),
    )
    with serve(answer, ids=ids, newest=newest) as url:
        config = Config(url, None, tokens, checked, ("bad", "good"), (tool,))
        results = asyncio.run(checks.run(config))
    assert {r.verdict for r in results} == {Verdict.PASS}
    made_up = set().union(*(used[t] for t in used if t not in tokens.values()))
    assert not used[good] & used["bad-token"]
    assert not made_up & (used[good] | used["bad-token"])


def test_shared_connections_use_the_proxy_for_https_only(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    for url, proxied in (("https://a.example/mcp", True), ("http://a.example/mcp", False)):
        assert checks._Connections(Config(url, None, {})).open().trust_env is proxied


def test_server_that_allows_only_two_connections_can_be_tested():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        app = notes_server.build(url, ()).streamable_http_app()
        options = uvicorn.Config(app, log_level="critical", limit_concurrency=2)
        server = uvicorn.Server(options)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        while not server.started:
            time.sleep(0.02)
        results = asyncio.run(checks.run(demo.config(url)))
        server.should_exit = server.force_exit = True
        thread.join(5)
    assert {r.verdict for r in results} == {Verdict.PASS}
