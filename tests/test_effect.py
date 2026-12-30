"""A server may refuse a call and still carry it out. Reading the data back must show that."""

import asyncio
import threading

import pytest
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError
from notes_server import build, mint, run_app

from mcp_authz_tester import checks
from mcp_authz_tester.checks import Verdict
from mcp_authz_tester.config import Check, Config, ConfigError, Effect, Tool, load

P, F, I = Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE  # noqa: E741
NO = "needs the notes:write scope"
ARGS, SHOWS = {"text": "hello {unique}"}, "hello {unique}"


def app(url, flaw, stored):
    """The demo server, with a tool that stores a note and one that lists the notes."""
    server = build(url, ())

    @server.tool()
    def save(text: str) -> str:
        user = get_access_token().subject
        allowed = "notes:write" in get_access_token().scopes
        if (allowed and flaw != "lost") or flaw in ("early", "unread"):
            stored.append((user, text))
        elif not allowed and flaw == "late":
            threading.Timer(0.1, stored.append, [(user, text)]).start()
        elif not allowed and flaw in ("own", "silent"):
            stored.append((user, text))
        if flaw == "silent" and not allowed:
            return "Thanks"
        if not allowed:
            raise ToolError("Saving needs the notes:write scope.")
        return "Saved"

    @server.tool()
    def notes() -> str:
        if flaw == "unread":
            raise ToolError("Try again later.")
        user = get_access_token().subject
        return "\n".join(["Notes:", *(t for u, t in stored if flaw != "own" or u == user)])

    return server.streamable_http_app()


def results(kind="access", flaw=None, args=ARGS, shows=SHOWS, wait=0.3, stored=(), reader="bob"):
    effect = Effect(Check("effect", "notes", reader, "", shows), wait)
    tokens = {"alice": mint("alice", "notes:read"), "bob": mint("bob", "notes:read notes:write")}
    tokens["eve"] = mint("eve", "notes:read")
    refusal = "needs the notes:write scope"
    if kind == "access":
        tools = (Tool("save", ("bob",), "Saved", args, refusal=refusal, effect=effect),)
        parts = {"roles": ("alice", "eve", "bob"), "tools": tools}
    else:
        check = Check(kind, "save", "bob", "alice", "Saved", args, refusal=refusal, effect=effect)
        parts = {"checks": (check,)}
    with run_app(lambda url: app(url, flaw, list(stored))) as url:
        found = asyncio.run(checks.run(Config(url, None, tokens, **parts)))
    return [r for r in found if r.check.kind == kind]


@pytest.mark.parametrize(
    ("flaw", "access", "scope"),
    [
        (None, [P, P, P], P),
        ("early", [F, F, P], F),  # refused after the write
        ("late", [F, F, P], F),  # refused, and written later
        ("own", [F, F, P], F),  # written where only the denied user can see it
        ("silent", [F, F, P], F),  # neither refused nor done, says the reply
        ("lost", [I, I, I], I),  # the allowed write is never seen
        ("unread", [I, I, I], I),  # the notes can't be read
    ],
)
def test_verdict_follows_the_data_and_not_the_reply(flaw, access, scope):
    assert [r.verdict for r in results(flaw=flaw)] == access
    assert [r.verdict for r in results("scope", flaw)] == [scope]


def test_without_an_effect_the_early_write_is_missed():
    """The gap this closes: if it ever fails, the README's limit is out of date."""
    config = {"text": "x"}
    tokens = {"alice": mint("alice", "notes:read"), "bob": mint("bob", "notes:read notes:write")}
    check = Check("scope", "save", "bob", "alice", "Saved", config, refusal=NO)
    with run_app(lambda url: app(url, "early", [])) as url:
        [result] = asyncio.run(checks.run(Config(url, None, tokens, (check,))))
    assert result.verdict is P


def test_change_after_the_wait_is_missed_as_documented():
    assert results("scope", "late", wait=0)[0].verdict is P


@pytest.mark.parametrize(
    ("flaw", "stored", "expected"),
    [
        (None, [], [P, P, P]),
        (None, [("bob", "fixed")], [I, I, I]),  # left over from an earlier run
        ("early", [], [F, I, I]),  # after the first denied write, the others prove nothing
    ],
)
def test_fixed_record_needs_a_clean_start(flaw, stored, expected):
    found = results(flaw=flaw, args={"text": "fixed"}, shows="fixed", stored=stored)
    assert [r.verdict for r in found] == expected


def test_reader_and_reason_are_reported_without_the_id():
    [result] = results("scope", "early")
    assert result.detail.endswith("expected text, but 'notes' then showed its effect")
    assert result.check.args == ARGS  # so that the check's ID stays the same in every run


CONFIG = """
url = "https://mcp.example.com/mcp"
roles = ["a", "b"]
[tokens]
a = "TOKEN_A"
b = "TOKEN_B"
[[tool]]
name = "save"
allow = ["a"]
args = { text = "hello {unique}" }
marker = "Saved"
[tool.effect]
token = "a"
tool = "notes"
marker = "hello {unique}"
wait = 5
"""


def loaded(tmp_path, monkeypatch, text):
    monkeypatch.setenv("TOKEN_A", "secret-a")
    monkeypatch.setenv("TOKEN_B", "secret-b")
    path = tmp_path / "authz.toml"
    path.write_text(text, encoding="utf-8")
    return load(path)


def test_config_is_read(tmp_path, monkeypatch):
    read = Check("effect", "notes", "a", "", "hello {unique}")
    assert loaded(tmp_path, monkeypatch, CONFIG).tools[0].effect == Effect(read, 5.0)
    unset = loaded(tmp_path, monkeypatch, CONFIG.replace("wait = 5", ""))
    assert unset.tools[0].effect.wait == 2.0


@pytest.mark.parametrize("kind", ["scope", "cross_user", "audience", "token"])
def test_only_checks_of_a_users_rights_take_an_effect(tmp_path, monkeypatch, kind):
    denied = "" if kind == "token" else 'denied = "b"'
    head, _, tool = CONFIG.partition("[[tool]]")
    check = f'[[check]]\nkind = "{kind}"\nallowed = "a"\n{denied}\n'
    body = tool.replace("name =", "tool =").replace('allow = ["a"]', "")
    text = head.replace('roles = ["a", "b"]', 'audience = "x"') + check + body
    text = text.replace("[tool.effect]", "[check.effect]")
    if kind in ("scope", "cross_user"):
        assert loaded(tmp_path, monkeypatch, text).checks[0].effect.wait == 5.0
    else:
        with pytest.raises(ConfigError, match="'effect'"):
            loaded(tmp_path, monkeypatch, text)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('token = "a"', 'token = "pasted-secret-value"', "must be a name from"),
        ('tool = "notes"', 'tool = "save"', "another tool"),
        ("wait = 5", "wait = 61", "wait must be"),
        ("wait = 5", "wait = nan", "wait must be"),
        ("wait = 5", "wait = true", "wait must be"),
        ("wait = 5", "when = 5", "unknown key 'when'"),
        ("wait = 5", 'args = { q = "hello {unique}" }', "marker must not"),
        ('allow = ["a"]', 'allow = ["a", "b"]', "must be refused"),
    ],
)
def test_bad_config_is_refused(tmp_path, monkeypatch, old, new, message):
    with pytest.raises(ConfigError, match=message) as e:
        loaded(tmp_path, monkeypatch, CONFIG.replace(old, new))
    assert "pasted-secret-value" not in str(e.value)
