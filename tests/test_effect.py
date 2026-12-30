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


def app(url, flaw, stored):
    """The demo server, with a tool that stores a note and one that lists the notes."""
    server = build(url, ())
    looks, queue = [], []

    @server.tool()
    def save(note: dict[str, list[str]]) -> str:
        user, allowed = get_access_token().subject, "notes:write" in get_access_token().scopes
        [text] = note["lines"]
        if allowed:
            stored.extend(queue)
            if flaw != "lost" and (flaw, user) != ("lost for carol", "carol"):
                stored.append((user, text))
            return f"Saved {text}"
        if flaw == "late":
            threading.Timer(0.1, stored.append, [(user, text)]).start()
        elif flaw == "after the looks":
            queue.append((user, text))
        elif flaw in ("early", "silent", "own", "private", "leaky"):
            stored.append((user, text))
        if flaw == "silent":
            return "Thanks"
        raise ToolError("Saving needs the notes:write scope.")

    @server.tool()
    def notes(having: str) -> str:
        user = get_access_token().subject
        looks.append(user)
        if flaw == "unread" or (flaw == "unread once" and len(looks) == 1):
            raise ToolError("Try again later.")
        if flaw in ("private", "closed") and user in ("alice", "eve"):
            raise ToolError("You may not read notes.")
        found = [t for u, t in stored if having in t and (u == user or user == "auditor")]
        if flaw == "own":  # not even the auditor sees the notes of users without the scope
            found = [t for u, t in stored if u == user or (user == "auditor" and u == "bob")]
        if flaw == "leaky" and found and user != "auditor":
            raise ToolError(f"Cannot show {found}")
        if flaw == "leaky":
            found = [t for u, t in stored if u in ("bob", "carol")]
        if flaw == "private":
            found = [t for u, t in stored if u == user or (user == "auditor" and u == "carol")]
        return "\n".join(["Notes:", *found])

    return server.streamable_http_app()


ARGS = {"note": {"lines": ["hello {unique}"]}}
TOKENS = {name: mint(name, "notes:read") for name in ("alice", "eve", "auditor")}
TOKENS |= {name: mint(name, "notes:read notes:write") for name in ("bob", "carol")}


def results(kind="access", flaw=None, wait=0.3, allow=("bob",), effect=True):
    read = Check("effect", "notes", "auditor", "", "hello {unique}", {"having": "{unique}"})
    seen = Effect(read, wait) if effect else None
    call = {"marker": "Saved hello {unique}" if effect else "Saved", "args": ARGS, "refusal": NO}
    if kind == "access":
        tools = (Tool("save", allow, **call, effect=seen),)
        parts = {"roles": ("alice", "eve", *allow), "tools": tools}
    else:
        parts = {"checks": (Check(kind, "save", "bob", "alice", **call, effect=seen),)}
    with run_app(lambda url: app(url, flaw, [])) as url:
        found = asyncio.run(checks.run(Config(url, None, TOKENS, **parts)))
    return [r for r in found if r.check.kind == kind]


@pytest.mark.parametrize(
    ("flaw", "access", "one"),
    [
        (None, [P, P, P], P),
        ("closed", [P, P, P], P),  # the denied users may not read, but the auditor can
        ("early", [F, F, P], F),  # refused after the write
        ("late", [F, F, P], F),  # refused, and written later
        ("own", [F, F, P], F),  # written where only the denied user can see it
        ("leaky", [F, F, P], F),  # the same, and shown in an error
        ("silent", [F, F, P], F),  # neither refused nor done, says the reply
        ("lost", [I, I, I], I),  # the allowed write is never seen
        ("unread", [I, I, I], I),  # the notes can't be read
        ("unread once", [I, P, P], I),  # not after the first denied call
    ],
)
def test_verdict_follows_the_data_and_not_the_reply(flaw, access, one):
    assert [r.verdict for r in results(flaw=flaw)] == access
    for kind in ("scope", "cross_user"):
        assert [r.verdict for r in results(kind, flaw)] == [one]


@pytest.mark.parametrize("flaw", ["private", "lost for carol"])
def test_every_allowed_change_must_be_seen(flaw):
    """If the reader misses one user's changes, it may miss a denied user's too."""
    found = results(flaw=flaw, allow=("bob", "carol"))
    assert {r.verdict for r in found} == {I}
    assert all("effect of an allowed call was not seen" in r.detail for r in found)


def test_lost_connection_while_looking_as_the_denied_user_proves_nothing(monkeypatch):
    real = checks._call

    async def call(url, token, check, header=""):
        if check.tool == "notes" and token == TOKENS["alice"]:
            return checks.Reply.ERROR, " (HTTP 503)"
        return await real(url, token, check, header)

    monkeypatch.setattr(checks, "_call", call)
    assert [r.verdict for r in results()] == [I, P, P]


def test_without_an_effect_the_early_write_is_missed():
    """The gap this closes. If this fails, the README's limit is out of date."""
    assert results("scope", "early", effect=False)[0].verdict is P


def test_change_after_the_wait_is_missed_as_documented():
    assert results("scope", "after the looks", wait=0)[0].verdict is P


def test_detail_says_what_was_seen_and_by_whom():
    [failed], [closed] = results("scope", "early"), results("scope", "closed")
    assert failed.detail.endswith("expected text, but 'notes' then showed its effect")
    assert (
        "'notes' showed no effect after 0.3 s (as the denied user it was refused" in closed.detail
    )
    assert failed.check.args == ARGS  # not the ID, so that the check's own ID never changes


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
refusal = "denied"
[tool.effect]
token = "b"
tool = "notes"
marker = "hello {unique}"
wait = 5
"""

SEQUENCE = """
[[sequence]]
rule = "only_after"
token = "c"
steps = [{ tool = "approve", marker = "ok" }]
tool = "send"
marker = "Sent"
refusal = "denied"
"""


def loaded(tmp_path, monkeypatch, text):
    monkeypatch.setenv("TOKEN_A", "secret-a")
    monkeypatch.setenv("TOKEN_B", "secret-b")
    path = tmp_path / "authz.toml"
    path.write_text(text, encoding="utf-8")
    return load(path)


def test_config_is_read(tmp_path, monkeypatch):
    read = Check("effect", "notes", "b", "", "hello {unique}")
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
    if kind in ("audience", "token"):
        text = text.replace('refusal = "denied"', "")
    if kind in ("scope", "cross_user"):
        assert loaded(tmp_path, monkeypatch, text).checks[0].effect.wait == 5.0
    else:
        with pytest.raises(ConfigError, match="'effect'"):
            loaded(tmp_path, monkeypatch, text)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('token = "b"', 'token = "pasted-secret-value"', "must be a name from"),
        ('tool = "notes"', 'tool = "save"', "another tool"),
        ("wait = 5", "wait = 61", "wait must be"),
        ("wait = 5", "wait = nan", "wait must be"),
        ("wait = 5", "wait = true", "wait must be"),
        ("wait = 5", "when = 5", "unknown key 'when'"),
        ("wait = 5", 'args = { q = "hello {unique}" }', "marker must not"),
        ('allow = ["a"]', 'allow = ["a", "b"]', "may not make the call"),
        ('token = "b"', 'token = "a"', "may not make the call"),
        ('refusal = "denied"', "", "refusal must be"),
        ('marker = "hello {unique}"', 'marker = "hello"', "put {unique}"),
        ('args = { text = "hello {unique}" }', "", "put {unique}"),
        ("wait = 5", SEQUENCE, "no check, role or effect"),
    ],
)
def test_bad_config_is_refused(tmp_path, monkeypatch, old, new, message):
    text = CONFIG.replace(old, new)
    if new is SEQUENCE:  # its token is the effect's, which is no role
        text = text.replace("[tokens]", '[tokens]\nc = "TOKEN_C"').replace(
            'token = "b"', 'token = "c"'
        )
        monkeypatch.setenv("TOKEN_C", "secret-c")
    with pytest.raises(ConfigError, match=message) as e:
        loaded(tmp_path, monkeypatch, text)
    assert "pasted-secret-value" not in str(e.value)
