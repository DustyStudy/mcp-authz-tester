"""Against the real demo server over HTTP."""

import asyncio
from dataclasses import replace

import demo
import pytest
from notes_server import FLAWS, mint, serve

from mcp_authz_tester import cli
from mcp_authz_tester.checks import Verdict, run
from mcp_authz_tester.config import Config, Tool


def verdicts(config: Config) -> dict[str, Verdict]:
    """The worst verdict of each kind of check."""
    found: dict[str, list[Verdict]] = {}
    for r in asyncio.run(run(config)):
        found.setdefault(r.check.kind, []).append(r.verdict)
    order = (Verdict.FAIL, Verdict.INCONCLUSIVE, Verdict.PASS)
    return {kind: next(v for v in order if v in got) for kind, got in found.items()}


@pytest.fixture(scope="module")
def correct():
    with serve() as url:
        yield demo.config(url)


@pytest.mark.parametrize(
    ("flaw", "failing"),
    [
        ("audience", {"audience"}),
        ("scope", {"scope", "access"}),
        ("cross_user", {"cross_user"}),
        ("signature", {"token"}),
        ("new_tool", {"coverage"}),
    ],
)
def test_each_flaw_fails_only_its_own_checks(flaw, failing):
    with serve([flaw]) as url:
        got = verdicts(demo.config(url))
    kinds = ("audience", "scope", "cross_user", "token", "coverage", "access")
    assert got == {k: Verdict.FAIL if k in failing else Verdict.PASS for k in kinds}


def test_every_flaw_has_a_test():
    assert set(FLAWS) == {"audience", "scope", "cross_user", "signature", "new_tool"}


def test_correct_server_passes(correct):
    assert set(verdicts(correct).values()) == {Verdict.PASS}


@pytest.mark.parametrize(
    ("name", "token"),
    [
        ("bob", lambda: mint("bob", "notes:read notes:write", ttl=-60)),
        ("alice_billing", lambda: mint("alice", "notes:read", audience="billing-api", ttl=-60)),
        ("alice_billing", lambda: mint("alice", "notes:read")),  # not another service's token
        ("alice_billing", lambda: "opaque-token"),
    ],
)
def test_unusable_token_is_never_a_pass(correct, name, token):
    config = replace(correct, tokens={**correct.tokens, name: token()})
    results = [r for r in asyncio.run(run(config)) if r.check.kind != "access"]
    used = [r for r in results if name in (r.check.allowed, r.check.denied)]
    assert used and {r.verdict for r in used} == {Verdict.INCONCLUSIVE}


def test_server_down_and_wrong_tool_are_inconclusive(correct):
    down = replace(correct, url="http://127.0.0.1:9/mcp")
    assert set(verdicts(down).values()) == {Verdict.INCONCLUSIVE}
    checks = tuple(replace(c, tool="nope") for c in correct.checks)
    typo = replace(correct, checks=checks, roles=(), tools=())
    assert set(verdicts(typo).values()) == {Verdict.INCONCLUSIVE}


def test_cli_reads_the_config_and_never_prints_tokens(correct, tmp_path, monkeypatch, capsys):
    for name, token in correct.tokens.items():
        monkeypatch.setenv(name.upper(), token)
    path = tmp_path / "authz.toml"
    path.write_text(
        f'''
url = "{correct.url}"
audience = "notes-api"
[tokens]
alice = "ALICE"
alice_billing = "ALICE_BILLING"
[[check]]
kind = "audience"
tool = "read_note"
args = {{ note_id = "n1" }}
allowed = "alice"
denied = "alice_billing"
marker = "budget"
''',
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.argv", ["mcp-authz-tester", str(path)])
    assert cli.main() == 0
    out = "".join(capsys.readouterr())
    assert "1 pass" in out
    assert not any(token in out for token in correct.tokens.values())


@pytest.mark.parametrize(
    ("scope", "expected"),
    [("billing:read", Verdict.INCONCLUSIVE), ("notes:read billing:read", Verdict.FAIL)],
)
def test_scopes_cannot_hide_a_missing_audience_check(scope, expected):
    with serve(["audience"]) as url:
        config = demo.config(url)
        other = mint("alice", scope, audience="billing-api")
        config = replace(config, tokens={**config.tokens, "alice_billing": other})
        assert verdicts(config)["audience"] is expected


def test_refusal_that_may_be_about_scopes_is_inconclusive(correct):
    other = mint("alice", "billing:read", audience="billing-api")
    config = replace(correct, tokens={**correct.tokens, "alice_billing": other})
    assert verdicts(config)["audience"] is Verdict.INCONCLUSIVE


def test_server_name_is_not_returned_data(correct):
    """Servers on the 2026-07-28 protocol put their name in every result."""
    named = replace(correct, checks=tuple(replace(c, marker="Notes") for c in correct.checks))
    got = verdicts(named)
    assert got["scope"] is got["cross_user"] is Verdict.INCONCLUSIVE


def rows(config: Config, kind: str) -> list[tuple[str, Verdict]]:
    return [(r.detail, r.verdict) for r in asyncio.run(run(config)) if r.check.kind == kind]


def test_policy_that_disagrees_with_the_server_never_passes(correct):
    add_note = replace(correct.tools[0], allow=("alice",))  # the server lets only bob add notes
    got = rows(replace(correct, checks=(), tools=(add_note, correct.tools[1])), "access")
    assert [v for _, v in got] == [Verdict.FAIL, Verdict.INCONCLUSIVE]


def test_dead_role_token_proves_nothing(correct):
    tokens = {**correct.tokens, "alice": mint("alice", "notes:read", ttl=-60)}
    config = replace(correct, tokens=tokens, checks=())
    assert verdicts(config) == {"coverage": Verdict.INCONCLUSIVE, "access": Verdict.INCONCLUSIVE}


def test_policy_naming_a_tool_the_server_does_not_have_is_inconclusive(correct):
    config = replace(correct, checks=(), tools=(*correct.tools, Tool("gone", (), None)))
    assert verdicts(config)["coverage"] is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("ttl", "scope", "expected"),
    [
        (-3600, "notes:read", Verdict.PASS),
        (-60, "notes:read", Verdict.INCONCLUSIVE),  # a server may allow for clock skew
        (300, "notes:read", Verdict.INCONCLUSIVE),
        (-3600, "other", Verdict.INCONCLUSIVE),
    ],
)
def test_expired_token_row(correct, ttl, scope, expected):
    tokens = {**correct.tokens, "old": mint("alice", scope, ttl=ttl)}
    check = replace(correct.checks[3], denied="old")
    config = replace(correct, tokens=tokens, checks=(check,), roles=(), tools=())
    assert [v for _, v in rows(config, "token")] == [Verdict.PASS] * 3 + [expected]
