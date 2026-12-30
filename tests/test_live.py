"""Against the real demo server over HTTP."""

import asyncio
from dataclasses import replace

import demo
import pytest
from notes_server import FLAWS, mint, serve

from mcp_authz_tester import cli
from mcp_authz_tester.checks import Verdict, run
from mcp_authz_tester.config import Config


def verdicts(config: Config) -> dict[str, Verdict]:
    return {r.check.kind: r.verdict for r in asyncio.run(run(config))}


@pytest.fixture(scope="module")
def correct():
    with serve() as url:
        yield demo.config(url)


@pytest.mark.parametrize("flaw", FLAWS)
def test_each_flaw_fails_only_its_own_check(flaw):
    with serve([flaw]) as url:
        got = verdicts(demo.config(url))
    assert got == {k: Verdict.FAIL if k == flaw else Verdict.PASS for k in FLAWS}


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
    used = [r for r in asyncio.run(run(config)) if name in (r.check.allowed, r.check.denied)]
    assert used and {r.verdict for r in used} == {Verdict.INCONCLUSIVE}


def test_server_down_and_wrong_tool_are_inconclusive(correct):
    down = replace(correct, url="http://127.0.0.1:9/mcp")
    assert set(verdicts(down).values()) == {Verdict.INCONCLUSIVE}
    typo = replace(correct, checks=tuple(replace(c, tool="nope") for c in correct.checks))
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
