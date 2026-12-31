import json
from dataclasses import replace
from hashlib import sha256

import demo
import pytest
from action_fixture import config_text
from notes_server import serve

from mcp_authz_tester import cli
from mcp_authz_tester.checks import Result, Verdict, _with_ids
from mcp_authz_tester.config import Check, Config, Tool
from mcp_authz_tester.evidence import to_evidence, to_markdown


def test_cli_writes_what_was_tested_and_no_secret(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    argv = ["x", "authz.toml", "--json", "out.json", "--summary", "out.md", "--deployment", "v7"]
    argv.append("--deployed-tools=tools.txt")
    (tmp_path / "tools.txt").write_bytes(b"add_note\nread_note\n")
    monkeypatch.setattr("sys.argv", argv)
    with serve() as url:
        tokens = demo.config(url).tokens
        for name, token in tokens.items():
            monkeypatch.setenv(name.upper(), token)
        (tmp_path / "authz.toml").write_text(config_text(url), encoding="utf-8")
        monkeypatch.setattr("sys.argv", [*argv, "--expect-url", url])
        assert cli.main() == 0
        written = (tmp_path / "out.json").read_text(encoding="utf-8")
        first = json.loads(written)
        monkeypatch.setattr("sys.argv", [*argv[:3], "missing/out.json", *argv[4:]])
        assert cli.main() == 2  # the other report is still written
        monkeypatch.setattr("sys.argv", [*argv, "--expect-url", ""])
        summary = (tmp_path / "out.md").read_text(encoding="utf-8")
        assert cli.main() == 2  # and a run that stops early leaves no old report
    assert not list(tmp_path.glob("out.*"))
    assert (first["deployment"], first["server"], first["checks_exit_code"]) == ("v7", url, 0)
    assert first["deployed_tools_sha256"] == sha256(b"add_note\nread_note\n").hexdigest()
    assert first["totals"] == {"pass": 9, "fail": 0, "inconclusive": 0}
    assert first["policy_coverage"] == {
        "tools": 2,
        "tools_fully_tested": 1,
        "permissions": 4,
        "permissions_tested": 2,
        "refusals_tested": 1,
    }
    assert first["policy"][0]["roles"]["alice"] == {"may_call": False, "verdict": "PASS"}
    assert first["policy"][1]["roles"]["bob"] == {"may_call": True, "verdict": "NOT_TESTED"}
    assert len({r["id"] for r in first["results"]}) == 9
    assert "must be refused\\: PASS" in summary and "2 of 4 permissions tested" in summary
    for secret in (*tokens.values(), "Q3 budget", "hello"):
        assert secret not in written + summary


@pytest.mark.parametrize("name", ["a|b", "[x](https://evil.example)", "<img src=x>", "`a`"])
def test_summary_shows_names_as_plain_text(name):
    check = Check("access", name, "r", "r", "m")
    config = Config("https://h/mcp?key=s", None, {}, (), ("r",), (Tool(name, ("r",), "m"),))
    evidence = to_evidence([Result(check, Verdict.PASS, name)], config, 0)
    assert evidence["server"] == "https://h/mcp"
    rows = [line for line in to_markdown(evidence).splitlines() if line.startswith("| ")]
    assert not any(name in row for row in rows)
    assert {row.replace("\\|", "").count("|") for row in rows} == {3, 5}


def test_inconclusive_is_not_counted_as_tested():
    tool = Tool("t", ("a",), "m")
    config = Config("https://h/mcp", None, {}, (), ("a", "b"), (tool,))
    found = [
        Result(Check("access", "t", "a", role, "m"), verdict, "")
        for role, verdict in (("a", Verdict.PASS), ("b", Verdict.INCONCLUSIVE))
    ]
    cover = to_evidence(found, config, 2)["policy_coverage"]
    assert (cover["permissions"], cover["permissions_tested"]) == (2, 1)
    assert (cover["refusals_tested"], cover["tools_fully_tested"]) == (0, 0)


def test_ids_are_distinct_and_survive_harmless_edits():
    def ids(*checks_):
        return [r.id for r in _with_ids([Result(c, Verdict.PASS, "") for c in checks_])]

    one, two = (Check("scope", "t", "a", "b", m, {"x": 1, "y": 2}) for m in ("m1", "m2"))
    assert len(set(ids(one, two))) == 2
    assert ids(one) == ids(replace(one, args={"y": 2, "x": 1}, line=9))
    row = Check("access", "t", "a", "b", "m")
    assert ids(row) == ids(replace(row, allowed="c"))


def test_empty_summary_path_means_no_summary(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["x", "authz.toml", "--summary", ""])
    monkeypatch.setattr(cli, "load", lambda *_: Config("https://h/mcp", None, {}))
    assert cli.main() == 0
