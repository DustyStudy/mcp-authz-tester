import json
from pathlib import PurePosixPath, PureWindowsPath

import demo
from action_fixture import config_text
from notes_server import FLAWS, serve

from mcp_authz_tester import cli
from mcp_authz_tester.checks import Result, Verdict
from mcp_authz_tester.config import Check
from mcp_authz_tester.sarif import RULES, to_sarif


def results(document):
    return document["runs"][0]["results"]


def test_cli_writes_one_alert_per_failure_at_its_check(tmp_path, monkeypatch):
    with serve(FLAWS) as url:
        text = config_text(url)
        tokens = demo.config(url).tokens
        for name, token in tokens.items():
            monkeypatch.setenv(name.upper(), token)
        (tmp_path / "authz.toml").write_text(text, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("sys.argv", ["x", "authz.toml", "--sarif", "out.sarif"])
        assert cli.main() == 1
    written = (tmp_path / "out.sarif").read_text(encoding="utf-8")
    alerts = results(json.loads(written))
    rules = ["audience", "scope", "cross_user", "token", "token", "coverage", "access"]
    assert [(a["ruleId"], a["level"]) for a in alerts] == [(rule, "error") for rule in rules]
    lines = [n for n, line in enumerate(text.splitlines(), 1) if line in ("[[check]]", "[[tool]]")]
    headers = [*lines[:4], lines[3], lines[4], lines[4]]
    assert len({a["partialFingerprints"]["primaryLocationLineHash"] for a in alerts}) == 7
    places = [a["locations"][0]["physicalLocation"] for a in alerts]
    assert [p["region"]["startLine"] for p in places] == headers
    assert {p["artifactLocation"]["uri"] for p in places} == {"authz.toml"}
    monkeypatch.setattr("sys.argv", ["x", "authz.toml", "--sarif", "missing/out.sarif"])
    with serve() as url:  # a report that can't be written is never a success
        (tmp_path / "authz.toml").write_text(config_text(url), encoding="utf-8")
        assert cli.main() == 2
    assert not any(token in written for token in tokens.values())


def test_pass_gives_no_alert_and_inconclusive_a_warning():
    check = Check("scope", "t", "a", "b", "m", line=7)
    found = [Result(check, v, "d") for v in (Verdict.PASS, Verdict.INCONCLUSIVE)]
    document = to_sarif(found, PureWindowsPath("ci\\authz.toml"))
    [alert] = results(document)
    assert (alert["ruleId"], alert["level"]) == ("scope", "warning")
    assert alert["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ci/authz.toml"
    assert {r["id"] for r in document["runs"][0]["tool"]["driver"]["rules"]} == set(RULES)
    assert results(to_sarif(found[:1], PurePosixPath("a.toml"))) == []
