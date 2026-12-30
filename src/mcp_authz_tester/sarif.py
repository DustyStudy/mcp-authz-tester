"""Results as SARIF 2.1.0, so failures show up in GitHub code scanning."""

from __future__ import annotations

import hashlib
import json
from importlib.metadata import version
from pathlib import PurePath
from typing import Any

from mcp_authz_tester.checks import Result, Verdict

HELP = "https://github.com/DustyStudy/mcp-authz-tester#what-it-checks"
# id: (title, security severity, CWE). An inconclusive check keeps its rule, so that an outage
# does not close the alert of an earlier failure.
RULES = {
    "audience": ("Token audience check did not pass", "8.1", "cwe-863"),
    "scope": ("Tool scope check did not pass", "8.1", "cwe-862"),
    "cross_user": ("Per-user access check did not pass", "7.5", "cwe-639"),
    "token": ("Bad-token check did not pass", "9.1", "cwe-287"),
    "access": ("Access policy check did not pass", "8.1", "cwe-862"),
    "coverage": ("The access policy does not cover every tool", "5.3", "cwe-862"),
}


def to_sarif(results: list[Result], config: PurePath) -> dict[str, Any]:
    """Each alert points at the check in the config file, the only file the tester knows."""
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-authz-tester",
                        "version": version("mcp-authz-tester"),
                        "informationUri": HELP.partition("#")[0],
                        "rules": [_rule(*item) for item in RULES.items()],
                    }
                },
                "results": [_result(r, config) for r in results if r.verdict is not Verdict.PASS],
            }
        ],
    }


def _rule(rule_id: str, rule: tuple[str, str, str]) -> dict[str, Any]:
    title, severity, cwe = rule
    return {
        "id": rule_id,
        "shortDescription": {"text": title},
        "helpUri": HELP,
        "properties": {
            "tags": ["security", f"external/cwe/{cwe}"],
            "security-severity": severity,
        },
    }


def _result(result: Result, config: PurePath) -> dict[str, Any]:
    failed = result.verdict is Verdict.FAIL
    check = result.check
    # Several results can share one line, and an alert should survive edits above that line.
    identity = json.dumps(
        [check.kind, check.tool, check.args, check.allowed, check.denied], default=str
    )
    return {
        "partialFingerprints": {
            "primaryLocationLineHash": hashlib.sha256(identity.encode()).hexdigest()
        },
        "ruleId": check.kind,
        "level": "error" if failed else "warning",
        "message": {
            "text": f"{result.verdict}: {check.kind} check on {check.tool}: {result.detail}."
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": config.as_posix()},
                    "region": {"startLine": check.line},
                }
            }
        ],
    }
