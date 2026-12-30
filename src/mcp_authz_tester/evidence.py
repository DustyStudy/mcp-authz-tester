"""What was tested and what it proved: JSON to keep with a release, Markdown for a job summary."""

from __future__ import annotations

import string
from datetime import UTC, datetime
from importlib.metadata import version
from typing import Any

from mcp_authz_tester.checks import Result, Verdict
from mcp_authz_tester.config import Config

NOT_TESTED = "NOT_TESTED"
_ESCAPE = str.maketrans({c: f"\\{c}" for c in string.punctuation})


def to_evidence(
    results: list[Result], config: Config, code: int, deployment: str = ""
) -> dict[str, Any]:
    """Holds no token, marker, argument or response text."""
    access = {(r.check.tool, r.check.denied): r for r in results if r.check.kind == "access"}
    policy = [
        {
            "tool": tool.name,
            "untested_reason": tool.untested or None,
            "roles": {
                role: {
                    "may_call": role in tool.allow,
                    "verdict": access[tool.name, role].verdict if tool.marker else NOT_TESTED,
                }
                for role in config.roles
            },
        }
        for tool in config.tools
    ]
    cells = [cell for tool in policy for cell in tool["roles"].values()]
    tested = [cell for cell in cells if cell["verdict"] in (Verdict.PASS, Verdict.FAIL)]
    return {
        "schema_version": 1,
        "tester_version": version("mcp-authz-tester"),
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "deployment": deployment or None,
        "server": config.url.partition("?")[0].partition("#")[0],
        "config_sha256": config.sha256,
        "deployed_tools_sha256": config.deployed_sha256 or None,
        "checks_exit_code": code,
        "totals": {v.lower(): sum(r.verdict is v for r in results) for v in Verdict},
        "policy_coverage": {
            "tools": len(policy),
            "tools_fully_tested": sum(
                all(cell in tested for cell in tool["roles"].values()) for tool in policy
            ),
            "permissions": len(cells),
            "permissions_tested": len(tested),
            "refusals_tested": sum(not cell["may_call"] for cell in tested),
        },
        "policy": policy,
        "results": [
            {
                "id": r.id,
                "kind": r.check.kind,
                "tool": r.check.tool,
                "allowed": r.check.allowed or None,
                "tested_as": r.check.denied or None,
                "line": r.check.line,
                "verdict": r.verdict,
                "reason": r.detail,
            }
            for r in results
        ],
    }


def to_markdown(evidence: dict[str, Any]) -> str:
    totals, cover = evidence["totals"], evidence["policy_coverage"]
    lines = [
        "## MCP authorization",
        "",
        ", ".join(f"{count} {verdict}" for verdict, count in totals.items()),
        "",
        f"- Server: {_cell(evidence['server'])}",
        f"- Deployment: {_cell(evidence['deployment'] or 'not given')}",
        f"- Config SHA-256: {evidence['config_sha256']}",
    ]
    if policy := evidence["policy"]:
        roles = list(policy[0]["roles"])
        lines += [
            "",
            "### Access policy",
            "",
            f"{cover['permissions_tested']} of {cover['permissions']} permissions tested, "
            f"{cover['refusals_tested']} of them refusals.",
            "",
            *_table(["Tool", *roles], [[t["tool"], *_permissions(t)] for t in policy]),
        ]
    rows = [[r["verdict"], r["kind"], r["tool"], r["reason"]] for r in evidence["results"]]
    lines += ["", "### Results", "", *_table(["Verdict", "Check", "Tool", "Reason"], rows)]
    return "\n".join(lines) + "\n"


def _permissions(tool: dict[str, Any]) -> list[str]:
    reason = f" ({tool['untested_reason']})" if tool["untested_reason"] else ""
    return [
        f"{'may call' if cell['may_call'] else 'must be refused'}: "
        + (f"not tested{reason}" if cell["verdict"] == NOT_TESTED else cell["verdict"])
        for cell in tool["roles"].values()
    ]


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    ruler = ["---"] * len(header)
    return [
        "| " + " | ".join(row) + " |"
        for row in (list(map(_cell, header)), ruler, *(list(map(_cell, row)) for row in rows))
    ]


def _cell(text: str) -> str:
    """Plain text: names from the server or the config must not become links or HTML."""
    return text.translate(_ESCAPE)
