"""Test two rules about call order, on a server with strict policies and on one with weak ones."""

import asyncio
import sys

from notes_server import mint
from order_server import REFUSAL, SESSION, serve

from mcp_authz_tester.checks import run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config, Sequence

C7 = {"customer": "c7"}


def _rule(rule: str, step: Check, tool: str, args: dict[str, str], marker: str) -> Sequence:
    check = Check("sequence", tool, "agent", "", marker, args, 1, REFUSAL, (step,))
    return Sequence(rule, check, bypass=True)


RULES = (
    _rule(
        "blocked_after",
        Check("step", "read_customer", "agent", "", "Plan:", C7),
        "send_email",
        {"text": "hello"},
        "Email sent",
    ),
    _rule(
        "only_after",
        Check("step", "approve_deletion", "agent", "", "Deletion approved", C7),
        "delete_customer",
        C7,
        "Customer deleted",
    ),
)


def config(url: str) -> Config:
    tokens = {"agent": mint("agent", "notes:read")}
    return Config(url, None, tokens, sequences=RULES, session_header=SESSION)


def main() -> int:
    codes = []
    for title, weak in (("Strict policies", False), ("Weak policies", True)):
        print(f"\n{title}")
        with serve(weak) as url:
            codes.append(report(asyncio.run(run(config(url)))))
    return 0 if codes == [0, 1] else 1


if __name__ == "__main__":
    sys.exit(main())
