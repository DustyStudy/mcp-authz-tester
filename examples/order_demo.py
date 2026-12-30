"""Test two rules about call order, on a strict server and on a weak one."""

import asyncio
import sys

from notes_server import mint
from order_server import REFUSAL, SESSION, serve

from mcp_authz_tester.checks import run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config, Sequence

C7 = {"customer": "c7"}


def _rule(
    rule: str,
    step: Check,
    tool: str,
    args: dict[str, str],
    marker: str,
    other_args: dict[str, str] | None = None,
) -> Sequence:
    check = Check("sequence", tool, "agent", "", marker, args, 1, REFUSAL, (step,))
    return Sequence(rule, check, bypass=True, other_args=other_args)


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
        {"customer": "c8"},
    ),
)


def config(url: str) -> Config:
    tokens = {"agent": mint("agent", "notes:read")}
    return Config(url, None, tokens, sequences=RULES, session_header=SESSION)


def main() -> int:
    codes = []
    for title, weak in (("Strict server", False), ("Weak server", True)):
        print(f"\n{title}")
        with serve(weak) as url:
            codes.append(report(asyncio.run(run(config(url)))))
    return 0 if codes == [0, 1] else 1


if __name__ == "__main__":
    sys.exit(main())
