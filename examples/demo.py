"""Run the tester against a correct server, then against one with five planted flaws."""

import asyncio
import sys

from notes_server import AUDIENCE, FLAWS, mint, serve

from mcp_authz_tester.checks import run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config, Tool

NO_SCOPE = "needs the notes:write scope"  # only this refusal counts
CHECKS = (
    Check("audience", "read_note", "alice", "alice_billing", "budget", {"note_id": "n1"}),
    Check("scope", "add_note", "bob", "alice", "Note added", {"text": "hello"}, refusal=NO_SCOPE),
    Check(
        "cross_user", "read_note", "alice", "bob", "budget", {"note_id": "n1"}, refusal="No note"
    ),
    Check("token", "read_note", "alice", "", "budget", {"note_id": "n1"}),
)
ROLES = ("alice", "bob")
POLICY = (
    Tool("add_note", ("bob",), "Note added", {"text": "hello"}, refusal=NO_SCOPE),
    Tool("read_note", ("alice", "bob"), None, untested="covered by the cross_user check"),
)


def config(url: str) -> Config:
    tokens = {
        "alice": mint("alice", "notes:read"),
        "alice_billing": mint("alice", "notes:read", audience="billing-api"),
        "bob": mint("bob", "notes:read notes:write"),
    }
    return Config(url, AUDIENCE, tokens, CHECKS, ROLES, POLICY)


def main() -> int:
    codes = []
    for title, flaws in (("Correct server", ()), ("Server with five planted flaws", FLAWS)):
        print(f"\n{title}")
        with serve(flaws) as url:
            codes.append(report(asyncio.run(run(config(url)))))
    return 0 if codes == [0, 1] else 1


if __name__ == "__main__":
    sys.exit(main())
