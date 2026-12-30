"""Command line. Exit code: 0 all passed, 1 a check failed, 2 a check or the config is unusable."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from urllib.parse import urlsplit

from mcp_authz_tester.checks import Result, Verdict, run
from mcp_authz_tester.config import ConfigError, load


def report(results: list[Result]) -> int:
    for r in results:
        print(f"{r.verdict:<12}  {r.check.kind:<10}  {r.check.tool}: {r.detail}")
    count = {v: sum(r.verdict is v for r in results) for v in Verdict}
    print(", ".join(f"{n} {v.lower()}" for v, n in count.items()))
    return 1 if count[Verdict.FAIL] else 2 if count[Verdict.INCONCLUSIVE] else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="mcp-authz-tester", description=__doc__)
    parser.add_argument("config", type=Path, help="TOML file naming the server, tokens and checks")
    try:
        config = load(parser.parse_args().config)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    url = urlsplit(config.url)
    if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        print("warning: tokens will be sent over plain http", file=sys.stderr)
    return report(asyncio.run(run(config)))


if __name__ == "__main__":
    sys.exit(main())
