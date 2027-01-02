"""Command line. Exit code: 0 all passed, 1 a check failed, 2 a check or the config is unusable."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import sys
from pathlib import Path
from urllib.parse import urlsplit

from mcp_authz_tester.checks import Result, Verdict, run
from mcp_authz_tester.config import ConfigError, add_deployed, load
from mcp_authz_tester.evidence import to_evidence, to_markdown
from mcp_authz_tester.sarif import to_sarif


def report(results: list[Result]) -> int:
    for r in results:
        print(f"{r.verdict:<12}  {r.check.kind:<10}  {r.check.tool}: {r.detail}")
    count = {v: sum(r.verdict is v for r in results) for v in Verdict}
    print(", ".join(f"{n} {v.lower()}" for v, n in count.items()))
    return 1 if count[Verdict.FAIL] else 2 if count[Verdict.INCONCLUSIVE] else 0


def _optional(value: str) -> Path | None:
    return Path(value) if value else None  # an unset variable, such as GITHUB_STEP_SUMMARY


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # a Windows pipe may not hold every character
        stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(prog="mcp-authz-tester", description=__doc__)
    parser.add_argument("config", type=Path, help="TOML file naming the server, tokens and checks")
    parser.add_argument("--sarif", type=Path, metavar="FILE", help="also write SARIF 2.1.0")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also write the evidence report")
    parser.add_argument(
        "--summary", type=_optional, metavar="FILE", help="also write it as Markdown"
    )
    parser.add_argument("--deployment", default="", metavar="ID", help="ID to put in the report")
    parser.add_argument(
        "--expect-url", metavar="URL", help="send no token unless the config names this exact URL"
    )
    parser.add_argument(
        "--deployed-tools",
        type=Path,
        metavar="FILE",
        help="also compare the policy with this list of tool names, one on each line",
    )
    options = parser.parse_args()
    outputs = [path for path in (options.sarif, options.json, options.summary) if path]
    inputs = [path.resolve() for path in (options.config, options.deployed_tools) if path]
    if any(path.resolve() in inputs for path in outputs):
        parser.error("an output file must not be the config or the list of deployed tools")
    for old in outputs:
        if old.is_file():  # or a run that stops early would leave the last run's report
            try:
                old.unlink()
            except OSError:  # a file that can be written may still not be deletable
                with contextlib.suppress(OSError):  # writing it will fail too, and say so
                    old.write_text("", encoding="utf-8")
    try:
        config = load(options.config, options.expect_url)
        if options.deployed_tools is not None:
            config = add_deployed(config, options.deployed_tools)
        if not options.deployment.isprintable():
            raise ConfigError("the deployment ID must not hold line breaks or control characters")
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    url = urlsplit(config.url)
    if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        print("warning: tokens will be sent over plain http", file=sys.stderr)
    # The MCP client logs parts of bad responses, and a server can echo the token in one.
    logging.disable(logging.CRITICAL)
    results = asyncio.run(run(config))
    code = report(results)
    evidence = to_evidence(results, config, code, options.deployment)
    written = True
    for path, document in (
        (options.sarif, json.dumps(to_sarif(results, options.config), indent=2)),
        (options.json, json.dumps(evidence, indent=2)),
        (options.summary, to_markdown(evidence)),
    ):
        try:
            if path:
                path.write_text(document, encoding="utf-8")
        except OSError as e:
            print(f"cannot write {path}: {e.strerror}", file=sys.stderr)
            written = False
    return code if written else code or 2


if __name__ == "__main__":
    sys.exit(main())
