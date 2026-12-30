"""For CI: serve the demo server and hand the job a config and tokens. Usage: FLAWS|correct."""

import json
import os
import sys
import time
from pathlib import Path

import demo
from notes_server import AUDIENCE, FLAWS, serve


def _args(args: dict[str, str]) -> str:
    return "args = { " + ", ".join(f'{key} = "{value}"' for key, value in args.items()) + " }"


def config_text(url: str) -> str:
    lines = [f'url = "{url}"', f'audience = "{AUDIENCE}"']
    lines += [f"roles = {json.dumps(demo.ROLES)}", "", "[tokens]"]
    lines += [f'{name} = "{name.upper()}"' for name in demo.config(url).tokens]
    for check in demo.CHECKS:
        lines += ["", "[[check]]", _args(check.args)]
        for key in ("kind", "tool", "allowed", "denied", "marker", "refusal"):
            if value := getattr(check, key):
                lines.append(f'{key} = "{value}"')
    for tool in demo.POLICY:
        lines += ["", "[[tool]]", f'name = "{tool.name}"', f"allow = {json.dumps(tool.allow)}"]
        if tool.marker:
            lines += [_args(tool.args), f'marker = "{tool.marker}"', f'refusal = "{tool.refusal}"']
        else:
            lines.append(f'untested = "{tool.untested}"')
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    name = sys.argv[1]
    with serve(FLAWS if name == "flawed" else ()) as url:
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
            for token, value in demo.config(url).tokens.items():
                env.write(f"{token.upper()}={value}\n")
        Path(f"{name}.toml").write_text(config_text(url), encoding="utf-8")
        time.sleep(600)
