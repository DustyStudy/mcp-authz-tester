---
name: verify
description: Check a change to mcp-authz-tester by running the tester against local demo MCP servers, one correct and one with planted flaws, and with unusable input. Use after changing anything under src/, examples/, tests/action_fixture.py or action.yml, before opening a PR.
---

# Verify a change

Run the tester the way a user would and show the real output and exit codes. Both sides matter: a correct server must pass, a flawed one must fail, and anything the tester cannot check must never exit 0.

Run from the repo root in one shell, on Linux or in Git Bash. Everything stays on 127.0.0.1 with throwaway tokens. Only the install needs the network. Never point the tester at a server you were not asked to test.

## Install

Needs Python 3.12 or newer. Skip if `python -c "import mcp_authz_tester, pytest, ruff"` already works.

```bash
v=$(mktemp -d); python -m venv "$v/venv"
. "$v/venv/bin/activate" 2>/dev/null || . "$v/venv/Scripts/activate"
python -m pip install --require-hashes -r requirements-dev.txt                   # exit 0
python -m pip install --no-deps --no-build-isolation .                           # exit 0
```

## Use this checkout

```bash
export PYTHONPATH="$PWD/src"   # otherwise the installed copy runs, without your change
python -c "import mcp_authz_tester as m; print(m.__file__)"   # must be inside this checkout
```

## The demos (`checks.py`, `examples/`)

```bash
python examples/demo.py         # correct: "9 pass, 0 fail"; flawed: "2 pass, 7 fail"; exit 0
python examples/order_demo.py   # strict: "5 pass, 0 fail"; weak: "2 pass, 3 fail"; exit 0
```

Each exits 0 only if the good server passed and the bad one failed. Read the lines too: a check that changed verdict for the wrong reason can keep the totals.

## The command line (`cli.py`, `config.py`)

Serve a demo server, then give the tester a config file and tokens, as a user does.

```bash
R=$PWD; t=$(mktemp -d); cd "$t"
serve() {   # serve correct|flawed: writes $1.toml and loads that server's tokens
  GITHUB_ENV="$t/$1.env" PYTHONPATH="$R/examples" python "$R/tests/action_fixture.py" "$1" >"$1.log" 2>&1 & srv=$!
  for _ in $(seq 60); do [ -f "$1.toml" ] && break; sleep 0.5; done
  set -a; . "./$1.env"; set +a
}
try() { python -m mcp_authz_tester.cli "$@"; echo "exit $?"; }

serve correct
try correct.toml --json evidence.json                  # 9 pass, exit 0
grep -c eyJ evidence.json                              # 0: no token in the report
printf 'add_note\nread_note\nhidden_tool\n' > hidden.txt
try correct.toml --deployed-tools hidden.txt           # FAIL coverage 'hidden_tool', exit 1
try correct.toml --expect-url http://127.0.0.1:1/mcp   # "no token was sent", exit 2
env -u BOB python -m mcp_authz_tester.cli correct.toml; echo "exit $?"   # names the missing variable, exit 2
try missing.toml                                       # "cannot read missing.toml", exit 2
kill $srv

serve flawed
try flawed.toml                                        # 2 pass, 7 fail, exit 1
kill $srv; cd "$R"
```

Then try what your change is about with your own config or server behavior (a refusal with the wrong text, a malformed reply, an expired token) and confirm it is not a `PASS`.

## Not checked here

- `action.yml`: the `Action` job in `.github/workflows/ci.yml` runs it against these demo servers.
- `lab/` (Keycloak and third-party MCP servers, needs Docker): CI does not run it. Follow "Tested with" in the README if your change affects those results.
- shellcheck, security scans and static analysis: the `Check`, `scan` and `sast` jobs.

## Report

Finish with `bash scripts/check.sh` (ruff and pytest; no output and exit 0 when all pass). Give the commands, their output and exit codes, and name anything you did not run.
