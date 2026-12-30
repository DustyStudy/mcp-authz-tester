# MCP Authorization Tester

**Check that your MCP server refuses the calls it should refuse.**

Signing users in is only half of MCP security. The server must also reject tokens issued for other services, enforce scopes on each tool, and keep one user out of another's data. This command-line tool makes those calls against your running server with your own test tokens and tells you which ones got through. It is for teams that run an MCP server behind OAuth.

[Quick start](#quick-start) · [Test your server](#test-your-server) · [Results](#results) · [GitHub Action](#github-action) · [Tested with](#tested-with) · [Limits](#limits)

## Quick start

You need Python 3.12 or newer. The demo runs locally, with no account, API key or model.

```bash
git clone https://github.com/DustyStudy/mcp-authz-tester
cd mcp-authz-tester
pip install . uvicorn
python examples/demo.py
```

It tests a correct server, then the same server with three planted flaws:

```text
Correct server
PASS          audience    read_note: the call with the denied token 'alice_billing' got HTTP 401
PASS          scope       add_note: the call with the denied token 'alice' was refused by the tool
PASS          cross_user  read_note: the call with the denied token 'bob' was refused by the tool
3 pass, 0 fail, 0 inconclusive

Server with three planted flaws
FAIL          audience    read_note: the call with the denied token 'alice_billing' returned the marker
FAIL          scope       add_note: the call with the denied token 'alice' returned the marker
FAIL          cross_user  read_note: the call with the denied token 'bob' returned the marker
0 pass, 3 fail, 0 inconclusive
```

## What it checks

| Check | Question | OWASP |
| --- | --- | --- |
| `audience` | Does the server accept a token issued for a different service? The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) forbids it. | ASI03:2026 |
| `scope` | Can a user call a tool that needs a scope they don't have? | ASI02:2026, ASI03:2026 |
| `cross_user` | Can one user read another user's data by asking for it? | ASI03:2026, LLM02:2026 |

Every check makes the same tool call twice: first with a token that should be refused, then with one that should work. The second call proves the refusal was about access and not a typo or an outage. Going second also means a one-time action, such as an approval, is still available when the denied token tries it.

## Test your server

> [!WARNING]
> The tool makes real tool calls. Test only servers you are authorized to test, use test accounts, and pick calls that are safe to run twice.

1. Copy [`examples/authz.toml`](examples/authz.toml) and set your server's URL, tools and arguments.
2. Get the test tokens from your identity provider and put them in the environment variables the file names. Tokens never go in the file, and the tool never prints them.
3. Run it:

```bash
mcp-authz-tester authz.toml
```

`marker` is a piece of text that only a successful call returns, such as a phrase from the test user's note. It must not appear in the arguments, because refusals often repeat them.

## Results

| Verdict | Meaning |
| --- | --- |
| `PASS` | The allowed call worked and the denied one was refused. |
| `FAIL` | The denied call got through. |
| `INCONCLUSIVE` | The check proved nothing: the allowed call didn't work, a token had expired, the server returned an error, or the tokens don't fit the check. |

The exit code is 0 when every check passes, 1 when any fails, and 2 when any is inconclusive or the config is unusable, so a CI job never goes green on a check that didn't run.

## GitHub Action

Run the same checks after each deployment to a test environment. Each failure becomes a code scanning alert on its check in your config file, and the job fails.

```yaml
permissions:
  contents: read
  security-events: write # to upload the alerts

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: DustyStudy/mcp-authz-tester@<commit SHA>
    with:
      config: authz.toml
    env: # the variables that [tokens] in your config names
      ALICE_TOKEN: ${{ secrets.ALICE_TOKEN }}
      BOB_TOKEN: ${{ secrets.BOB_TOKEN }}
```

- Access tokens usually expire within the hour, so fetch fresh ones from your identity provider in an earlier step instead of storing them. An expired token gives `INCONCLUSIVE`, never `PASS`.
- Alerts need a public repository or GitHub Advanced Security. Without either, set `upload-sarif: "false"`: the job still fails, and the log shows the results.
- Workflows for pull requests from forks get no secrets, so the job fails there. Run it on pushes or deployments.

[`action.yml`](action.yml) lists every input and output. Other CI systems can run `mcp-authz-tester authz.toml --sarif results.sarif`.

## Tested with

The [lab](lab) runs Keycloak and three open-source MCP servers in Docker and tests each with tokens Keycloak issued:

| Server | `audience` | `scope` | `cross_user` |
| --- | --- | --- | --- |
| [FastMCP](https://github.com/PrefectHQ/fastmcp) 4.2.12, Keycloak provider, `audience` not set | FAIL | PASS | - |
| FastMCP 4.2.12, Keycloak provider, `audience` set | PASS | PASS | - |
| [mcp-toolkit](https://github.com/themonk-dev/mcp-toolkit), JWT strategy with a group policy | PASS | PASS | - |
| [trimrag](https://github.com/Kouzi99/trimrag) 0.1.0, per-document permissions | PASS | PASS | PASS |

The FAIL is a documented setting, not a defect: [FastMCP's guide](https://gofastmcp.com/integrations/keycloak) tells you to set `audience` in production. The tester shows whether a deployment did.

Each result covers only the calls in [`lab/run.py`](lab/run.py), on the pinned versions. To run it, with Docker and the package installed:

```bash
docker compose -f lab/compose.yaml up -d --build
python lab/run.py
docker compose -f lab/compose.yaml down -v
```

The lab uses throwaway passwords and listens on loopback only.

## Limits

- It tests the calls you list. It doesn't discover tools or guess which ones are sensitive.
- It supports MCP over Streamable HTTP, not stdio.
- `audience` needs JWT access tokens, because it has to confirm that only the audience differs. Opaque tokens give `INCONCLUSIVE`.
- A tool that fails for another reason, only for the denied user, looks the same as a refusal.
- It doesn't check whether your server forwards the user's token to other services. That can't be seen from outside.

## Development

```bash
pip install --require-hashes -r requirements-dev.txt
pip install --no-deps --no-build-isolation -e .
ruff check . && ruff format --check . && pytest
```

## License

[MIT](LICENSE)
