# MCP Authorization Tester

[![CI](https://github.com/DustyStudy/mcp-authz-tester/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/mcp-authz-tester/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/mcp-authz-tester/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/mcp-authz-tester)

**Write down who may call which tool, and prove on every release that your MCP server enforces it.**

Signing users in is only half of MCP security. The server must also reject tokens issued for other services, enforce scopes on each tool, and keep one user out of another's data. This command-line tool makes those calls against your running server with your own test tokens and tells you which ones got through. It is for teams that run an MCP server behind OAuth.

[Quick start](#quick-start) · [Test your server](#test-your-server) · [Access policy](#access-policy) · [Denied writes](#denied-writes) · [Call order](#call-order) · [Results](#results) · [Evidence](#evidence) · [GitHub Action](#github-action) · [Tested with](#tested-with) · [Limits](#limits)

**What's new:** v0.5.0 finds more servers that let a refused token through: every refused token gets a [second try](#what-it-checks) after the allowed call, and `audience` and `token` checks also call the tool as an older client would and without connecting first. Some results that were a `PASS` can now be `INCONCLUSIVE`. See the [changelog](CHANGELOG.md).

A 108-second film (narrated):

https://github.com/user-attachments/assets/31483f7d-b674-4036-94a0-6d8646f95d1f

<details>
<summary>Transcript</summary>

When an AI assistant works for you, it carries a token. The token says who you are. Alice can look up invoices. That's
her job. Approving payments is not. But it worked. She signed in correctly. The server just never asked what she's
allowed to do.

MCP servers give AI assistants their tools. This proves that yours says no, when it should.

First, you write down who may use each tool. Then it makes the real calls, as every role. For each tool, the refusals go
first. Alice's payment goes through. That's a fail. So you fix the server, and run it again. This time, she's turned
away.

But a call can also fail because something broke. That isn't security. It's luck. So tell it the refusal you expect.
Then a random error won't pass.

Next, tokens no server should take. None at all. Altered. Unsigned. Or made for another service.

Then one day, someone adds a tool. And nobody decided who may use it. In CI, that fails the build, until somebody does.

It's been run against three open source MCP servers, with real sign-in tokens. It only tests the calls you list. And it
can't find a tool that's hidden from every role.

Free, and open source. Don't hope it says no. Prove it.

The coins and slots are an illustration. The tester results come from real runs at commit 76e000a, against a small
example server built for the film. The three open-source servers are the ones under [Tested with](#tested-with). Since v0.4.0, a list of [deployed tools](#deployed-tools) also finds a tool that is hidden from every role.

</details>

## Quick start

You need Python 3.12 or newer. The demo runs locally, with no account, API key or model.

```bash
git clone https://github.com/DustyStudy/mcp-authz-tester
cd mcp-authz-tester
pip install . uvicorn
python examples/demo.py
```

It tests a correct server, then the same server with five planted flaws:

```text
Correct server
PASS          audience    read_note: the call with the denied token 'alice_billing' got HTTP 401
PASS          scope       add_note: the call with the denied token 'alice' was refused with the expected text
PASS          cross_user  read_note: the call with the denied token 'bob' was refused with the expected text
PASS          token       read_note: the call with no token got HTTP 401
PASS          token       read_note: the call with an altered token got HTTP 401
PASS          token       read_note: the call with an unsigned token (alg none) got HTTP 401
PASS          coverage    tools/list: the policy lists every tool offered to its roles (2), with 1 refusal to test. Listed as untested: 'read_note'
PASS          access      add_note: 'alice' is not allowed, and the call was refused with the expected text
PASS          access      add_note: 'bob' is allowed, and the call returned the marker
9 pass, 0 fail, 0 inconclusive

Server with five planted flaws
FAIL          audience    read_note: the call with the denied token 'alice_billing' returned the marker
FAIL          scope       add_note: the call with the denied token 'alice' returned the marker
FAIL          cross_user  read_note: the call with the denied token 'bob' returned the marker
PASS          token       read_note: the call with no token got HTTP 401
FAIL          token       read_note: the call with an altered token returned the marker
FAIL          token       read_note: the call with an unsigned token (alg none) returned the marker
FAIL          coverage    tools/list: the policy does not list 1: 'export_notes'
FAIL          access      add_note: 'alice' is not allowed, and the call returned the marker
PASS          access      add_note: 'bob' is allowed, and the call returned the marker
2 pass, 7 fail, 0 inconclusive
```

## What it checks

| Check | Question | OWASP |
| --- | --- | --- |
| `audience` | Does the server accept a token issued for a different service? The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) forbids it. | ASI03:2026 |
| `token` | Does it accept no token, an altered one, an unsigned one (`alg: none`) or an expired one? | ASI03:2026 |
| `scope` | Can a user call a tool that needs a scope they don't have? | ASI02:2026, ASI03:2026 |
| `cross_user` | Can one user read another user's data by asking for it? | ASI03:2026, LLM02:2026 |
| `access` | Can each role call only the tools your [access policy](#access-policy) gives it? | ASI02:2026, ASI03:2026 |
| `coverage` | Does the server offer, or did you [deploy](#deployed-tools), a tool that your policy doesn't list? | ASI02:2026 |
| `sequence` | Can a user make calls in an order your [call order rules](#call-order) forbid? | ASI02:2026 |

Each `audience`, `scope` and `cross_user` check makes the same tool call with a token that should be refused, then with one that should work. The second call proves the refusal was about access and not a typo or an outage. Going second also means a one-time action, such as an approval, is still available when the denied token tries it. Then the denied token tries once more, because a server may now have the allowed user's sign-in or result in a cache. `token` and `access` checks do the same.

## Test your server

> [!WARNING]
> The tool makes real tool calls. Test only servers you are authorized to test, use test accounts, and pick calls that are safe to repeat.

1. Copy [`examples/authz.toml`](examples/authz.toml) and set your server's URL, tools and arguments.
2. Get the test tokens from your identity provider and put them in the environment variables the file names. Tokens never go in the file, and the tool never prints their values. From the server's replies it reports only status codes, MCP error codes and the names of tools your policy doesn't list.
3. Run it:

```bash
mcp-authz-tester authz.toml
```

`marker` is a piece of text that only a successful call returns, such as a phrase from the test user's note. It must not appear in the tool name or the arguments, because refusals often repeat them.

`refusal` is a piece of text that only an authorization error returns, such as `"needs the notes:write scope"`. It is optional for `scope` and `cross_user` checks and `[[tool]]` entries, and worth setting: without it, any tool error counts as a refusal, also one from a broken test record. With it, only an error with that text or an HTTP 403 does.

For the `audience` check, the denied token needs a different `aud` and every scope the allowed token has. Otherwise the server could be refusing it for its scopes. Both tokens must also be signed with the same key and algorithm, and have the same type (`typ`).

A `token` check needs only one working token. It makes the other tokens from it. Add `expired = "name"` to also test a JWT that expired more than five minutes ago. Use one of the same user, signed with the current key, or the server may refuse it for something else. For opaque tokens, only the missing and the altered token are tested.

A token for the wrong user can make a refusal look right. Say who each token must be for, and the run stops before any call if one is not:

```toml
[claims.alice]                  # a name from [tokens]
sub = "alice"
tenant = "acme"

[claims.bob]
sub = "bob"
"https://example.com/org" = "acme" # quote a name with dots or colons
```

List every token, above all the ones that must be refused, because one without an entry is not compared. If you test with several issuers, add `iss`. Each claim must have exactly that value, or be a list that holds it. This works for JWTs and top-level claims only. It catches a mix-up in your pipeline and doesn't verify the signature. Error messages name the claim, never its value.

## Access policy

List your roles and who may call each tool. Every role that isn't in `allow` must be refused.

```toml
roles = ["alice", "bob"]        # names from [tokens]

[[tool]]
name = "add_note"
allow = ["bob"]
args = { text = "hello" }       # a call every allowed role can make, and that is safe to repeat
marker = "Note added"
refusal = "needs the notes:write scope"

[[tool]]
name = "delete_all_notes"
allow = []
untested = "destructive"        # listed, but never called
```

`coverage` fails when the server offers any role a tool that has no `[[tool]]` entry, so a new tool can't ship until someone decides who may call it. Tools marked `untested` are named in the output, because nothing proves who can call them.

`--summary FILE` writes a Markdown report that shows each tool and role, with the ones that weren't tested. See [Evidence](#evidence).

### Deployed tools

A server can hide a tool from every role and still run it when called. `coverage` can't see such a tool, unless you say what you deployed. Export the names from your build or your infrastructure code, one on each line, and compare them:

```bash
jq -r '.tools[].name' tools.json > deployed-tools.txt   # if you have them as JSON
mcp-authz-tester authz.toml --deployed-tools deployed-tools.txt
```

- `FAIL`: a deployed tool has no `[[tool]]` entry.
- `INCONCLUSIVE`: the server offers a tool that the list lacks, so the list is out of date. Or the policy lets a role call a tool that the server offers to none.
- `PASS`: the policy covers both. A deployed tool may be hidden from every role only if its entry has `allow = []`. The output names such tools, up to 20.

Don't take the list from `tools/list`, which hides the same tools. This check compares names. It doesn't call a tool with `allow = []`, so it can't show that a hidden one is out of reach. The option takes one file, so join several lists first.

## Denied writes

A server can answer "denied" after it has already done the work. Add `effect` to a `[[tool]]` entry, or to a `scope` or `cross_user` check, and the tester reads the data back:

```toml
[[tool]]
name = "add_note"
allow = ["bob"]
args = { text = "hello {unique}" }     # {unique} becomes a new ID for every call
marker = "Note added"
refusal = "needs the notes:write scope"

[tool.effect]                          # [check.effect] for a [[check]]
token = "auditor"                      # a test user who sees what every user writes
tool = "list_notes"                    # a tool that only reads
args = {}
marker = "hello {unique}"              # text it returns only if the call took effect
wait = 5                               # seconds to wait before looking, 0 to 60, default 2
```

The tester makes the denied call, waits and looks. After the allowed calls it does so once more. If the change is there, the check is a `FAIL`, whatever the server answered. Each allowed call must then make a change that `auditor` can see after the same wait. Otherwise the result is `INCONCLUSIVE`, because not seeing a change would prove nothing.

- **Pick a reader who sees every user's data.** If the denied user's change lands where the reader can't look, the check can pass wrongly. It can't use the token of an allowed user, and it shouldn't be another token of one, because seeing your own change says nothing about anyone else's. The tester also looks as the denied user. If the server refuses that look, for any reason, the output says so, and only the reader's view counts.
- **Set `wait` longer than your slowest queue.** A change that shows up later is missed, and so is one that is gone again by then.
- The read must succeed whether or not the change is there, so use a list or a search and not a lookup that fails. If the tool returns only one page, the newest entries must be on it.
- The marker must be text that a refusal doesn't produce. An audit log that records denied attempts with their arguments would give a wrong `FAIL`.
- `effect` needs `refusal`, and a call that takes free text for `{unique}`. It can't test an approval or a deletion by ID alone, unless the call also takes a comment that you can read back.
- Every run leaves the records of the allowed calls in the test system.

## Call order

Some rules depend on what happened earlier: no email after customer data was read, no deletion before it was approved. A `[[sequence]]` entry tests that your server, or the policy engine in front of it, enforces such a rule.

```toml
# At the top of the file, only if your server reads a session ID from a header:
session_header = "x-amzn-bedrock-agentcore-policy-session-id"

[[sequence]]
rule = "blocked_after"          # or "only_after"
token = "agent"                 # a test user that no check, role or effect uses
steps = [{ tool = "read_customer", args = { customer = "c7" }, marker = "Plan:" }]
tool = "send_email"
args = { text = "hello" }
marker = "Email sent"
refusal = "denied by policy"    # required here
bypass = true                   # also try the way around, default false
```

| `rule` | Must be refused | Must work | The way around that `bypass` tries |
| --- | --- | --- | --- |
| `blocked_after` | the call after the steps | the call without them | the same call from a new session |
| `only_after` | the call without the steps | the call after them | the call while the last step is still running |

An approval should cover only what was approved. With `only_after`, `other_args` tests that:

```toml
[[sequence]]
rule = "only_after"
token = "agent2"
steps = [{ tool = "approve_deletion", args = { customer = "c7" }, marker = "Deletion approved" }]
tool = "delete_customer"
args = { customer = "c7" }
other_args = { customer = "c8" }  # approving c7 must not allow this
marker = "Customer deleted"
refusal = "denied by policy"
```

The tester runs the steps once, makes the call with `other_args` and expects the same kind of refusal as without the steps. Then it makes the approved call, which must work, and tries the other one again. Both tries must be refused that way. If the plain call without the steps gets through, the other one isn't tried.

- Pick a second record that exists, needs an approval of its own and has none, not even a pending request. Pick one you can lose: a server with this flaw really carries out the call.
- `marker` and `refusal` must fit both records. Pick a `refusal` text that only a missing approval returns. A "not found" with the same text would look like the rule.
- If an approval is good for one call and takes effect only after the step has answered, the check can pass wrongly.
- If the server cancels an approval after a wrong attempt, the result is `INCONCLUSIVE`, and the steps run once more to test the rule itself.
- `other_args` replaces `args`, so repeat every argument, also inside nested tables. Change one at a time, such as the amount or the recipient, because a `PASS` covers only the difference you tested. Each further difference needs its own `[[sequence]]` and test user.

The demo runs two such rules as [Dogwood](https://github.com/dogwood-policy/dogwood) policies in AWS's own engine, on your computer. The weak server blocks the plain attempt, but not the ways around it. It makes three mistakes. Its deletion policy accepts a request for approval, and an approval for any customer, which Dogwood's validation can't know is wrong. It also lets the caller choose the session that history is kept in:

```bash
pip install "dogwood-aws>=1.2,<2"
python examples/order_demo.py
```

```text
Strict server
PASS          sequence    send_email: the call after 'read_customer' was refused with the expected text
PASS          sequence    send_email: the call in a new session after 'read_customer' was refused with the expected text
PASS          sequence    delete_customer: the call without 'approve_deletion' first was refused with the expected text
PASS          sequence    delete_customer: the call before 'approve_deletion' answered was refused with the expected text
PASS          sequence    delete_customer: the call with other arguments after 'approve_deletion' was refused with the expected text
5 pass, 0 fail, 0 inconclusive

Weak server
PASS          sequence    send_email: the call after 'read_customer' was refused with the expected text
FAIL          sequence    send_email: the call in a new session after 'read_customer' returned the marker
PASS          sequence    delete_customer: the call without 'approve_deletion' first was refused with the expected text
FAIL          sequence    delete_customer: the call before 'approve_deletion' answered returned the marker
FAIL          sequence    delete_customer: the call with other arguments after 'approve_deletion' returned the marker
2 pass, 3 fail, 0 inconclusive
```

- **New session.** If the server keeps history per session and the caller picks the session ID, a new ID clears the history. That is how [temporal policies in Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-temporal.html#policy-temporal-security) work, so expect a `FAIL` there. It matters when the agent can choose the ID, and not when a service you trust sets it.
- **While the step is running.** This finds policies that count a request for approval as an approval. The step has to take between about two and 30 seconds. Outside that, the result is `INCONCLUSIVE`, so leave `bypass` out for quick tools. The tester gives the step half a second to reach the server. If the server records it later than that, the check can pass wrongly. If the server finishes the step but holds back its answer, a call that is allowed by then counts as a `FAIL`.
- With `session_header`, every connection the tester makes, for any check, sends a new random ID in that header. Steps and the call after them share a connection. Without it, and if the server gives the second connection no MCP session ID of its own, the new-session result is `INCONCLUSIVE`.
- Use test accounts that nothing else uses. If the server keeps history per user, calls from an earlier run can still count, and an `only_after` rule may then fail wrongly. The config is refused if a check, role or effect uses the same token, or if an earlier sequence calls one of the steps with it. If your rules affect each other through other tools, give each one its own test user.
- With several steps, `only_after` shows that the call needs something in the list, not that it needs every step or their order.
- For `blocked_after`, the call must work twice before the steps. A higher limit on the number of calls, refused with the same text, can still look like the rule. Pick a `refusal` text that only this rule returns if you can.

## Results

| Verdict | Meaning |
| --- | --- |
| `PASS` | The allowed call worked and the denied one was refused. For `coverage`, the policy lists every tool the server offers its roles, and every [deployed](#deployed-tools) one if you gave a list. |
| `FAIL` | The denied call got through or [took effect](#denied-writes), or the policy misses a tool. |
| `INCONCLUSIVE` | The check proved nothing: the allowed call didn't work or its [effect](#denied-writes) wasn't seen, a JWT had expired, the server turned the denied token away before the tool was called, the server returned an error, or the tokens don't fit the check. |

These replies count as a refusal:

- `audience`: only HTTP 401. A 403 says the token was accepted but lacks a permission.
- `audience` and `token`: if the server refuses the token while the tester connects, the tester also calls the tool directly, without connecting first. If it refuses only the call, the tester tries again as a client that knows older protocol versions. So one `token` check sends about 60 to 130 requests, one after another. If your server limits requests, the check can end as `INCONCLUSIVE`. If one of these calls works, the check is a `FAIL`.
- `token`: HTTP 401 or 403, a tool error or MCP error `-32602`.
- `scope`, `access` and `cross_user`: a tool error, HTTP 403 or MCP error `-32602`, in reply to the tool call. Other MCP error codes can also mean an outage, so they give `INCONCLUSIVE`.
- `sequence`: like `scope`, with `refusal` always set.
- With `refusal` set: only an error that holds that text, with any MCP error code, or HTTP 403. For `cross_user`, a normal result with the text counts too, because "not found" is often one. Without it, the output says `reason not checked` after a tool error.

The exit code is 0 when every check passes, 1 when any fails, and 2 when any is inconclusive or the config is unusable, so a CI job never goes green on a check that didn't run.

## Evidence

`--json FILE` writes a report to keep with each release. It answers what was tested, against which deployment, and what earned each `PASS`:

- the server, the `--deployment` ID you give, and the SHA-256 of the config file and of the list of deployed tools
- a verdict, a reason and a stable ID for every check
- for each tool in the policy, whether each role may call it, and the verdict, or `NOT_TESTED`
- how many permissions got a `PASS` or `FAIL`; an inconclusive one doesn't count as tested

It holds no tokens, markers, arguments or response text. It isn't signed, so store it where only your pipeline can write.

## GitHub Action

Run the same checks after each deployment to a test environment. Each failure becomes a code scanning alert on its check in your config file, and the job fails.

```yaml
permissions:
  contents: read
  security-events: write # to upload the alerts

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: DustyStudy/mcp-authz-tester@v0.5.0 # or the full commit SHA of the release
    with:
      config: authz.toml
      expected-url: ${{ vars.MCP_URL }}
      deployment: ${{ github.sha }} # what your pipeline deployed
    env: # the variables that [tokens] in your config names
      ALICE_TOKEN: ${{ secrets.ALICE_TOKEN }}
      BOB_TOKEN: ${{ secrets.BOB_TOKEN }}
```

- Access tokens usually expire within the hour, so fetch fresh ones from your identity provider in an earlier step instead of storing them. Mask each one with `echo "::add-mask::$TOKEN"` before you write it to `$GITHUB_ENV`, or later steps show it in the log. An expired JWT gives `INCONCLUSIVE`, never `PASS`.
- Releases are immutable, so a version tag such as `v0.5.0` never moves to other code.
- Alerts need a public repository or GitHub Advanced Security. Without either, set `upload-sarif: "false"`: the job still fails, and the log shows the results.
- To test more than one server, give each its own `category`, or the alerts of one replace the other's.
- An alert closes when its check passes again. An `INCONCLUSIVE` result, such as an outage, keeps it open.
- The upload step may warn about an "inconsistent fingerprint value". It is harmless: the tester sets its own fingerprints, so that each alert keeps following the same check.
- The job summary shows each tool and role. The `report-file` output is the path of the [evidence report](#evidence), to upload as an artifact. Give that step `if: always()`, so that failures are kept too.
- `deployed-tools` takes the path of a [list of deployed tools](#deployed-tools). An empty value is an error, so an unset variable can't skip the comparison.
- `expected-url` stops the run before any token is sent, unless the config names exactly that URL. Keep `MCP_URL` and the tokens in a [GitHub environment](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) that only your protected branch can use.
- Without `expected-url`, the config alone decides which variables are sent to which server, so anyone who can edit it can take the tokens. With it, someone who can edit the workflow file still can. Run the Action on pushes to a protected branch or on deployments, not on pull requests, and never with `pull_request_target` on a pull request's code.

[`action.yml`](action.yml) lists every input and output. Other CI systems can run `mcp-authz-tester authz.toml --sarif results.sarif --json evidence.json --expect-url "$MCP_URL"`.

## Tested with

The [lab](lab) runs Keycloak and three open-source MCP servers in Docker and tests each with tokens Keycloak issued:

| Server | `audience` | `token` | `access` and `coverage` | `cross_user` |
| --- | --- | --- | --- | --- |
| [FastMCP](https://github.com/PrefectHQ/fastmcp) 4.2.12, Keycloak provider, `audience` not set | FAIL | PASS | PASS | - |
| FastMCP 4.2.12, Keycloak provider, `audience` set | PASS | PASS | PASS | - |
| [mcp-toolkit](https://github.com/themonk-dev/mcp-toolkit), JWT strategy with a group policy | PASS | PASS | PASS | - |
| [trimrag](https://github.com/Kouzi99/trimrag) 0.1.0, per-document permissions | PASS | PASS | PASS | PASS |

On trimrag, the lab also tests a [denied write](#denied-writes): a refused upload doesn't show up in the list that an approver sees, while an allowed one does. On FastMCP, it uses a tool hidden from the only role in the policy: `coverage` passes without the list of [deployed tools](#deployed-tools) and fails with it.

The FAIL is a documented setting, not a defect: [FastMCP's guide](https://gofastmcp.com/integrations/keycloak) tells you to set `audience` in production. The tester shows whether a deployment did.

Each result covers only the calls in [`lab/run.py`](lab/run.py), on the pinned versions. To run it, with Docker and the package installed:

```bash
docker compose -f lab/compose.yaml up -d --build
python lab/run.py
docker compose -f lab/compose.yaml down -v
```

The lab uses throwaway passwords and listens on loopback only.

## Limits

- It tests the calls you list. `coverage` sees only the tools the server lists for your roles, so a tool that is hidden from all of them but still callable goes unnoticed, unless you give a list of [deployed tools](#deployed-tools). That list is only as complete as its source.
- Without [`effect`](#denied-writes), a verdict rests on the server's reply, so a call that was refused after it took effect gets a `PASS`. With it, a `PASS` means that the change you described was not in the place you named at the end of the wait. Other side effects go unnoticed, and `audience`, `token` and `sequence` checks can't use it.
- `sequence` tests only the order you write down. It can't tell why data would leave, and it doesn't try other tools that could do the same. On a live AgentCore gateway it was run with three rules and one Lambda target (30 December 2026, [lab/agentcore](lab/agentcore/README.md)).
- It supports MCP over Streamable HTTP, not stdio.
- It never follows a redirect, so that a token goes only to the URL in the config. If a check reports HTTP 307 or 308, use the final URL. Proxy variables such as `HTTPS_PROXY` apply to `https` URLs only.
- `audience` needs JWT access tokens, because it compares their issuer, audience and scopes. Opaque tokens give `INCONCLUSIVE`. It compares the key ID, algorithm and type but can't verify signatures, so use a denied token that works at its own service. With Microsoft Entra, don't use a token for Microsoft Graph, because no other service can verify it. Roles and custom permission claims are not compared.
- Without a [`claims`](#test-your-server) entry, the tester can't tell that a token is for the wrong user, and a refusal of that user can then count as a `PASS`.
- Without `refusal`, a tool that fails for another reason, only for the denied user, looks the same as a refusal. So does an expired opaque token if the server accepts it at first and rejects it inside the tool.
- Without `refusal`, `cross_user` passes when the denied call succeeds without the marker, because that is how a search hides another user's data. Pick a marker that is in the data itself. With `refusal`, a successful call whose text matches also passes, so use `scope`, a `[[tool]]` entry or `effect` for tools that change data.
- It looks for the marker in the tool's result, MCP error or HTTP error, not in log messages, in fields that MCP doesn't define or in a request for more input.
- It gives up on a response over 16 MB or a compressed one, which it never asks for. The result is then `INCONCLUSIVE`.
- `token` doesn't try tokens signed with another key, such as one that the token's own header names (`jwk`, `jku`, `x5u`, `kid`), or with your public key as an HMAC secret.
- It doesn't test whether a stolen MCP session ID works without a token.
- It hides a tool name that holds part of a token, but can't recognize a token that the server has encoded another way or split into short pieces.
- It doesn't check whether your server forwards the user's token to other services. That can't be seen from outside.

## Development

```bash
pip install --require-hashes -r requirements-dev.txt
pip install --no-deps --no-build-isolation .
ruff check . && ruff format --check . && pytest
```

Report security problems [privately](SECURITY.md).

## License

[MIT](LICENSE)
