# Changelog

What changed in each release, and what to do when you upgrade.

## v0.5.0 (2027-01-02)

Security fixes. Each one below could give a `PASS` that proved nothing, unless it says otherwise.

- **Direct calls.** If a server refuses a token while the tester connects, `audience` and `token` checks now also call the tool without connecting. A server that checks the token only while connecting gets a `FAIL`.
- **Connections** are kept open for the calls of one user and never shared between two, which saves much of the time that the extra calls take. Against a remote server, a `token` check can still take about twice as long as in v0.4.0.
- **Token values.** A token with quotes, spaces or a `Bearer` prefix stops the run with exit code 2. A JWT with stray characters or a repeated claim is not read as a JWT.
- **Audience tokens.** Both tokens must have the same key ID and algorithm, the denied one must not be for Microsoft Graph, and `scope` and `scp` both count. An `exp` or `nbf` written as text is compared too, and an unusable one counts as expired.
- **Repeated tries.** When `other_args` or a made-up token is tried a second time, that try must be refused as well.
- **Refusal text.** Error texts that the MCP client writes itself, such as "Not Found" for an HTTP 404, no longer count as `refusal`.
- **Second try.** After the allowed call has worked, every refused token makes its call once more, and a server that now lets it through gets a `FAIL`. For a check with `effect`, the data is read back again too. This finds a sign-in or a result that is cached for everyone. Before, only made-up tokens were tried again.
- **Older protocol versions.** `audience` and `token` checks also try the tool as an older client would, because a server may check the token only for the newest version. If the server refuses the token while the tester connects, a direct call that gets a redirect or an unclear error no longer counts as a refusal. For `audience`, an HTTP 403 on any of these ways doesn't either. An HTTP 429 or 503 never does.
- **Unsigned tokens** are tried in four forms, because some servers block only the exact text `none` or only an empty signature. The altered token is also tried with its signature left out.
- **Expired and audience tokens.** The expired token must be for the same user as the allowed one. Tokens that differ in type (`typ`) give `INCONCLUSIVE` when the denied one is refused.
- **Coverage** is `INCONCLUSIVE` if a role's token has expired.
- **Markers** are also found in the names of structured content, in the body of an HTTP error, as a JSON number, and in HTML or JSON that is escaped inside a text.
- **CI commands.** A tool name from the server is printed without brackets, because GitHub and Azure Pipelines run `##[command]` or `##vso[command]` anywhere in a line.
- **Output files.** A path that is also the config or the list of deployed tools is refused, where it used to delete that file. An old report that can't be deleted is emptied.
- **Action.** A `PYTHONPATH` of the job can no longer replace the build backend during the install. Each use writes its reports to a new folder, and `category` keeps the alerts of several servers apart.
- **Large responses** are cut off at 16 MB, and compressed ones are not unpacked, and the cursors of a tool list count too, so a server can't exhaust the memory.
- **Token parts** in tool names are hidden, not only whole tokens. `--expect-url` is compared before any token is read.
- An altered opaque token is never the same hex value in capitals, which gave a wrong `FAIL`.

Existing config files work unchanged, and check IDs stay the same. Some results that were a `PASS` can now be `INCONCLUSIVE`; the reason says what to change.

## v0.4.0 (2026-12-30)

- **Deployed tools.** `--deployed-tools FILE`, or `deployed-tools` in the Action, compares the access policy with the names of the tools you deployed, so `coverage` also finds a tool that is hidden from every role. See [Deployed tools](README.md#deployed-tools).
- **Approval reuse.** `other_args` on an `only_after` rule tests that approving one action doesn't allow another, such as deleting a different customer. See [Call order](README.md#call-order).

Existing config files work unchanged, and check IDs stay the same.

## v0.3.0 (2026-12-30)

- **Token identity.** `[claims.NAME]` lists claims a token must have, such as `sub` or a tenant. If one doesn't match, the run stops with exit code 2 before any call. See [Test your server](README.md#test-your-server).
- **Denied writes.** `effect` on a `[[tool]]` entry, or on a `scope` or `cross_user` check, reads the data back after a denied call and fails if the call took effect anyway. See [Denied writes](README.md#denied-writes).
- **Tested with** trimrag: a refused upload left nothing behind, checked with tokens from Keycloak.

Existing config files work unchanged, and check IDs stay the same.

## v0.2.0 (2026-12-30)

- **Call order.** `[[sequence]]` tests that a tool works only after another one, or is blocked after it. With `bypass`, it also tries a new session, or a call made before the approval has answered. See [Call order](README.md#call-order).
- **Session header.** `session_header` names a header that gets a new random ID on every connection, for servers that keep history per session.

Existing config files work unchanged, and check IDs stay the same.

## v0.1.0 (2026-12-30)

First release: a command-line tool and a GitHub Action that call a running MCP server with your test tokens and report whether it enforces who may do what.

- **Six checks.** `audience`, `token`, `scope` and `cross_user` test the calls you choose. `access` and `coverage` test an [access policy](README.md#access-policy) that lists who may use each tool.
- **No pass without proof.** The call that must be refused goes first, and the allowed call must then work. Anything unproven is `INCONCLUSIVE`, which never exits 0. Set `refusal` to also check why a call was refused.
- **GitHub Action.** Failures become code scanning alerts, and the job summary shows each tool and role.
- **Destination lock.** `--expect-url`, or `expected-url` in the Action, stops the run before any token is sent if the config names another URL. Redirects are never followed.
- **Evidence.** `--json` writes a report of what was tested and what earned each `PASS`, without tokens or response text. `--summary` writes the same as Markdown.
- **Tested with** FastMCP, mcp-toolkit and trimrag, using tokens from Keycloak. See the [results](README.md#tested-with).

It needs Python 3.12 or newer and supports MCP over Streamable HTTP, not stdio. The rest is under [Limits](README.md#limits). Before 1.0, a minor release may change the config format or the output.
