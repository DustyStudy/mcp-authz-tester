import asyncio
import base64
import hashlib
import json
from pathlib import Path

import jwt
import pytest
from mcp import MCPError

from mcp_authz_tester import checks, cli
from mcp_authz_tester.checks import Reply, Result, Verdict, _failure, _verdict
from mcp_authz_tester.config import Check, Config, ConfigError, add_deployed, load

P, F, I = Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE  # noqa: E741


@pytest.mark.parametrize(
    ("reply", "audience", "scope", "cross_user"),
    [
        (Reply.EXPOSED, F, F, F),
        (Reply.LEAKED, F, F, F),
        (Reply.EMPTY, F, I, P),
        (Reply.REFUSED, I, P, P),
        (Reply.FORBIDDEN, I, P, P),
        (Reply.UNAUTHORIZED, P, I, I),
        (Reply.TURNED_AWAY, I, I, I),
        (Reply.ERROR, I, I, I),
    ],
)
def test_verdict_table(reply, audience, scope, cross_user):
    got = [_verdict(kind, reply) for kind in ("audience", "scope", "cross_user")]
    assert got == [audience, scope, cross_user]


@pytest.mark.parametrize(
    ("error", "status", "reply"),
    [
        (RuntimeError(), 401, Reply.UNAUTHORIZED),
        (RuntimeError(), 403, Reply.FORBIDDEN),
        (MCPError(-32602, "x"), 200, Reply.REFUSED),
        (MCPError(-32602, "x"), 400, Reply.REFUSED),
        (MCPError(-32602, "x"), 0, Reply.ERROR),  # made up by the client
        (MCPError(-32001, "x"), 200, Reply.ERROR),
        (MCPError(-32000, "x"), 200, Reply.ERROR),
        (MCPError(-32602, "note: marker"), 200, Reply.LEAKED),
        (MCPError(-32603, "x"), 200, Reply.ERROR),
        (MCPError(-32602, "x"), 500, Reply.ERROR),
        (MCPError(-32001, "x"), 429, Reply.ERROR),
        (RuntimeError(), 503, Reply.ERROR),
        (TimeoutError(), 200, Reply.ERROR),
    ],
)
def test_failures_are_classified(error, status, reply):
    assert _failure(error, status, Check("scope", "t", "a", "b", "marker"))[0] is reply


@pytest.mark.parametrize(("found", "code"), [([P], 0), ([P, I], 2), ([P, I, F], 1)])
def test_exit_code(found, code):
    check = Check("scope", "t", "a", "b", "m")
    assert cli.report([Result(check, v, "") for v in found]) == code


GOOD = """
url = "https://mcp.example.com/mcp"
[tokens]
a = "TOKEN_A"
b = "TOKEN_B"
[[check]]
kind = "scope"
tool = "t"
allowed = "a"
denied = "b"
marker = "done"
"""


@pytest.fixture
def write(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN_A", "secret-a")
    monkeypatch.setenv("TOKEN_B", "secret-b")

    def _write(text):
        path = tmp_path / "authz.toml"
        path.write_text(text, encoding="utf-8")
        return path

    return _write


def test_good_config_loads_and_hides_tokens(write):
    config = load(write(GOOD))
    assert config.tokens == {"a": "secret-a", "b": "secret-b"}
    assert "secret" not in repr(config)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('kind = "scope"', 'kind = "audience"', "top-level audience"),
        ('kind = "scope"', 'kind = "other"', "kind must be"),
        ('tool = "t"', 'tool = "t"\ntol = "x"', "unknown key 'tol'"),
        ('denied = "b"', 'denied = "pasted-secret-value"', "must be names from"),
        ('tool = "t"', 'tool = "well-done"', "tool name"),
        ('tool = "t"', 'tool = "t\\n::error::x"', "line breaks"),
        ("https://", "https://user:pw@", "without a user name"),
        ("https://mcp.example.com", "http://[::1", "url must be"),
        ('marker = "done"', "x = " + "[" * 5000, "cannot read"),
        ('denied = "b"', 'denied = "a"', "same token"),
        ('marker = "done"', 'marker = "done"\nargs = { x = "done" }', "marker must not"),
        ('marker = "done"', "", "marker must be"),
        ('marker = "done"', "marker = 'a \"b\"'\nargs = { x = 'a \"b\"' }", "marker must not"),
        (
            'marker = "done"',
            'marker = "done"\nargs.' + ".".join("a" * 3000) + " = 1",
            "nested|cannot read",
        ),
        ("https://", "ftp://", "url must be"),
        ('b = "TOKEN_B"', '"b\\nc" = "TOKEN_B"', "token names"),
        ('marker = "done"', 'marker = "done"\nrefusal = ""', "refusal must be"),
        ('marker = "done"', 'marker = "done"\nrefusal = "not done"', "hold each other"),
        (
            'marker = "done"',
            'marker = "done"\nrefusal = "t"',
            "refusal must not appear in the tool",
        ),
        (
            'marker = "done"',
            'marker = "done"\nrefusal = "no"\nargs = { x = "nope" }',
            "refusal must not appear in args",
        ),
        ('kind = "scope"', 'kind = "token"\nrefusal = "no"', "'refusal'"),
        ('"TOKEN_B"', '"pasted-secret-value"', "not set"),
    ],
)
def test_bad_config_is_refused(write, old, new, message):
    with pytest.raises(ConfigError, match=message) as e:
        load(write(GOOD.replace(old, new)))
    assert "pasted-secret-value" not in str(e.value)


def test_one_time_action_is_not_used_up_by_the_allowed_call(monkeypatch):
    """A server with no scope check, and a tool that works once: the denied call gets through."""
    replies = iter([Reply.EXPOSED, Reply.REFUSED])

    async def call(*_):
        return next(replies), ""

    monkeypatch.setattr(checks, "_call", call)
    config = Config("", None, {"a": "1", "b": "2"}, (Check("scope", "approve", "a", "b", "m"),))
    assert [r.verdict for r in asyncio.run(checks.run(config))] == [F]


def test_line_numbers_fall_back_when_checks_are_an_inline_array(write):
    assert load(write(GOOD)).checks[0].line == 6
    head = GOOD.partition("[tokens]")[0]
    inline = (
        'check = [{ kind = "scope", tool = "t", allowed = "a", denied = "b", marker = "m" }]\n'
        '[tokens]\na = "TOKEN_A"\nb = "TOKEN_B"\n'
    )
    assert load(write(head + inline)).checks[0].line == 1


@pytest.mark.parametrize(
    ("allowed", "denied", "missing"),
    [
        ({"scope": "r w"}, {"scope": "r"}, {"w"}),
        ({"scope": "", "scp": "r w"}, {"scp": ["r"]}, {"w"}),
        ({"scp": ["r"]}, {"scope": "r x"}, set()),
        ({"scope": 7}, {}, set()),
        ({"scope": "r", "scp": ["w"]}, {"scope": "r"}, {"w"}),  # a server may read either
    ],
)
def test_missing_scopes(allowed, denied, missing):
    def token(claims):
        return jwt.encode(claims, "k" * 32, algorithm="HS256")

    assert checks._missing_scopes(token(allowed), token(denied)) == missing


POLICY = (
    GOOD.replace("[tokens]", 'roles = ["a", "b"]\n[tokens]').partition("[[check]]")[0]
    + """
[[tool]]
name = "write"
allow = ["a"]
marker = "done"
[[tool]]
name = "read"
allow = ["a", "b"]
untested = "harmless"
"""
)


def test_policy_loads(write):
    config = load(write(POLICY))
    assert config.roles == ("a", "b") and config.checks == ()
    assert [(t.name, t.allow, t.marker, t.line) for t in config.tools] == [
        ("write", ("a",), "done", 8),
        ("read", ("a", "b"), None, 12),
    ]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('roles = ["a", "b"]', "", "roles must be a list"),
        ('roles = ["a", "b"]', 'roles = ["a", "x"]', "from .tokens."),
        ('roles = ["a", "b"]', 'roles = ["a", "a"]', "different names"),
        ('allow = ["a"]', 'allow = ["pasted-secret-value"]', "from roles"),
        ('allow = ["a"]', 'allow = "a"', "must be a list"),
        ('allow = ["a"]', "allow = []", "if a role may make it"),
        ('marker = "done"', "", "marker must be"),
        ('untested = "harmless"', 'untested = ""', "untested must be"),
        ('untested = "harmless"', 'untested = "x"\nmarker = "y"', "unknown key 'marker'"),
        ('name = "read"', 'name = "write"', "only one"),
        ('b = "TOKEN_B"', 'b = "TOKEN_A"', "repeat a token"),
    ],
)
def test_bad_policy_is_refused(write, old, new, message):
    with pytest.raises(ConfigError, match=message) as e:
        load(write(POLICY.replace(old, new)))
    assert "pasted-secret-value" not in str(e.value)


def test_token_check_takes_expired_but_not_denied(write):
    token = GOOD.replace('"scope"', '"token"')
    assert load(write(token.replace("denied", "expired"))).checks[0].denied == "b"
    assert load(write(token.replace('denied = "b"', ""))).checks[0].denied == ""
    with pytest.raises(ConfigError, match="unknown key 'denied'"):
        load(write(token))


def test_altered_token_keeps_its_claims():
    token = jwt.encode({"sub": "x"}, "k" * 32, algorithm="HS256")
    for bad in (checks._altered(token), *checks._unsigned(token)):
        assert bad != token and checks._claims(bad) == {"sub": "x"}
    forms = checks._unsigned(token)
    assert [jwt.get_unverified_header(t)["alg"] for t in forms] == ["none", "none", "nOnE", "nOnE"]
    assert [t.rpartition(".")[2] for t in forms] == ["", token.rpartition(".")[2]] * 2
    assert checks._altered("opaque") != "opaque" and checks._unsigned("opaque") == []


def test_example_config_loads(monkeypatch):
    for name in ("ALICE_TOKEN", "ALICE_OTHER_TOKEN", "BOB_TOKEN"):
        monkeypatch.setenv(name, name)
    config = load(Path(__file__).parents[1] / "examples" / "authz.toml")
    assert (len(config.checks), len(config.tools)) == (4, 2)


@pytest.mark.parametrize("headers", [{"kid": "k1", "typ": "at+jwt"}, {"crit": ["x"], "x": 1}])
def test_made_tokens_keep_the_header_and_only_the_signature_changes(headers):
    token = jwt.encode({"sub": "x"}, "k" * 32, algorithm="HS256", headers=headers)
    header, claims = checks._decode(token)
    assert checks._decode(checks._unsigned(token)[0]) == ({**header, "alg": "none"}, claims)
    assert checks._altered(token).rpartition(".")[0] == token.rpartition(".")[0]


def test_expired_token_from_another_key_proves_nothing():
    new, old = (jwt.encode({"sub": "x"}, "k" * 32, headers={"kid": kid}) for kid in ("2", "1"))
    assert checks._differs(new, old) and not checks._differs(new, new)


def test_config_hash_is_that_of_the_file(write):
    path = write(GOOD)
    assert load(path).sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("option", "message"),
    [
        ("--expect-url=https://other.example.com/mcp", "not the expected one"),
        ("--expect-url=", "not the expected one"),  # an unset CI variable
        ("--expect-url=https://mcp.example.com/mcp/", "not the expected one"),
        ("--deployment=a\nb", "line breaks"),
    ],
)
def test_nothing_is_sent_when_an_option_does_not_fit(write, monkeypatch, capsys, option, message):
    monkeypatch.setattr(cli, "run", lambda _: pytest.fail("the server was called"))
    monkeypatch.setattr("sys.argv", ["x", str(write(GOOD)), option])
    assert cli.main() == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("wanted", "problem"),
    [
        ('sub = "alice"\ntenant = 1\ngroups = "staff"\n"https://x.example/org" = "acme"', None),
        ('sub = "bob"', "expected identity"),
        ('org = "acme"', "expected identity"),
        ('sub = "alice"\ntenant = 2', "claim 'tenant'"),  # every claim counts
        ('sub = "Alice"', "expected identity"),
        ('"a\\nb" = 1', r"claim 'a\\nb'"),
        ("tenant = true", "expected identity"),  # Python takes true for 1
        ('groups = "sta"', "expected identity"),
        ("", "at least one claim"),
        ('sub = ""', "must be text"),
        ("nested.sub = 1", "must be text"),
    ],
)
def test_token_must_be_for_the_expected_identity(write, monkeypatch, wanted, problem):
    claims = {"sub": "alice", "tenant": 1, "groups": ["dev", "staff"]}
    claims["https://x.example/org"] = "acme"
    monkeypatch.setenv("TOKEN_A", jwt.encode(claims, "k" * 32))
    path = write(f"{GOOD}[claims.a]\n{wanted}\n")
    if problem is None:
        load(path)
        return
    with pytest.raises(ConfigError, match=problem) as e:
        load(path)
    assert "alice" not in str(e.value) and "bob" not in str(e.value)


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ('[claims.a]\nsub = "alice"', "not a JWT"),
        ("[claims]", "named after"),
        ('[claims.pasted-secret-value]\nsub = "alice"', "named after"),
    ],
)
def test_claims_that_cannot_be_compared_are_refused(write, text, problem):
    with pytest.raises(ConfigError, match=problem) as e:
        load(write(GOOD + text))
    assert "secret" not in str(e.value)


def test_every_token_with_claims_is_compared(write, monkeypatch):
    for variable, user in (("TOKEN_A", "alice"), ("TOKEN_B", "mallory")):
        monkeypatch.setenv(variable, jwt.encode({"sub": user}, "k" * 32))
    with pytest.raises(ConfigError, match="token 'b'"):
        load(write(GOOD + '[claims.a]\nsub = "alice"\n[claims.b]\nsub = "bob"'))


def test_wrong_identity_stops_the_run_before_any_call(write, monkeypatch, capsys):
    monkeypatch.setenv("TOKEN_A", jwt.encode({"sub": "bob"}, "k" * 32))
    monkeypatch.setattr(cli, "run", lambda _: pytest.fail("a call was made"))
    path = write(GOOD + '[claims.a]\nsub = "alice"')
    monkeypatch.setattr("sys.argv", ["mcp-authz-tester", str(path)])
    assert cli.main() == 2
    assert "expected identity" in capsys.readouterr().err


ONE_TOOL = """
url = "https://mcp.example.com/mcp"
roles = ["a"]
[tokens]
a = "TOKEN_A"
[[tool]]
name = "t"
allow = ["a"]
untested = "reads only"
"""


def test_deployed_tools_are_read(write, tmp_path):
    path = tmp_path / "tools.txt"
    path.write_bytes(b"\xef\xbb\xbfread_note\r\n\r\n  add note \r\nread_note")
    config = add_deployed(load(write(ONE_TOOL)), path)
    assert config.deployed == {"read_note", "add note"}
    assert config.deployed_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("config", "content", "message"),
    [
        (ONE_TOOL, b" \n\n", "empty"),
        (ONE_TOOL, b'{"tools": []}', "not JSON"),
        (ONE_TOOL, b'"read_note"\n', "not JSON"),
        (ONE_TOOL, "read\u2028wipe".encode(), "control characters"),  # one name, not two
        (ONE_TOOL, "\u00a0read".encode(), "control characters"),
        (ONE_TOOL, "read_note".encode("utf-16"), "cannot read"),
        (ONE_TOOL, None, "cannot read"),
        (GOOD, b"read_note", "needs an access policy"),
    ],
)
def test_unusable_deployed_tools_stop_the_run(
    write, tmp_path, monkeypatch, capsys, config, content, message
):
    path = tmp_path / "tools.txt"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setattr(cli, "run", lambda _: pytest.fail("the server was called"))
    monkeypatch.setattr("sys.argv", ["x", str(write(config)), f"--deployed-tools={path}"])
    assert cli.main() == 2
    assert message in capsys.readouterr().err


def test_empty_deployed_tools_path_is_an_error_and_not_skipped(write, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run", lambda _: pytest.fail("the server was called"))
    monkeypatch.setattr("sys.argv", ["x", str(write(ONE_TOOL)), "--deployed-tools="])
    assert cli.main() == 2
    assert "cannot read" in capsys.readouterr().err


@pytest.mark.parametrize("value", ['"{}"', "Bearer {}", "'{}'", "{} x", "{}\u00e9", "{}\nx"])
def test_token_with_stray_characters_is_refused(write, monkeypatch, value):
    token = jwt.encode({"sub": "x"}, "k" * 32)
    monkeypatch.setenv("TOKEN_B", value.format(token))
    with pytest.raises(ConfigError, match="token 'b'.*only the token") as e:
        load(write(GOOD))
    assert token not in str(e.value)


def test_opaque_tokens_may_hold_other_characters(write, monkeypatch):
    monkeypatch.setenv("TOKEN_B", "12|a:b+/=~")
    assert load(write(GOOD)).tokens["b"] == "12|a:b+/=~"


def test_damaged_or_ambiguous_jwt_is_not_read():
    token = jwt.encode({"sub": "x"}, "k" * 32)
    head, _, signature = token.split(".")
    twice = base64.urlsafe_b64encode(b'{"sub":"alice","sub":"bob"}').decode().rstrip("=")
    for bad in (f"{token};", f"*{token}", f"{head}.{twice}.{signature}"):
        assert checks._claims(bad) is None
    assert checks._claims(token) == {"sub": "x"}


def test_url_is_compared_before_any_token_is_read(write, monkeypatch):
    monkeypatch.delenv("TOKEN_A")
    with pytest.raises(ConfigError, match="not the expected one"):
        load(write(GOOD), "https://other.example.com/mcp")


@pytest.mark.parametrize(
    ("claims", "live"),
    [
        ({}, True),
        ({"exp": 9e9}, True),
        ({"exp": "9000000000", "nbf": 1}, True),
        ({"exp": 1}, False),
        ({"exp": "1"}, False),
        ({"exp": True}, False),
        ({"exp": float("nan")}, False),
        ({"exp": 10**400}, False),
        ({"exp": [1]}, False),
        ({"nbf": "9000000000"}, False),
    ],
)
def test_token_times(claims, live):
    parts = (json.dumps(part).encode() for part in ({"alg": "HS256"}, claims, {}))
    token = ".".join(base64.urlsafe_b64encode(p).decode().rstrip("=") for p in parts)
    assert checks._not_live(token) is not live


@pytest.mark.parametrize(("alg", "kid"), [("HS512", "1"), ("HS256", "2")])
def test_audience_needs_tokens_from_the_same_key(alg, kid):
    def token(aud, alg, kid):
        return jwt.encode({"aud": aud}, "k" * 64, algorithm=alg, headers={"kid": kid})

    config = Config("", "api", {})
    good = token("api", "HS256", "1")
    assert checks._audience_problem(config, good, token("other", "HS256", "1")) is None
    assert "signing keys" in checks._audience_problem(config, good, token("other", alg, kid))


def test_microsoft_graph_token_proves_nothing_about_the_audience():
    good, graph = (
        jwt.encode({"aud": aud}, "k" * 32, headers=headers)
        for aud, headers in (("api", {}), ("graph", {"nonce": "n"}))
    )
    assert "own service" in checks._audience_problem(Config("", "api", {}), good, graph)


def test_altered_hex_token_is_another_token():
    assert checks._altered("0a0").lower() != "0a0"


def test_made_up_token_is_tried_again_and_must_still_be_refused(monkeypatch):
    good = jwt.encode({"sub": "x"}, "k" * 32)
    seen = []

    async def call(_url, token, _check, _header):
        if token == good:
            seen.append(token)
            return Reply.EXPOSED, ""
        return (Reply.ERROR if token and seen else Reply.UNAUTHORIZED), ""

    monkeypatch.setattr(checks, "_call", call)
    config = Config("", None, {"a": good}, (Check("token", "t", "a", "", "m"),))
    assert [r.verdict for r in asyncio.run(checks.run(config))] == [P, I, I]
