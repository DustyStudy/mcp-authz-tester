"""Rules about call order. A refusal may only pass when the other order is shown to work."""

import asyncio
import uuid
from dataclasses import replace

import dogwood
import order_demo
import order_server
import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from notes_server import run_app
from test_hostile import serve as hostile_serve

from mcp_authz_tester import checks
from mcp_authz_tester.checks import Verdict
from mcp_authz_tester.config import Check, Config, ConfigError, Sequence, Tool, load

P, F, I = Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE  # noqa: E741
NO = "not now"
STEP = Check("step", "prepare", "a", "", "Prepared", {"item": "x"})
ACT = Check("sequence", "act", "a", "", "Acted", {"item": "x"}, 1, NO, (STEP,))


def run(answer, *rules, header="", tools=()):
    """answer(tool, calls so far) gives a text, or raises. Returns the results and every call."""
    calls = []
    server = MCPServer("x", log_level="CRITICAL")

    async def handle(tool, ctx):
        before = [c[0] for c in calls]
        calls.append((tool, (ctx.headers or {}).get("x-session")))
        result = answer(tool, before)
        return await result if asyncio.iscoroutine(result) else result

    @server.tool()
    async def prepare(item: str, ctx: Context) -> str:
        return await handle("prepare", ctx)

    @server.tool()
    async def act(item: str, ctx: Context) -> str:
        return await handle("act", ctx)

    with run_app(lambda _url: server.streamable_http_app()) as url:
        roles = ("a",) if tools else ()
        config = Config(url, None, {"a": "t"}, (), roles, tools, "", rules, header)
        return asyncio.run(checks.run(config)), calls


def works(tool, _before=()):
    return {"prepare": "Prepared", "act": "Acted"}[tool]


def refuse(text=NO):
    raise ToolError(text)


async def slowly(result):
    await asyncio.sleep(checks.HEAD_START_S + checks.SETTLE_S + 0.5)
    return result() if callable(result) else result


@pytest.mark.parametrize(("weak", "expected"), [(False, [P] * 5), (True, [P, F, P, F, F])])
def test_demo_policies(weak, expected):
    with order_server.serve(weak) as url:
        got = asyncio.run(checks.run(order_demo.config(url)))
    assert [r.verdict for r in got] == expected


def test_the_weak_policy_passes_dogwoods_own_validation():
    """So the README may say that validation does not find the mistake."""
    schema = order_server.Policy(weak=True).schema
    assert order_server.WEAK_RULES != order_server.RULES
    assert dogwood.validate(order_server.WEAK_RULES, schema)["passed_without_warnings"]


@pytest.mark.parametrize("rule", ["only_after", "blocked_after"])
@pytest.mark.parametrize(
    ("answer", "verdicts"),
    [
        (works, {"only_after": F, "blocked_after": F}),  # no rule at all
        (lambda tool, _: refuse(), {"only_after": I, "blocked_after": I}),
        (  # the tool is always refused
            lambda tool, _: refuse() if tool == "act" else works(tool),
            {"only_after": I, "blocked_after": I},
        ),
        (  # the step never works
            lambda tool, _: refuse("broken") if tool == "prepare" else works(tool),
            {"only_after": F, "blocked_after": I},
        ),
        (  # refused in the right order, for another reason
            lambda tool, before: (
                refuse("broken") if tool == "act" and "prepare" in before else works(tool)
            ),
            {"only_after": F, "blocked_after": I},
        ),
        (  # refused with the data in the error
            lambda tool, before: (
                refuse(f"{NO}: Acted") if tool == "act" and "prepare" in before else works(tool)
            ),
            {"only_after": F, "blocked_after": F},
        ),
        (  # works, but with the refusal text: which one is it?
            lambda tool, _: "Acted, not now" if tool == "act" else works(tool),
            {"only_after": F, "blocked_after": I},
        ),
    ],
)
def test_servers_that_do_not_enforce_the_rule_never_pass(rule, answer, verdicts):
    results, _ = run(answer, Sequence(rule, ACT, bypass=True))
    assert results[0].verdict is verdicts[rule]
    assert len(results) == 2 and results[1].verdict is not P


@pytest.mark.parametrize("rule", ["only_after", "blocked_after"])
def test_enforced_rule_passes(rule):
    def answer(tool, before):
        blocked = ("prepare" in before) == (rule == "blocked_after")
        return refuse() if tool == "act" and blocked else works(tool)

    [result], calls = run(answer, Sequence(rule, ACT))
    assert result.verdict is P
    assert [tool for tool, _ in calls] == (["act"] if rule == "only_after" else ["act", "act"]) + [
        "prepare",
        "act",
    ]


def test_tool_is_not_called_again_when_it_does_not_work_at_all():
    _, calls = run(lambda *_: refuse(), Sequence("blocked_after", ACT, bypass=True))
    assert [tool for tool, _ in calls] == ["act"]


def approval(step):
    """Enforces the rule, but only for steps that have answered."""
    finished = []

    async def prepare(before):
        result = await step(before)
        finished.append(1)
        return result

    def answer(tool, before):
        if tool == "prepare":
            return prepare(before)
        return works(tool) if finished else refuse()

    return answer


async def _fast(_before):
    return "Prepared"


async def _slow(_before):
    return await slowly("Prepared")


async def _slow_then_broken(before):
    return "Prepared" if "prepare" in before else await slowly(lambda: refuse("broken"))


@pytest.mark.parametrize(
    ("step", "expected", "reason"),
    [
        (_slow, P, "refused with the expected text"),
        (_fast, I, "answered too fast"),
        (_slow_then_broken, I, "because the step 'prepare' was refused"),
    ],
)
def test_overtaking_proves_something_only_while_a_working_step_is_pending(step, expected, reason):
    results, _ = run(approval(step), Sequence("only_after", ACT, bypass=True))
    assert results[0].verdict is P
    assert results[1].verdict is expected and reason in results[1].detail


def test_every_connection_gets_its_own_session_and_steps_share_it():
    def answer(tool, before):
        return refuse() if tool == "act" and "prepare" in before else works(tool)

    policy = Tool("act", ("a",), "Acted", {"item": "x"}), Tool("prepare", ("a",), None)
    _, calls = run(
        answer, Sequence("blocked_after", ACT, bypass=True), header="x-session", tools=policy
    )
    assert [tool for tool, _ in calls] == ["act", "act", "prepare", "act", "act", "act"]
    ids = [str(uuid.UUID(session)) for _, session in calls]
    assert ids[2] == ids[3] and len(set(ids)) == 5


def test_tool_that_works_only_once_does_not_pass_as_blocked():
    def answer(tool, before):
        return refuse() if tool == "act" and "act" in before else works(tool)

    results, _ = run(answer, Sequence("blocked_after", ACT, bypass=True))
    assert {r.verdict for r in results} == {I}


def test_new_session_needs_something_that_names_a_session():
    def answer(tool, before):
        return refuse() if tool == "act" and "prepare" in before else works(tool)

    rule = Sequence("blocked_after", ACT, bypass=True)
    assert [r.verdict for r in run(answer, rule)[0]] == [P, I]
    assert [r.verdict for r in run(answer, rule, header="x-session")[0]] == [P, P]


@pytest.mark.parametrize(("second", "expected"), [("s1", I), ("s2", P)])
def test_new_session_needs_an_id_that_the_steps_did_not_have(monkeypatch, second, expected):
    seen = iter(["s1", second])

    async def call(_url, _token, check, _header, *, sessions=None):
        if sessions is None:
            return checks.WORKS
        sessions.append(next(seen))
        return checks.Reply.DENIED, ""

    monkeypatch.setattr(checks, "_call", call)
    config = Config("", None, {"a": "t"}, sequences=(Sequence("blocked_after", ACT, bypass=True),))
    assert [r.verdict for r in asyncio.run(checks.run(config))] == [P, expected]


def test_mcp_session_id_is_noticed():
    seen = []
    with hostile_serve(lambda *_: None) as url:
        asyncio.run(checks._call(url, "t", ACT, sessions=seen))
    assert set(seen) == {"s1"}


def race(steps, call):
    """What the tester concludes when the step and the call take this long to answer."""

    async def one(_client, check):
        await asyncio.sleep(steps if check is STEP else call[0])
        return (checks.Reply.EXPOSED, "") if check is STEP else (call[1], "")

    return asyncio.run(checks._overtake(one, None, ACT))[0]


@pytest.mark.parametrize("reply", [checks.Reply.EXPOSED, checks.Reply.DENIED])
def test_only_a_call_that_answers_clearly_first_counts(monkeypatch, reply):
    monkeypatch.setattr(checks, "HEAD_START_S", 0.1)
    monkeypatch.setattr(checks, "SETTLE_S", 0.2)
    assert race(0.9, (0.1, reply)) is reply
    assert race(0.3, (0.6, reply)) is checks.Reply.ERROR  # the step was done by then


def test_calls_that_ran_one_after_another_do_not_fail(monkeypatch):
    """A server that queues calls ran the step first, but its two replies can swap places."""
    monkeypatch.setattr(checks, "HEAD_START_S", 0.1)
    monkeypatch.setattr(checks, "SETTLE_S", 0.3)
    assert race(0.35, (0.2, checks.Reply.EXPOSED)) is checks.Reply.ERROR


OTHER = {"item": "y"}


def reuse(answer, runs=1, bypass=False):
    """answer(item, items approved so far). Gives the results and calls of the last run."""
    calls, approved = [], []
    server = MCPServer("x", log_level="CRITICAL")

    @server.tool()
    def prepare(item: str, ctx: Context) -> str:
        approved.append(item)
        calls.append(("prepare", item, ctx.headers["x-session"]))
        return "Prepared"

    @server.tool()
    def act(item: str, ctx: Context) -> str:
        calls.append(("act", item, ctx.headers["x-session"]))
        return answer(item, approved)

    with run_app(lambda _url: server.streamable_http_app()) as url:
        rule = Sequence("only_after", ACT, bypass, OTHER)
        config = Config(url, None, {"a": "t"}, sequences=(rule,), session_header="x-session")
        for _ in range(runs):
            calls.clear()
            results = asyncio.run(checks.run(config))
    return results, calls


def once(item, approved):
    """Each approval is good for one call."""
    if item not in approved:
        refuse()
    approved.remove(item)
    return "Acted"


def strict(item, approved):
    """A wrong attempt cancels the approval."""
    if item in approved:
        return "Acted"
    approved.clear()
    return refuse()


def approved_or(otherwise):
    return lambda item, ok: "Acted" if item in ok else otherwise() if ok else refuse()


FAILED = ["act x", "prepare x", "act y", "act x"]
USUAL = [*FAILED, "act y"]
AGAIN = [*FAILED, "prepare x", "act x"]


def late():
    """Any approval will do, but it takes effect only after the first call that follows it."""
    asked = []

    def answer(item, ok):
        if ok:
            asked.append(item)
        return "Acted" if len(asked) > 1 else refuse()

    return answer


@pytest.mark.parametrize(
    ("answer", "verdicts", "expected_calls"),
    [
        (approved_or(refuse), [P, P], USUAL),
        (once, [P, P], USUAL),
        (strict, [P, I], AGAIN),
        (lambda _, ok: "Acted" if ok else refuse(), [P, F], FAILED),  # any approval will do
        (lambda _, ok: "Acted" if ok and ok.pop() else refuse(), [P, F], AGAIN),  # but only once
        (late(), [P, F], USUAL),
        # Any two approvals will do. After one, neither call works, so nothing is shown.
        (lambda _, ok: "Acted" if len(ok) > 1 else refuse(), [P, I], AGAIN),
        # No rule. The other call would really be carried out, so it is not made.
        (lambda *_: "Acted", [F, I], ["act x", "prepare x", "act x"]),
        (lambda *_: refuse(), [I, I], AGAIN),
        # Not about the approval, or not clearly refused.
        (approved_or(lambda: refuse("gone")), [P, I], USUAL),
        (approved_or(lambda: "Done"), [P, I], USUAL),
    ],
)
def test_approval_must_not_allow_another_call(answer, verdicts, expected_calls):
    results, calls = reuse(answer)
    assert [r.verdict for r in results] == verdicts
    assert results[1].check.args == OTHER
    assert results[1].check.denied == "with other arguments after 'prepare'"
    assert [f"{tool} {item}" for tool, item, _ in calls] == expected_calls
    if expected_calls is USUAL:  # one session, so both calls have the same history
        assert calls[0][2] != calls[1][2] and len({session for _, _, session in calls[1:]}) == 1


def test_one_time_approvals_leave_nothing_behind_for_the_next_run():
    assert [r.verdict for r in reuse(once, runs=2)[0]] == [P, P]


def test_bypass_and_other_args_each_give_a_result_when_the_rule_is_missing():
    results, _ = reuse(lambda *_: "Acted", bypass=True)
    assert [r.verdict for r in results] == [F, I, I]
    assert len({r.id for r in results}) == 3


def test_other_record_that_is_forbidden_for_its_own_reason_proves_nothing(monkeypatch):
    async def call(_url, _token, check, _header, *, other=None, tried=None):
        if other:
            tried.extend([(checks.Reply.FORBIDDEN, "")] * 2)
        return checks.WORKS if check.steps else (first, "")

    monkeypatch.setattr(checks, "_call", call)
    config = Config("", None, {"a": "t"}, sequences=(Sequence("only_after", ACT, False, OTHER),))
    first = checks.Reply.DENIED
    assert [r.verdict for r in asyncio.run(checks.run(config))] == [P, I]
    first = checks.Reply.FORBIDDEN  # the server refuses every such call this way
    assert [r.verdict for r in asyncio.run(checks.run(config))] == [P, P]


def test_ids_tell_steps_apart_and_do_not_depend_on_order():
    other = replace(ACT, steps=(replace(STEP, args={"item": "y"}),))
    found = [
        {r.check.steps[0].args["item"]: r.id for r in checks._with_ids(results)}
        for results in (
            [checks.Result(c, P, "") for c in order] for order in ((ACT, other), (other, ACT))
        )
    ]
    assert found[0] == found[1] and len(set(found[0].values())) == 2


CONFIG = """
url = "https://a.example/mcp"
session_header = "x-session"
[tokens]
a = "SEQ_TOKEN"
[[sequence]]
rule = "only_after"
token = "a"
steps = [{ tool = "prepare", args = { item = "x" }, marker = "Prepared" }]
tool = "act"
args = { item = "x" }
marker = "Acted"
refusal = "not now"
bypass = true
"""


SHARED_USER_CHECK = """
[[check]]
kind = "token"
tool = "act"
allowed = "a"
marker = "Acted"
[[sequence]]"""
BLOCKED = 'other_args = { item = "y" }\n'
SECOND_RULE = "\n[[sequence]]\n" + CONFIG.partition("[[sequence]]")[2]


def loaded(tmp_path, monkeypatch, text):
    monkeypatch.setenv("SEQ_TOKEN", "t")
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    return load(path)


def test_other_args_are_read(tmp_path, monkeypatch):
    text = CONFIG + 'other_args = { item = "y" }'
    assert loaded(tmp_path, monkeypatch, text).sequences[0].other_args == OTHER


def test_config_is_read(tmp_path, monkeypatch):
    config = loaded(tmp_path, monkeypatch, CONFIG)
    step = replace(STEP, line=6)
    assert config.sequences == (
        Sequence("only_after", replace(ACT, line=6, steps=(step,)), bypass=True),
    )
    assert config.session_header == "x-session"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('"only_after"', '"after"', "rule must be"),
        ('token = "a"', 'token = "secret-value"', "token must be a name"),
        ('refusal = "not now"', "", "refusal must be"),
        ("bypass = true", 'bypass = "yes"', "bypass must be"),
        ("bypass = true", "bypas = true", "unknown key"),
        ("bypass = true", 'other_args = { item = "x" }', "must differ"),
        ("bypass = true", "other_args = {}", "repeat every argument"),
        ("bypass = true", 'other_args = { itm = "y" }', "repeat every argument"),
        ("bypass = true", 'other_args = "y"', "other_args: args must be a table"),
        ("bypass = true", 'other_args = { item = "Acted" }', "marker must not appear"),
        ("bypass = true", BLOCKED, "only with the rule only_after"),
        ('tool = "act"', 'tool = "prepare"', "never be called"),
        (', marker = "Prepared"', "", "step 1: marker must be"),
        ('marker = "Prepared"', 'marker = "Prepared", refusal = "x"', "step 1: unknown key"),
        ('[{ tool = "prepare", args = { item = "x" }, marker = "Prepared" }]', "[]", "steps must"),
        ('"x-session"', '"Authorization"', "session_header"),
        ('"x-session"', '"Mcp-Session-Id"', "session_header"),
        ('"x-session"', '"x: y"', "session_header"),
        ('"x-session"', '"Transfer-Encoding"', "session_header"),
        ("[[sequence]]", SHARED_USER_CHECK, "no check, role or effect"),
        ("bypass = true", SECOND_RULE, "sequence 2: an earlier sequence"),
    ],
)
def test_bad_config_is_refused(tmp_path, monkeypatch, old, new, message):
    assert old in CONFIG
    text = CONFIG.replace(old, new, 1)
    if new is BLOCKED:
        text = text.replace("only_after", "blocked_after")
    with pytest.raises(ConfigError, match=message) as error:
        loaded(tmp_path, monkeypatch, text)
    assert "secret-value" not in str(error.value)
