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
    await asyncio.sleep(checks.HEAD_START_S + 0.5)
    return result() if callable(result) else result


@pytest.mark.parametrize(("weak", "expected"), [(False, [P, P, P, P]), (True, [P, F, P, F])])
def test_demo_policies(weak, expected):
    with order_server.serve(weak) as url:
        got = asyncio.run(checks.run(order_demo.config(url)))
    assert [r.verdict for r in got] == expected


def test_the_weak_policies_pass_dogwoods_own_validation():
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
                refuse("broken") if tool == "act" and "act" in before else works(tool)
            ),
            {"only_after": F, "blocked_after": I},
        ),
        (  # refused with the data in the error
            lambda tool, before: (
                refuse(f"{NO}: Acted") if tool == "act" and "act" in before else works(tool)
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
    assert [tool for tool, _ in calls] == ["act", "prepare", "act"]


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
    assert [tool for tool, _ in calls] == ["act", "prepare", "act", "act", "act"]
    ids = [str(uuid.UUID(session)) for _, session in calls]
    assert ids[1] == ids[2] and len(set(ids)) == 4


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


def loaded(tmp_path, monkeypatch, text):
    monkeypatch.setenv("SEQ_TOKEN", "t")
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    return load(path)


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
        ('tool = "act"', 'tool = "prepare"', "never be called"),
        (', marker = "Prepared"', "", "step 1: marker must be"),
        ('marker = "Prepared"', 'marker = "Prepared", refusal = "x"', "step 1: unknown key"),
        ('[{ tool = "prepare", args = { item = "x" }, marker = "Prepared" }]', "[]", "steps must"),
        ('"x-session"', '"Authorization"', "session_header"),
        ('"x-session"', '"Mcp-Session-Id"', "session_header"),
        ('"x-session"', '"x: y"', "session_header"),
    ],
)
def test_bad_config_is_refused(tmp_path, monkeypatch, old, new, message):
    assert old in CONFIG
    with pytest.raises(ConfigError, match=message) as error:
        loaded(tmp_path, monkeypatch, CONFIG.replace(old, new, 1))
    assert "secret-value" not in str(error.value)
