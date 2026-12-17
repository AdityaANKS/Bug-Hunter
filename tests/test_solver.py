from __future__ import annotations

import asyncio
from types import SimpleNamespace

from bughunter.agent import solver
from bughunter.agent.blackboard import Blackboard, IntentStatus


def _fake_agent(tool_outputs: list[str] | None = None):
    state = SimpleNamespace(board=Blackboard(), save=lambda: None)
    context = SimpleNamespace(
        state=state,
        add_user_message=lambda *a: None,
        add_assistant_message=lambda *a: None,
    )
    queue = list(tool_outputs or [])

    async def _execute(tool_name, tool_args):
        return queue.pop(0) if queue else "Status: 200"

    return SimpleNamespace(context=context, _execute_mcp_tool=_execute)


def test_flag_evidence_helpers():
    assert solver._extract_flags("got flag{abc} and ctfshow{xyz}") == ["flag{abc}", "ctfshow{xyz}"]
    # Claimed flag Not in the evidence → Determination unverified
    assert solver._unverified_flags("flag{fake}", "server said: error") == ["flag{fake}"]
    # In the evidence → Considered Verified
    assert solver._unverified_flags("flag{real}", "body: flag{real}") == []
    # flag Target but no evidence flag → Completion Not Established
    ok, _ = solver._completion_is_grounded("Find flag", "only status 200")
    assert ok is False
    ok2, _ = solver._completion_is_grounded("Find flag", "leaked flag{x}")
    assert ok2 is True
    # Non flag Objective → Not mandatory
    ok3, _ = solver._completion_is_grounded("Enumerate subdomains", "")
    assert ok3 is True


def test_extract_json_handles_fences_and_noise():
    assert solver._extract_json('```json\n{"complete": "ok"}\n```') == {"complete": "ok"}
    assert solver._extract_json('prefix {"intents": []} suffix') == {"intents": []}
    assert solver._extract_json("not json at all") is None


async def test_solve_completes_when_reason_signals_goal(monkeypatch):
    calls = {"reason": 0}

    async def fake_reason(agent, board, max_intents):
        calls["reason"] += 1
        if calls["reason"] == 1:
            return {"intents": [{"from": [], "description": "test sqli bypass"}]}
        return {"complete": "flag{captured} Verified"}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        # Simulate that the real tool output has appeared flag(The evidence gate is released based on this)
        evidence_buffer.append("HTTP 200\n<html>... flag{captured} ...</html>")
        return True, "sqli Confirm, extracted to flag{captured}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="http://t",
        goal="flag",
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is True
    assert "flag{captured}" in result.reason
    # origin fact + 1 concluded fact
    assert result.facts == 2
    assert "conclude" in events


async def test_solve_completes_immediately_on_verified_flag(monkeypatch):
    """Explore once real evidence is obtained flag Complete immediately, no need for additional validation rounds."""
    reason_calls = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        reason_calls["n"] += 1
        return {"intents": [{"from": [], "description": "union inject"}]}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        evidence_buffer.append("Welcome,flag{real_one}")  # Real tool output contains flag
        return True, "union Injection feedback flag{real_one}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="Find flag", max_steps=10)

    assert result.completed is True
    assert "flag{real_one}" in result.board.complete_reason
    # Get flag Immediate convergence:reason Called only once, no longer entering the next round of verification
    assert reason_calls["n"] == 1


async def test_solve_rejects_hallucinated_flag(monkeypatch):
    """Conclusion Claims flag Not in the real tool output → Determine hallucination、Deny、Incomplete."""
    reason_calls = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        reason_calls["n"] += 1
        if reason_calls["n"] == 1:
            return {"intents": [{"from": [], "description": "test sqli"}]}
        return {}  # No longer raised after → Frontier exhaustion

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        # Do not go evidence_buffer Write flag —— Simulated model fabrication out of thin air
        return True, "Successfully obtained flag{HALLUCINATED}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="t",
        goal="Find flag",
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is False
    assert "hallucination" in events
    # A flag of denial generates a [Unverified] Facts
    assert any("[Unverified]" in f.description for f in result.board.facts)


async def test_solve_rejects_ungrounded_completion(monkeypatch):
    """The target needs to flagBut the real tool output has never appeared flag → Deny Reason Completion statement of."""
    reason_calls = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        reason_calls["n"] += 1
        if reason_calls["n"] == 1:
            return {"complete": "I think I have already obtained flag Completed"}  # No evidence to support
        return {}  # No longer raised after → Frontier exhaustion

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "x"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="t",
        goal="Find flag",
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is False
    assert "complete_rejected" in events


async def test_solve_rejects_negated_completion_claim(monkeypatch):
    """The model treats「Not achieved」Write into complete Field → Must never misjudge achievement (reproducibility i004 False report)."""
    reason_calls = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        reason_calls["n"] += 1
        if reason_calls["n"] == 1:
            # complete=true But reason Is a negation conclusion (should be intercepted by a negation gate)
            return {
                "complete": True,
                "reason": "f001 Only confirmed ports and fingerprints, goal not achieved",
                "evidence": ["f001"],
            }
        return {"complete": False}  # No longer raised after → Frontier exhaustion

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "x"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="t",
        goal="Penetration analysis site",  # Non flag Target, old logic without any gate may misjudge achievement
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is False
    assert "complete_rejected" in events
    assert "completed" not in events


async def test_solve_rejects_completion_without_explicit_bool(monkeypatch):
    """Old-fashioned {"complete": "<Text>"}(Non-explicit true) All handled as unaccomplished."""

    async def fake_reason(agent, board, max_intents):
        return {"complete": "I believe I have finished analyzing"}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "x"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="t",
        goal="Penetration analysis site",
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is False
    assert "complete_rejected" in events


async def test_solve_completes_nonflag_goal_with_evidence(monkeypatch):
    """Non flag Target:complete=true + No grounds for denial + Referencing real fact → Normally achieved."""

    async def fake_reason(agent, board, max_intents):
        return {
            "complete": True,
            "reason": "f001 Unauthorized access interfaces have been confirmed to exist, target achieved",
            "evidence": ["f001"],
        }

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "x"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(),
        origin="t",
        goal="Detect unauthorized access",
        max_steps=10,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert result.completed is True
    assert "completed" in events
    assert "Unauthorized access" in result.board.complete_reason


async def test_solve_stops_when_frontier_exhausted(monkeypatch):
    async def fake_reason_noop(agent, board, max_intents):
        return {}  # never proposes intents

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "unused"

    monkeypatch.setattr(solver, "reason_step", fake_reason_noop)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10)

    assert result.completed is False
    assert result.reason == "Exploration frontier exhausted"
    # only the seeded origin fact
    assert result.facts == 1


async def test_solve_abandons_unproductive_intent(monkeypatch):
    state = {"reason": 0}

    async def fake_reason(agent, board, max_intents):
        state["reason"] += 1
        if state["reason"] == 1:
            return {"intents": [{"from": [], "description": "dead path"}]}
        return {}  # afterward propose nothing -> frontier exhausts

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return False, "This direction is not feasible"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10)

    assert result.completed is False
    board = result.board
    assert board.intents[0].status == IntentStatus.ABANDONED
    assert board.intents[0].note == "This direction is not feasible"


async def test_solve_respects_safety_step_budget(monkeypatch):
    counter = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        counter["n"] += 1
        # each intent has a unique description to avoid dedup filtering
        return {"intents": [{"from": [], "description": f"unique direction {counter['n']}"}]}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "step fact"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=3)

    assert result.completed is False
    assert result.reason == "Safety budget limit reached"
    assert result.steps == 3


# ── Parallel exploration tests ──────────────────────────────────────


async def test_solve_parallel_explores_multiple_intents(monkeypatch):
    """3 intents proposed → all 3 explored concurrently → each produces a fact."""
    reason_calls = {"n": 0}

    async def fake_reason(agent, board, max_intents):
        reason_calls["n"] += 1
        if reason_calls["n"] == 1:
            return {"intents": [
                {"from": [], "description": "sqli probe"},
                {"from": [], "description": "xss probe"},
                {"from": [], "description": "ssrf probe"},
            ]}
        return {"complete": True, "reason": "all probed", "evidence": ["f001"]}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        await asyncio.sleep(0)
        return True, f"found via {intent.description}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(), origin="t", goal="test", max_steps=10, max_parallel=3,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert events.count("explore_start") == 3
    concluded = [i for i in result.board.intents if i.status == IntentStatus.CONCLUDED]
    assert len(concluded) == 3


async def test_solve_parallel_evidence_isolation(monkeypatch):
    """Each parallel worker gets its own evidence buffer, no cross-contamination."""
    collected_evidence: dict[str, list[str]] = {}

    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [
                {"from": [], "description": "path A"},
                {"from": [], "description": "path B"},
            ]}
        return {}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        marker = f"evidence_for_{intent.id}"
        evidence_buffer.append(marker)
        collected_evidence[intent.id] = list(evidence_buffer)
        await asyncio.sleep(0)
        return True, f"result {intent.id}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10, max_parallel=2)

    if "i001" in collected_evidence and "i002" in collected_evidence:
        assert "evidence_for_i002" not in collected_evidence["i001"]
        assert "evidence_for_i001" not in collected_evidence["i002"]


async def test_solve_parallel_one_failure_others_continue(monkeypatch):
    """One intent raises an exception, others complete normally."""
    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [
                {"from": [], "description": "will fail"},
                {"from": [], "description": "will succeed"},
            ]}
        return {}

    call_count = {"n": 0}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        call_count["n"] += 1
        if "fail" in intent.description:
            raise RuntimeError("simulated crash")
        return True, "success result"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    events: list[str] = []
    result = await solver.solve(
        _fake_agent(), origin="t", goal="g", max_steps=10, max_parallel=2,
        on_event=lambda kind, payload: events.append(kind),
    )

    assert "error" in events
    concluded = [i for i in result.board.intents if i.status == IntentStatus.CONCLUDED]
    abandoned = [i for i in result.board.intents if i.status == IntentStatus.ABANDONED]
    assert len(concluded) == 1
    assert len(abandoned) >= 1


async def test_solve_parallel_board_fact_ids_sequential(monkeypatch):
    """Concurrent conclude operations produce unique, sequential fact IDs."""
    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [
                {"from": [], "description": f"dir {i}"} for i in range(3)
            ]}
        return {}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        await asyncio.sleep(0)
        return True, f"fact from {intent.id}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10, max_parallel=3)

    fact_ids = [f.id for f in result.board.facts]
    assert len(fact_ids) == len(set(fact_ids)), f"duplicate fact IDs: {fact_ids}"


async def test_solve_serial_fallback(monkeypatch):
    """With only 1 open intent, solve takes the serial path (no gather overhead)."""
    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [{"from": [], "description": "single path"}]}
        return {}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        return True, "serial result"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    result = await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10, max_parallel=3)

    concluded = [i for i in result.board.intents if i.status == IntentStatus.CONCLUDED]
    assert len(concluded) == 1


async def test_solve_parallel_max_caps_batch(monkeypatch):
    """max_parallel=2 caps the batch even when 3 intents are open."""
    explored_intents: list[str] = []

    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [
                {"from": [], "description": f"path {i}"} for i in range(3)
            ]}
        return {}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None, skip_context_write=False):
        explored_intents.append(intent.id)
        return True, f"done {intent.id}"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    await solver.solve(_fake_agent(), origin="t", goal="g", max_steps=10, max_parallel=2)

    assert len(explored_intents) == 3


# ── Blackboard seq restore test ─────────────────────────────────────


def test_blackboard_seq_restores_from_existing_facts():
    """After deserialisation, fact/intent seq counters recover from existing items."""
    board = Blackboard()
    board.add_fact("first", source="test")
    board.add_fact("second", source="test")
    board.add_intent("intent one")

    data = board.model_dump()
    restored = Blackboard.model_validate(data)

    new_fact = restored.add_fact("third", source="test")
    assert new_fact.id == "f003"
    new_intent = restored.add_intent("intent two")
    assert new_intent.id == "i002"


async def test_solve_checks_scan_budget_and_stops_when_expired(monkeypatch):
    class _Budget:
        def __init__(self):
            self.checks = 0

        def check_phase_advance(self):
            self.checks += 1
            return False

        def is_expired(self):
            return self.checks >= 1

    agent = _fake_agent()
    agent.runtime = SimpleNamespace(scan_budget=_Budget())

    async def fake_reason(agent, board, max_intents):
        raise AssertionError("reason_step should not run after scan_budget expires")

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    events = []
    result = await solver.solve(
        agent,
        origin="http://t",
        goal="g",
        max_steps=5,
        on_event=lambda k, p: events.append(k),
    )
    assert result.completed is False
    assert agent.runtime.scan_budget.checks == 1
    assert "budget_expired" in events


async def test_solve_initializes_debate_result_before_proof_assembly(monkeypatch, tmp_path):
    from bughunter.agent.proof_collector import ProofCollector, reset_proof_collector

    reset_proof_collector()
    pc = ProofCollector(base_dir=tmp_path)
    pc.capture_tool_evidence("fetch", {"url": "https://example.com"}, "Status: 200 OK")
    monkeypatch.setattr("bughunter.agent.proof_collector._proof_collector", pc)

    async def fake_reason(agent, board, max_intents):
        if not board.intents:
            return {"intents": [{"from": [], "description": "check endpoint"}]}
        return {}

    async def fake_explore(agent, board, intent, *, max_tool_rounds, evidence_buffer, stream_sink=None):
        return True, "Confirmed endpoint disclosure"

    monkeypatch.setattr(solver, "reason_step", fake_reason)
    monkeypatch.setattr(solver, "explore_step", fake_explore)

    agent = _fake_agent()
    agent.config = SimpleNamespace(debate_findings=False, session=SimpleNamespace(debate_findings=False))
    result = await solver.solve(agent, origin="https://example.com?q=1", goal="audit", max_steps=5)
    assert result.facts >= 2
    assert list(tmp_path.rglob("evidence.json"))
    reset_proof_collector()


async def test_explore_step_after_tool_calls_truncation_no_false_duplicate(monkeypatch):
    board = Blackboard(origin="http://t", goal="g")
    for idx in range(201):
        board.record_tool_call(tool="fetch", key_args=f"https://t/{idx}", status=200)
    assert len(board.tool_calls) < 201
    assert board.total_tool_calls == 201

    intent = board.add_intent("probe new paths")
    agent = _fake_agent()
    agent._build_system_prompt = lambda *a, **kw: "sys"
    agent.context.state.target = "http://t"

    call_n = {"n": 0}

    async def fake_call_llm_auto(agent_obj, sys_p, ctx, stream_sink=None):
        call_n["n"] += 1
        if call_n["n"] <= 2:
            board.record_tool_call(tool="fetch", key_args=f"https://t/new_{call_n['n']}", status=404)
            return f"Probing step {call_n['n']}"
        return "Completed step"

    async def fake_structured(agent_obj, prompt, *, max_tokens=900):
        return '{"advanced": true, "fact": "probed new endpoints"}'

    monkeypatch.setattr(solver, "call_llm_auto", fake_call_llm_auto)
    monkeypatch.setattr(solver, "_structured_call", fake_structured)

    advanced, fact = await solver.explore_step(
        agent,
        board,
        intent,
        max_tool_rounds=2,
        evidence_buffer=[],
    )
    assert advanced is True
    assert "duplicates" not in fact


async def test_debate_handles_lowercase_confirmed_and_null_confidence(monkeypatch):
    from bughunter.agent import debate, llm_client
    from bughunter.config.schema import BugHunterConfig

    responses = [
        "Attacker argument",
        "Skeptic rebuttal",
        '{"verdict": "confirmed", "confidence": null, "reasoning": "null conf"}',
    ]

    async def fake_retries(agent, request_fn, stage_label, base_kwargs=None):
        msg = SimpleNamespace(content=responses.pop(0))
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)]), 0

    monkeypatch.setattr(llm_client, "_call_with_persistent_retries", fake_retries)
    agent = SimpleNamespace(config=BugHunterConfig(), _get_client=lambda: SimpleNamespace())

    res = await debate.run_debate(agent, "SQLi found", "error output", max_rounds=1)
    assert res.confidence == 0.5
    assert res.is_confirmed is False  # 0.5 < 0.7

    responses2 = [
        "Attacker argument",
        "Skeptic rebuttal",
        '{"verdict": "confirmed", "confidence": 0.85, "reasoning": "solid"}',
    ]

    async def fake_retries2(agent, request_fn, stage_label, base_kwargs=None):
        msg = SimpleNamespace(content=responses2.pop(0))
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)]), 0

    monkeypatch.setattr(llm_client, "_call_with_persistent_retries", fake_retries2)
    res2 = await debate.run_debate(agent, "SQLi found", "error output", max_rounds=1)
    assert res2.confidence == 0.85
    assert res2.is_confirmed is True
