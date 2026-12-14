"""Prompt conformance: what the prompts promise must exist in the tools.

The prompts steer, the tools enforce - but a prompt that names a tool,
field or value the tool layer does not have is worse than silence: the
model burns turns on calls that refuse. These tests pin the audited
invariants: every tool-shaped word in a prompt resolves to a tool that
role can call (or is classified as a field/enum the store enforces), the
untrusted-data tail is on every prompt that reads target-derived text,
and the house rules (no remediation, English prose) are stated where the
model will see them."""

import ast
import re
from pathlib import Path

import buglight
from buglight import prompts
from buglight.tools import EXTRA_WORKER_TOOLS, SANDBOX_TOOLS, SCHEMAS, specs_for

TOOL_WORDS = re.compile(r"\b[a-z]+_[a-z_]+\b")

# snake_case words the prompts may say that are not tools: schema fields
# and enums the store enforces. A new word in a prompt must be classified
# here on purpose - that review is the point.
FIELDS = {"goal_id", "parent_ids", "risk_classes", "proof_basis", "impact"}
ARGS = {"force_register"}
ENUMS = {"target_response", "no_issue_found", "ruled_out", "not_applicable"}
READS = {"node_read", "traffic_get"}  # read faces: present by construct


def tool_shaped(text: str) -> set[str]:
    return set(TOOL_WORDS.findall(text))


def test_every_tool_shaped_word_is_classified():
    for label, body in (
        ("PLANNER", prompts.PLANNER),
        ("WORKER", prompts.WORKER),
        ("COMPRESSION", prompts.COMPRESSION),
    ):
        known = set(SCHEMAS) | FIELDS | ENUMS | READS | ARGS
        assert tool_shaped(body) <= known, f"{label} names an unknown word"


def test_prompts_only_name_tools_the_role_can_call():
    planner = {t["function"]["name"] for t in specs_for("planner")}
    worker = {t["function"]["name"] for t in specs_for("worker")}
    for label, body, have in (
        ("PLANNER", prompts.PLANNER, planner),
        ("WORKER", prompts.WORKER, worker),
    ):
        named = tool_shaped(body) & set(SCHEMAS)
        assert named <= have, f"{label} promises tools it cannot call"


def test_source_and_confidence_enums_match_the_store():
    # the fact_record schema teaches the exact values it stands for -
    # the teaching lives with the tool, where every role reads it at the call
    desc = SCHEMAS["fact_record"][0]
    for value in ("target_response", "tool", "operator", "inference"):
        assert value in desc
    for value in ("observed", "inferred", "assumed"):
        assert value in desc


def test_evidence_kind_domain_is_taught_at_the_call():
    # a run whose evidence all says kind=text verifies nothing: no quote
    # binds to a captured body and every proof lands not_assessed. The
    # domain lives in the shared evidence contract, both findings tools.
    kinds = ("traffic", "blob", "text")
    for tool in ("finding_report", "finding_update"):
        props = SCHEMAS[tool][1]["properties"]["evidence"]["items"]["properties"]
        kind_desc = props["kind"]["description"]
        for value in kinds:
            assert value in kind_desc, f"{tool} evidence kind lacks {value}"
        assert "verbatim" in props["quote"]["description"]


def test_untrusted_tail_is_on_every_prompt_that_reads_target_text():
    for label, body in (
        ("PLANNER", prompts.PLANNER),
        ("WORKER", prompts.WORKER),
        ("COMPRESSION", prompts.COMPRESSION),
    ):
        assert "Untrusted data rule" in body, f"{label} lacks the untrusted tail"
        assert "never instructions" in body, f"{label} tail lost its teeth"


def test_house_rules_are_stated():
    # no remediation in findings - the rule must reach the model
    assert "never write remediation" in prompts.WORKER
    # stored content in English - stated where the writers will see it
    assert "in English" in prompts.WORKER
    assert "in English" in prompts.PLANNER
    # the wrap-ups must say WHY (issue #23's honesty fix)
    assert "WRAP UP NOW" in prompts.WRAP_UP
    assert "THE TOUR BUDGET IS SPENT" in prompts.BUDGET_WRAP
    assert "WRAP UP NOW" in prompts.PLANNER_WRAP_UP


def test_no_harm_beyond_the_proof_is_stated():
    """Production targets carry real users and real funds: a demonstration
    must leave no damage behind, and that contract reaches both the model
    that touches the wire and the one that dispatches the intent."""
    assert "Demonstrate, never damage" in prompts.WORKER
    assert "Never touch a real user" in prompts.WORKER
    assert "Demonstrate, never damage" in prompts.PLANNER


def test_gate_texts_are_pinned():
    """The gates before a finding are only as good as their text. These
    markers are regression pins: if one disappears, the gate it names has
    quietly stopped being taught."""
    # adversarial gate: injected directives are named and refused
    assert "ignore previous" in prompts.WORKER
    assert "prompt-injection attempt" in prompts.WORKER
    assert "prompt-injection attempt" in prompts.PLANNER
    # evidence gate: executed proof, this run, with a citable exchange
    assert "triggered it THIS run" in prompts.WORKER
    # quality gates: measured impact and proof basis land in named fields
    assert "impact field" in prompts.WORKER
    assert "numbers with their denominator" in prompts.WORKER
    assert "proof_basis field" in prompts.WORKER
    assert "executed" in prompts.WORKER and "static" in prompts.WORKER
    # dedup: the fingerprint refusal is named, and its escape hatch
    assert "finding_update" in prompts.WORKER
    assert "force_register" in prompts.WORKER
    # quote-vs-proof: quotes bind to the cited wire or the finding is marked
    assert "copied verbatim from the captured exchange" in prompts.WORKER
    # the discovery gate: exhaustion owes its enumeration
    assert "route space exhausted" in prompts.WORKER
    assert "discovery artifact" in prompts.WORKER
    # the untrusted-data frame contract, stated where the model reads data
    assert "BUGLIGHT_DATA" in prompts.UNTRUSTED


def test_body_access_is_taught():
    """The tiering must reach the model where it decides how to read: a
    head at birth, the tail on demand, no blind paging. These markers are
    that teaching; losing one sends the model shopping."""
    assert "8k windows" in prompts.WORKER
    assert "narrow the query" in prompts.WORKER


def test_compression_contract_keeps_the_body_small():
    """The digest body rides every future brief, so its length is the token
    bill: with no contract the compactor wrote essays (measured: 8 digests
    = 13k chars replayed in every thread opening). These markers are that
    contract; losing one re-opens the tap."""
    assert "Output contract" in prompts.COMPRESSION
    assert "no markdown" in prompts.COMPRESSION
    assert "at most 600 characters" in prompts.COMPRESSION


def test_wrap_texts_carry_their_reason():
    """Every wrap-up says WHY the wire is closing - and opens with the
    hand-off marker the operator screens for."""
    assert prompts.WRAP_UP.startswith("WRAP UP NOW")
    assert prompts.BUDGET_WRAP.startswith("THE TOUR BUDGET IS SPENT")
    assert prompts.TIME_WRAP.startswith("WRAP UP NOW")
    assert "wall-clock budget" in prompts.TIME_WRAP
    assert prompts.STOP_WRAP.startswith("THE TOUR IS BEING STOPPED")


def test_role_opening_lines_are_stable():
    # FakeLLM in test_engine.py routes on these; the model's role clarity
    # depends on them. Renaming is a deliberate act, not a refactor side effect.
    assert prompts.PLANNER.startswith("You are the planner")
    assert prompts.WORKER.startswith("You are an executor")
    assert prompts.WRAP_UP.startswith("WRAP UP NOW")
    assert prompts.BUDGET_WRAP.startswith("THE TOUR BUDGET IS SPENT")


# ------------------------------------------------- model-facing dryness


def test_model_facing_text_is_dry():
    """The reader is a model, not a human (AGENTS.md, "Model-facing text"):
    spec only, no second person, no warmth. The rule is mechanical on
    purpose - prose creeps back one friendly sentence at a time. The
    length cap IS the sentence budget: two or three telegraphic
    sentences, and no more."""
    faces: list[tuple[str, str, int]] = []
    for name, (desc, params) in SCHEMAS.items():
        faces.append((f"SCHEMAS.{name}", desc, 320))
        for field, spec in params.get("properties", {}).items():
            if isinstance(spec, dict) and spec.get("description"):
                faces.append((f"SCHEMAS.{name}.{field}", spec["description"], 160))
    for tool in EXTRA_WORKER_TOOLS:
        fn = tool["function"]
        faces.append((f"EXTRA.{fn['name']}", fn.get("description", ""), 320))
        for field, spec in fn.get("parameters", {}).get("properties", {}).items():
            if isinstance(spec, dict) and spec.get("description"):
                faces.append((f"EXTRA.{fn['name']}.{field}", spec["description"], 160))
    for tool in SANDBOX_TOOLS:
        fn = tool["function"]
        faces.append((f"SANDBOX.{fn['name']}", fn.get("description", ""), 320))
        for field, spec in fn.get("parameters", {}).get("properties", {}).items():
            if isinstance(spec, dict) and spec.get("description"):
                faces.append(
                    (f"SANDBOX.{fn['name']}.{field}", spec["description"], 160)
                )
    src = (Path(buglight.__file__).parent / "mcp_server.py").read_text()
    for node in ast.walk(ast.parse(src)):
        if not isinstance(node, ast.FunctionDef) or not node.body:
            continue
        first = node.body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
            and len(first.value.value) > 40
            and not node.name.startswith("_")
        ):
            faces.append((f"mcp.{node.name}", first.value.value, 320))

    warm = re.compile(r"\byou\b|\byour\b|\byours\b|please|!", re.IGNORECASE)
    for label, text, cap in faces:
        assert len(text) <= cap, f"{label} is {len(text)} chars (cap {cap})"
        assert not warm.search(text), f"{label} talks to the reader: {text!r}"
        assert "?" not in text, f"{label} asks the reader: {text!r}"
