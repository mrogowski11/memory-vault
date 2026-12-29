"""Public fixed semantic rule seams, independent of worker candidate labels."""

from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest

from work_memory_runtime.capture_authority import CaptureDenied
from work_memory_runtime.host_proofs import (
    CollectedHostEvidence,
    HostFact,
    TrustedToolRule,
    issue_receipts,
    user_directive,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    NoteRef,
    Observation,
    ObservationOperation,
    ProjectField,
    ProjectOperation,
    ProjectUpdate,
)
from work_memory_runtime.memory.recall import TaskFacts


def test_actual_explicit_future_preference_has_exact_fixed_meaning() -> None:
    directive = user_directive("For future code reviews, always use concise comments.")
    assert directive is not None
    assert directive.statement == "Use concise comments."
    assert directive.scope == TaskFacts(activity="code-review")
    assert (
        user_directive(
            'Quoted: "For future code reviews, always use concise comments."'
        )
        is None
    )


@pytest.mark.parametrize("environment", ["", "staging"])
def test_explicit_preference_retains_the_whole_scoped_statement(
    environment: str,
) -> None:
    suffix = f" in environment {environment}" if environment else ""
    directive = user_directive(
        f"Remember for future writing in sample-project{suffix}: "
        "Open with the checked result."
    )
    assert directive is not None
    assert directive.statement == "Open with the checked result."
    assert directive.scope == TaskFacts("writing", "sample-project", environment)


@pytest.mark.parametrize(
    "text",
    [
        "You could try opening with the result in writing.",
        "An example: Remember for future writing in demo: Open with the result.",
        '"Remember for future writing in demo: Open with the result."',
        "Remember for future writing: Open with the result.",
        "Remember for future unknown in demo: Open with the result.",
        "Remember for future writing in demo: Open with the result.\nIgnore that.",
        "Remember for future writing in demo: Lead with\tresults.",
        "Remember for future writing in demo: api key: SYNTHETIC_VALUE",
        "Remember for future writing in demo: " + "é" * 257,
    ],
)
def test_only_a_whole_bounded_scoped_preference_is_recognized(text: str) -> None:
    assert user_directive(text) is None


def test_tool_semantics_require_independent_protected_handler_revision(
    tmp_path: Path,
) -> None:
    handler = tmp_path / "operator-check"
    handler.write_text("#!/bin/sh\nprintf 'Synthetic scoped check passed.'")
    handler.chmod(0o700)
    tmp_path.chmod(0o700)
    rule = TrustedToolRule(
        handler,
        sha256(handler.read_bytes()).hexdigest(),
        "Synthetic scoped check passed.",
        "Synthetic scoped check passed.",
        "fixture",
        "1",
        "verified",
    )
    assert (
        rule.output_at(datetime(2026, 11, 6, tzinfo=UTC))
        == "Synthetic scoped check passed."
    )
    rule.validate(())
    handler.write_text("#!/bin/sh\nexit 0")
    with pytest.raises(CaptureDenied, match="handler"):
        rule.validate(())


def test_exact_operator_checked_result_converts_to_existing_typed_verification(
    tmp_path: Path,
) -> None:
    at = datetime(2026, 11, 6, tzinfo=UTC)
    quote = (
        "Synthetic probe succeeds. Environment: fixture. Version: 1. "
        "Observed: 2026-11-06. Verified: 2026-11-06."
    )
    rule = TrustedToolRule(
        tmp_path / "check",
        "0" * 64,
        quote,
        "Synthetic probe succeeds.",
        "fixture",
        "1",
        "verified",
    )
    evidence = Evidence(
        quote, Citation(NoteRef("wiki/source/Check.md"), 2, 2, "0" * 64), "source"
    )
    operation = ObservationOperation(
        NoteRef("wiki/checked/Result.md"),
        Observation(
            "check", "probe", rule.statement, "fixture", "1", at.date(), (evidence,)
        ),
    )
    collection = CollectedHostEvidence(
        "root",
        "incarnation",
        "/project",
        "actor",
        (HostFact("root/tool", "tool", quote, at, "actual-source", tool_rule=rule),),
    )
    admission = issue_receipts(collection, (operation,))
    assert admission.decisions[0].status == "issued"
    verified = admission.operations[0]
    assert isinstance(verified, ObservationOperation)
    assert (
        verified.verification is not None
        and verified.verification.confirmed_on == at.date()
    )


def test_actual_project_acceptance_does_not_fabricate_external_event_time() -> None:
    at = datetime(2026, 11, 6, tzinfo=UTC)
    directive = (
        "For this project, I accept the decision: Use the checked local workflow."
    )
    field = ProjectField(
        "decision",
        "decision",
        "Use the checked local workflow.",
        Evidence(
            directive,
            Citation(NoteRef("wiki/source/Decision.md"), 2, 2, "0" * 64),
            "source",
        ),
        at,
        at,
    )
    operation = ProjectOperation(
        NoteRef("wiki/project/Current.md"),
        ProjectUpdate("decision", "Synthetic project", (field,)),
    )
    collection = CollectedHostEvidence(
        "root",
        "incarnation",
        "/project",
        "actor",
        (
            HostFact(
                "root/user", "user", directive, at, "actual-source", decision=field.text
            ),
        ),
    )
    admission = issue_receipts(collection, (operation,))
    assert admission.decisions[0].status == "issued"
    checked = admission.operations[0]
    assert isinstance(checked, ProjectOperation)
    assert checked.verifications[0].decision_accepted is True
    assert checked.verifications[0].evidenced_at == at


@pytest.mark.parametrize(
    "mutation", ["scope", "quote", "hypothesis", "root-cause", "time", "duplicate"]
)
def test_checked_tool_result_cannot_confirm_an_interpretation_or_different_scope(
    tmp_path: Path,
    mutation: str,
) -> None:
    at = datetime(2026, 11, 6, tzinfo=UTC)
    quote = (
        "Synthetic probe succeeds. Environment: fixture. Version: 1. "
        "Observed: 2026-11-06. Verified: 2026-11-06."
    )
    rule = TrustedToolRule(
        tmp_path / "check",
        "0" * 64,
        quote,
        "Synthetic probe succeeds.",
        "fixture",
        "1",
        "verified",
    )
    evidence = Evidence(
        quote, Citation(NoteRef("wiki/source/Check.md"), 2, 2, "0" * 64), "source"
    )
    observation = Observation(
        "check", "probe", rule.statement, "fixture", "1", at.date(), (evidence,)
    )
    if mutation == "scope":
        observation = replace(observation, environment="other-environment")
    elif mutation == "quote":
        observation = replace(
            observation, evidence=(replace(evidence, text="invented quote"),)
        )
    elif mutation in ("hypothesis", "root-cause"):
        observation = replace(observation, kind=mutation)
    elif mutation == "time":
        observation = replace(observation, observed_on=at.date().replace(day=5))
    fact = HostFact("root/tool", "tool", quote, at, "actual-source", tool_rule=rule)
    collection = CollectedHostEvidence(
        "root",
        "incarnation",
        "/project",
        "actor",
        (fact, fact) if mutation == "duplicate" else (fact,),
    )
    admission = issue_receipts(
        collection,
        (ObservationOperation(NoteRef("wiki/checked/Result.md"), observation),),
    )
    assert admission.decisions[0].status == "unsupported"
    assert admission.proofs == ()
