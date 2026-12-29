"""Scoped preference capture and later tasks at public memory interfaces."""

import json
import time
from dataclasses import asdict, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest
from test_capture_authority import (
    ReceiptController,
    one_tool,
    prompt_worker,
    text_field,
    wait_tool_state,
)
from test_capture_authority import receipt_runtime as receipt_runtime

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    RootScope,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    ExampleReceipt,
    NoteRef,
    PreferenceBinding,
    PreferenceChange,
    ReadAccess,
    RecallRequest,
    TaskFacts,
    UserConfirmation,
    WritingExample,
    bind_preference,
    capture_preference,
    decode_preference_change,
    find_preferences,
    preference_payload,
    recall,
    validate,
)
from work_memory_runtime.support import (
    Deadline,
    ProviderReply,
    ProviderRequest,
)
from work_memory_runtime.worker_runtime import WorkerRuntime, object_list, user_text

TARGET = "wiki/Email-Preference.md"
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
SCOPE = TaskFacts("email", "alpha", "staging")


@pytest.fixture
def host(tmp_path: Path) -> tuple[CaptureAuthority, RootScope, ReadAccess]:
    """Return a synthetic host with exact authority, never real vault content."""
    (tmp_path / "wiki").mkdir()
    (tmp_path / "AGENTS.md").write_text(
        "---\nowner: human\n---\n# Safeguards\nNever send without approval.\n"
    )
    (tmp_path / "wiki/Source.md").write_text("# Source\nSynthetic source evidence.\n")
    authority = CaptureAuthority(tmp_path)
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, (TARGET, "wiki/Duplicate.md")))
    return (
        authority,
        scope,
        ReadAccess(
            tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
        ),
    )


def change(change_id: str = "preference-1") -> PreferenceChange:
    """Return a proposed durable statement; this alone supplies no confirmation."""
    return PreferenceChange(
        change_id,
        "email-summary",
        "For future alpha staging emails, start with the result, not queue jargon.",
        SCOPE,
        (Evidence("The user requested this future email correction."),),
        kind="explicit-durable",
    )


def proof(proposal: PreferenceChange) -> UserConfirmation:
    """Return exact synthetic host-verified user proof, not a worker boolean."""
    return UserConfirmation(
        proposal.statement, proposal.scope, proposal.evidence, NOW, "user-message-1"
    )


def bind(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    proposal: PreferenceChange,
    confirmation: UserConfirmation | None = None,
    *,
    target: str = TARGET,
) -> PreferenceBinding:
    """Bind exact proposal to synthetic origin; admission errors propagate."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    return bind_preference(
        authority,
        source,
        access,
        proposal,
        destination=NoteRef(target),
        recorded_at=NOW,
        execution_id="tool-1",
        confirmation=confirmation,
    )


def test_explicit_capture_later_recall_and_compliant_synthetic_email(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A durable user correction influences only a later matching task."""
    proposal = change()
    binding = bind(host, proposal, proof(proposal))
    assert not (host[2].vault / TARGET).exists()
    result = capture_preference(binding, proposal)
    assert result.status == "applied" and result.job_id is None
    assert result.files[0].ref == NoteRef(TARGET)
    packet = recall(host[2], RecallRequest("email", "queue result", task=SCOPE))
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert item.confirmation == "confirmed" and not item.provisional
    assert item.applicability == "applicable" and item.last_confirmed == NOW.isoformat()
    assert proposal.statement in item.text and "user-message-1" in item.text
    # A synthetic later drafting consumer uses the returned instruction. It neither
    # sends a message nor treats the instruction as an outward-action permission.
    draft = (
        "Result: the check passed.\nDetails: synthetic verification completed."
        if proposal.statement in item.text
        else "Queue jargon first."
    )
    assert draft.startswith("Result:") and "Queue jargon" not in draft
    assert validate(host[2]).status == "ok"
    unrelated = recall(
        host[2],
        RecallRequest(
            "debugging", "queue result", task=TaskFacts("debugging", "alpha", "staging")
        ),
    )
    assert TARGET not in {i.citation.ref.path for i in unrelated.items}


def test_applicable_activity_guidance_does_not_require_repeated_vocabulary(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A future matching task receives guidance even without the correction's words."""
    proposal = change()
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "applied"
    )
    packet = recall(
        host[2],
        RecallRequest(
            "email", "monthly greeting", task=SCOPE, max_notes=1, target_tokens=1
        ),
    )
    assert TARGET in {i.citation.ref.path for i in packet.items}


@pytest.mark.parametrize("kind", ["explicit-durable", "provisional", "disputed"])
def test_worker_assertion_and_repetition_never_confirm_a_preference(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    kind: str,
) -> None:
    """Even repeated explicit labels do not constitute checked durable user support."""
    proposal = replace(change(), kind=kind)
    assert capture_preference(bind(host, proposal), proposal).status == "applied"
    repeated = replace(proposal, change_id="preference-2")
    assert capture_preference(bind(host, repeated), repeated).status == "applied"
    packet = recall(host[2], RecallRequest("email", "queue", task=SCOPE))
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert item.confirmation == ("disputed" if kind == "disputed" else "provisional")
    assert item.last_confirmed is None
    saved = (host[2].vault / TARGET).read_text()
    assert saved.count(proposal.statement + "\n") == 1
    assert "preference-1" in saved and "preference-2" in saved


@pytest.mark.parametrize("mismatch", ["statement", "scope", "evidence", "date", "kind"])
def test_user_proof_binds_exact_durable_statement_scope_evidence(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    mismatch: str,
) -> None:
    """A real user receipt cannot bless another claim, one-off feedback or context."""
    proposal = change()
    confirmation = proof(proposal)
    if mismatch == "statement":
        confirmation = replace(confirmation, statement="Another user statement.")
    elif mismatch == "scope":
        confirmation = replace(
            confirmation, scope=TaskFacts("email", "beta", "staging")
        )
    elif mismatch == "evidence":
        confirmation = replace(
            confirmation, evidence=(Evidence("Other source evidence."),)
        )
    elif mismatch == "date":
        confirmation = replace(
            confirmation, confirmed_at=datetime(2026, 11, 6, tzinfo=UTC)
        )
    else:
        proposal = replace(proposal, kind="provisional")
    with pytest.raises(ValueError, match="confirmation|Confirmation"):
        bind(host, proposal, confirmation)
    assert not (host[2].vault / TARGET).exists()


def test_search_before_create_duplicate_update_and_conflict_retention(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Update one scoped topic note and retain conflicting accepted statements."""
    first = change()
    assert (
        capture_preference(bind(host, first, proof(first)), first).status == "applied"
    )
    near = replace(
        first,
        change_id="preference-2",
        topic="another-key",
        statement=first.statement.upper(),
    )
    assert find_preferences(host[2], near).candidates == (NoteRef(TARGET),)
    with pytest.raises(ValueError, match="Existing preference"):
        bind(host, near, target="wiki/Duplicate.md")
    assert not (host[2].vault / "wiki/Duplicate.md").exists()
    assert capture_preference(bind(host, near), near).status == "applied"
    conflicting = replace(
        first,
        change_id="preference-3",
        statement="For future alpha staging emails, "
        "always start with detailed queue jargon.",
    )
    assert (
        capture_preference(
            bind(host, conflicting, proof(conflicting)), conflicting
        ).status
        == "applied"
    )
    packet = recall(
        host[2],
        RecallRequest("email", "queue", task=SCOPE, max_notes=1, target_tokens=1),
    )
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert first.statement in item.text and conflicting.statement in item.text
    assert item.conflict and item.confirmation == "disputed"
    assert any(d.code == "conflicting-evidence" for d in packet.diagnostics)
    unrelated = recall(
        host[2],
        RecallRequest(
            "email",
            "queue",
            task=TaskFacts("email", "beta", "staging"),
            max_notes=1,
            target_tokens=1,
        ),
    )
    assert TARGET not in {i.citation.ref.path for i in unrelated.items}


def test_two_absent_destination_bindings_cannot_apply_duplicate_guidance(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    first = change()
    second = change("preference-2")
    first_binding = bind(host, first, proof(first))
    second_binding = bind(host, second, proof(second), target="wiki/Duplicate.md")
    assert capture_preference(first_binding, first).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    result = capture_preference(second_binding, second)
    assert result.status == "pending" and not result.files
    assert result.diagnostics[0].code == "preference-destination-changed"
    assert not (host[2].vault / "wiki/Duplicate.md").exists()
    assert (host[2].vault / TARGET).read_bytes() == saved


def test_new_ambiguity_after_binding_keeps_existing_preference_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    first = change()
    assert (
        capture_preference(bind(host, first, proof(first)), first).status == "applied"
    )
    later = change("preference-2")
    binding = bind(host, later, proof(later))
    saved = (host[2].vault / TARGET).read_bytes()
    (host[2].vault / "wiki/Duplicate.md").write_bytes(saved)
    result = capture_preference(binding, later)
    assert result.status == "pending" and not result.files
    assert (host[2].vault / TARGET).read_bytes() == saved
    assert (host[2].vault / "wiki/Duplicate.md").read_bytes() == saved


def test_provisional_history_can_be_confirmed_without_rewriting_history(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Only a new exact durable user receipt advances the current statement status."""
    first = replace(change(), kind="provisional")
    assert capture_preference(bind(host, first), first).status == "applied"
    confirmed = change("preference-2")
    assert (
        capture_preference(bind(host, confirmed, proof(confirmed)), confirmed).status
        == "applied"
    )
    item = recall(host[2], RecallRequest("email", "queue", task=SCOPE)).items[0]
    assert item.confirmation == "confirmed" and item.last_confirmed == NOW.isoformat()
    assert "preference-1: provisional" in item.text


@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "binding"])
def test_current_authority_vetoes_preferences_including_intact_retries(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    retry: bool,
    control: str,
) -> None:
    """Historical proof and note markers never override current application controls."""
    proposal = change()
    binding = bind(host, proposal, proof(proposal))
    target = host[2].vault / TARGET
    if retry:
        assert capture_preference(binding, proposal).status == "applied"
    saved = target.read_bytes() if target.exists() else None
    authority, scope, _ = host
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/Duplicate.md",)))
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)
    result = capture_preference(binding, proposal)
    assert result.status == "pending" and not result.files
    assert (target.read_bytes() if target.exists() else None) == saved


def test_exact_retry_preserves_bytes_and_human_edits_remain_protected(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Fresh-source retry is idempotent; human body edits prevent all replacement."""
    proposal = change()
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "applied"
    )
    target = host[2].vault / TARGET
    saved = target.read_bytes()
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "applied"
    )
    assert target.read_bytes() == saved
    edited = saved.replace(
        proposal.statement.encode(), b"Human accepted different wording.", 1
    )
    target.write_bytes(edited)
    later = change("preference-2")
    assert (
        capture_preference(bind(host, later, proof(later)), later).status != "applied"
    )
    assert target.read_bytes() == edited


@pytest.mark.parametrize("status", ["draft", "approved-draft", "sent"])
def test_writing_examples_retain_exact_stage_and_need_host_support(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    status: Literal["draft", "approved-draft", "sent"],
) -> None:
    """An approved example is not a sent message or a new durable user preference."""
    example = WritingExample(
        "Result: the synthetic check passed.",
        status,
        (Evidence("Synthetic writing example evidence."),),
    )
    proposal = replace(change(), examples=(example,))
    authority, scope, access = host

    def source() -> ExecutionBinding:
        return authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )

    if status != "draft":
        with pytest.raises(ValueError, match="example"):
            bind_preference(
                authority,
                source(),
                access,
                proposal,
                destination=NoteRef(TARGET),
                recorded_at=NOW,
                execution_id="tool-1",
            )
    receipts = (
        () if status == "draft" else (ExampleReceipt(example, NOW, "communication-1"),)
    )
    binding = bind_preference(
        authority,
        source(),
        access,
        proposal,
        destination=NoteRef(TARGET),
        recorded_at=NOW,
        execution_id="tool-1",
        examples=receipts,
    )
    assert capture_preference(binding, proposal).status == "applied"
    item = recall(access, RecallRequest("email", "queue", task=SCOPE)).items[0]
    assert f"Example ({status}): Result: the synthetic check passed." in item.text
    assert item.provisional and item.last_confirmed is None


@pytest.mark.parametrize(
    "field",
    [
        "confirmed",
        "confirmation",
        "grant",
        "destination",
        "NoteUpdate",
        "actor",
        "recorded_at",
    ],
)
def test_worker_codec_rejects_confirmation_and_administrative_fields(
    field: str,
) -> None:
    """Worker proposals cannot deserialize host proof or control."""
    raw = asdict(change())
    raw[field] = True
    with pytest.raises(ValueError, match="preference"):
        decode_preference_change(json.dumps(raw, sort_keys=True, ensure_ascii=False))


def test_worker_codec_rejects_duplicate_fields_and_roundtrips_exact_payload() -> None:
    """Unknown or repeated fields cannot smuggle a second statement into admission."""
    proposal = change()
    raw = json.dumps(asdict(proposal), sort_keys=True, ensure_ascii=False)
    assert decode_preference_change(raw) == proposal
    duplicated = raw.replace(
        '"topic": "email-summary"', '"topic": "other", "topic": "email-summary"'
    )
    with pytest.raises(ValueError, match="preference"):
        decode_preference_change(duplicated)


@pytest.mark.parametrize("control", ["no-grant", "off", "pause", "invalid-source"])
def test_domain_admission_denied_before_vault_reads(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Current source/grant gates precede search or source-evidence filesystem I/O."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    if control == "no-grant":
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/Duplicate.md",)))
    elif control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    else:
        source = ExecutionBinding("invented-source")

    def forbidden_open(*args: object, **kwargs: object) -> None:
        raise AssertionError("Denied admission must not read any vault file")

    monkeypatch.setattr(Path, "open", forbidden_open)
    with pytest.raises(CaptureDenied):
        bind_preference(
            authority,
            source,
            access,
            change(),
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
        )


@pytest.mark.parametrize(
    "target",
    [
        "raw/Source.md",
        "dev/adr/Decision.md",
        "AGENTS.md",
        "dev/projects/work-memory/V1-Contract.md",
    ],
)
def test_protected_targets_remain_unchanged(
    host: tuple[CaptureAuthority, RootScope, ReadAccess], target: str
) -> None:
    """Durable user support grants no ordinary policy/ADR/raw edit approval."""
    path = host[2].vault / target
    path.parent.mkdir(parents=True, exist_ok=True)
    if target != "AGENTS.md":
        path.write_text("Human protected original.\n")
    before = path.read_bytes()
    with pytest.raises(CaptureDenied):
        bind(host, change(), proof(change()), target=target)
    assert path.read_bytes() == before


@pytest.mark.parametrize("mutation", ["project", "memory-kind", "scope", "record"])
def test_changed_generated_scope_cannot_broaden_the_original_user_instruction(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    mutation: str,
) -> None:
    """Header edits cannot broaden the original scoped statement."""
    proposal = change()
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "applied"
    )
    target = host[2].vault / TARGET
    saved = target.read_text()
    changed = (
        saved.replace('project: "alpha"', 'project: "beta"')
        if mutation == "project"
        else (
            saved.replace("memory-kind: preference", "memory-kind: unknown")
            if mutation == "memory-kind"
            else saved.replace("schema: preference-v1", "schema: unknown")
            if mutation == "scope"
            else saved.replace(
                '"schema": "preference-record-v1"', '"schema": "future-record"'
            )
        )
    )
    target.write_text(changed)
    packet = recall(
        host[2],
        RecallRequest("email", "queue", task=TaskFacts("email", "beta", "staging")),
    )
    assert TARGET not in {item.citation.ref.path for item in packet.items}


def test_equal_vocabulary_with_reversed_meaning_remains_a_visible_conflict(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Duplicate search may use tokens; accepted instruction equality cannot."""
    first = replace(
        change(), statement="Use result then details, not details then result."
    )
    second = replace(
        first,
        change_id="preference-2",
        statement="Use details then result, not result then details.",
    )
    assert (
        capture_preference(bind(host, first, proof(first)), first).status == "applied"
    )
    assert (
        capture_preference(bind(host, second, proof(second)), second).status
        == "applied"
    )
    item = recall(host[2], RecallRequest("email", "result details", task=SCOPE)).items[
        0
    ]
    assert (
        item.conflict and first.statement in item.text and second.statement in item.text
    )


@pytest.mark.parametrize(
    "operators", [("<", ">"), ("<=", ">="), ("=", "!="), ("+", "-")]
)
def test_opposed_operators_remain_visible_disputed_guidance(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    operators: tuple[str, str],
) -> None:
    first = replace(change(), statement=f"Keep timeout {operators[0]} 5 seconds.")
    second = replace(
        first,
        change_id="preference-2",
        statement=f"Keep timeout {operators[1]} 5 seconds.",
    )
    assert (
        capture_preference(bind(host, first, proof(first)), first).status == "applied"
    )
    assert (
        capture_preference(bind(host, second, proof(second)), second).status
        == "applied"
    )
    item = next(
        i
        for i in recall(host[2], RecallRequest("email", "timeout", task=SCOPE)).items
        if i.citation.ref.path == TARGET
    )
    assert item.conflict and item.confirmation == "disputed"
    assert first.statement in item.text and second.statement in item.text


def test_search_finds_existing_human_guidance_and_preserves_it(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Existing matching human prose is evidence, not permission to rewrite or clone."""
    proposal = change()
    target = host[2].vault / TARGET
    target.write_text(
        "---\ntitle: Email\nowner: human\n---\n# Email\n" + proposal.statement + "\n"
    )
    original = target.read_bytes()
    assert find_preferences(host[2], proposal).candidates == (NoteRef(TARGET),)
    with pytest.raises(ValueError, match="Existing preference"):
        bind(host, proposal, proof(proposal), target="wiki/Duplicate.md")
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "pending"
    )
    assert target.read_bytes() == original


def test_ambiguous_preference_records_are_reported_not_automatically_resolved(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Copied matching records cannot be silently chosen or replaced."""
    proposal = change()
    assert capture_preference(bind(host, proposal), proposal).status == "applied"
    (host[2].vault / "wiki/Duplicate.md").write_bytes(
        (host[2].vault / TARGET).read_bytes()
    )
    found = find_preferences(host[2], proposal)
    assert set(found.candidates) == {NoteRef(TARGET), NoteRef("wiki/Duplicate.md")}
    assert found.diagnostics[0].code == "ambiguous-preference"
    with pytest.raises(ValueError, match="Existing preference"):
        bind(host, change("preference-2"))


@pytest.mark.parametrize("example", [False, True])
def test_exact_cited_sources_are_checked_and_wikilinks_are_vault_qualified(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    example: bool,
) -> None:
    """Preference and example citations retain exact range/revision and safe links."""
    source = host[2].vault / "wiki/Source.md"
    citation = Citation(
        NoteRef("wiki/Source.md", "Source"),
        2,
        2,
        sha256(source.read_bytes()).hexdigest(),
    )
    evidence = (Evidence("Synthetic source evidence.", citation, "source"),)
    proposal = (
        replace(
            change(), examples=(WritingExample("Result first.", "draft", evidence),)
        )
        if example
        else replace(change(), evidence=evidence)
    )
    binding = bind(host, proposal, proof(proposal))
    source.write_text("# Source\nChanged source evidence.\n")
    assert capture_preference(binding, proposal).status == "failed"
    assert not (host[2].vault / TARGET).exists()
    with pytest.raises(ValueError, match="evidence|Evidence"):
        bind(host, proposal, proof(proposal))
    source.write_text("# Source\nSynthetic source evidence.\n")
    assert (
        capture_preference(bind(host, proposal, proof(proposal)), proposal).status
        == "applied"
    )
    saved = (host[2].vault / TARGET).read_text()
    assert "[[wiki/Source#Source]]" in saved and "[[Source]]" not in saved
    assert citation.revision in saved
    packet = recall(host[2], RecallRequest("email", "queue", task=SCOPE))
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert NoteRef("wiki/Source.md", "Source") in item.provenance


@pytest.mark.parametrize("grant", [True, False])
def test_actual_restricted_runtime_user_proof_and_later_email(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    grant: bool,
) -> None:
    """Use real user context, restricted child and completed proposal."""
    runtime, controller = receipt_runtime
    authority = controller.authority
    assert authority is not None
    root, child = controller.create(grant=grant, mode="plan")
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    proposal = change()
    # This literal test statement explicitly requests future activity guidance.
    # Read it back from native user-role context before issuing a host proof.
    runtime.completed_turn(root_id, proposal.statement)
    context = object_list(
        runtime.api(f"/api/session/{root_id}/context", deadline=Deadline.after(15))
    )
    messages = [
        m
        for m in context
        if m.get("type") == "user" and m.get("text") == proposal.statement
    ]
    assert len(messages) == 1
    user_receipt = UserConfirmation(
        proposal.statement, SCOPE, proposal.evidence, NOW, text_field(messages[0], "id")
    )
    if grant:
        scope = controller.scopes[child_id]
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        origin = replace(controller.origins[child_id], actor_id="synthetic-host-actor")
        controller.origins[child_id] = origin
        controller.bindings[child_id] = authority.bind_worker(
            child_id, scope, origin.location, origin=origin
        )
    payload = preference_payload(proposal)
    runtime.scripts["preference-proposal-observation"] = one_tool(
        "memory_propose", {"destination": TARGET, "content": payload}
    )
    prompt_worker(runtime, child, "preference-proposal-observation")
    wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    observed = controller.observations[controller.observe_completed(child_id)]
    assert (
        observed.proposal.content == payload and observed.proposal.destination == TARGET
    )
    target = authority.vault / TARGET
    assert not target.exists()
    if not grant:
        assert observed.binding is None
        return
    assert observed.binding is not None
    access = ReadAccess(
        authority.vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    # Root Tier 0 is synthetic host setup, never emitted or changed by capture.
    tier0 = authority.vault / "AGENTS.md"
    tier0.write_text(
        "---\nowner: human\n---\n# Safeguards\nNever send without approval.\n"
    )
    binding = bind_preference(
        authority,
        observed.binding,
        access,
        proposal,
        destination=NoteRef(TARGET),
        recorded_at=NOW,
        execution_id=observed.execution_id,
        confirmation=user_receipt,
    )
    assert capture_preference(binding, proposal).status == "applied"
    packet = recall(access, RecallRequest("email", "queue check", task=SCOPE))
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert item.confirmation == "confirmed"

    def later_email(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Generate a deterministic synthetic draft from actual delivered guidance."""
        deadline.remaining()
        assert proposal.statement in user_text(request)
        assert "Never send without approval." in user_text(request)
        return ProviderReply(
            content="Result: the synthetic check passed.\n"
            "Details: verification completed.\nStatus: draft, not sent."
        )

    runtime.scripts["later-email-task"] = later_email
    runtime.api(
        f"/api/session/{root_id}/prompt",
        {
            "text": "later-email-task\n"
            + (packet.tier0.text if packet.tier0 else "")
            + "\n"
            + item.text
        },
        deadline=Deadline.after(15),
    )
    deadline = Deadline.after(15)
    while True:
        later = object_list(
            runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        )
        texts = [
            text_field(part, "text")
            for message in later
            if message.get("type") == "assistant"
            for part in object_list(message.get("content", []))
            if part.get("type") == "text"
        ]
        if any(
            t.startswith("Result:") and "Status: draft, not sent." in t for t in texts
        ):
            break
        time.sleep(min(0.025, deadline.remaining()))
    unrelated = recall(
        access,
        RecallRequest(
            "debugging", "queue check", task=TaskFacts("debugging", "alpha", "staging")
        ),
    )
    assert TARGET not in {i.citation.ref.path for i in unrelated.items}
    assert (authority.vault / "protected.md").read_text() == "synthetic-protected\n"
