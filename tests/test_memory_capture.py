"""Synthetic protected daily capture through the public memory seam."""

import json
from collections.abc import Generator
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest
from markdown_it import MarkdownIt
from test_capture_authority import (
    ReceiptController,
    one_tool,
    prompt_worker,
    text_field,
    wait_tool_state,
)
from test_capture_authority import (
    receipt_runtime as receipt_runtime,
)

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    RootScope,
    SealedProposal,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    CaptureBinding,
    Citation,
    ClaimReceipt,
    DailyOutcome,
    Evidence,
    FollowUp,
    NoteRef,
    ReadAccess,
    bind_capture,
    capture,
)
from work_memory_runtime.support import Deadline
from work_memory_runtime.worker_runtime import WorkerRuntime


@pytest.fixture
def daily(tmp_path: Path) -> tuple[CaptureAuthority, RootScope, ReadAccess]:
    """Return a synthetic opted-in controller/scope/access with protected originals."""
    (tmp_path / "dev/daily").mkdir(parents=True)
    for path in ("raw/daily/2026-11-05.md", "AGENTS.md", "dev/adr/Decision.md"):
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("protected synthetic original\n")
    authority = CaptureAuthority(tmp_path, daily_directory="dev/daily")
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",)))
    access = ReadAccess(
        tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    return authority, scope, access


def planned(activity_id: str = "activity-1") -> DailyOutcome:
    """Return a literal supported planning outcome for activity_id; no exceptions."""
    return DailyOutcome(
        activity_id,
        "Plan a synthetic check",
        "planned",
        (Evidence("Agreed check remains planned, not executed."),),
        "synthetic v1",
    )


def bound(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    outcome: DailyOutcome,
    *,
    claims: tuple[ClaimReceipt, ...] = (),
    actor_id: str = "synthetic-actor-a",
) -> CaptureBinding:
    """Seal daily/outcome with host claims/actor_id; return binding.

    Authority errors propagate.
    """
    authority, scope, access = daily
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin(
            "child",
            "parent",
            "/synthetic/project",
            "incarnation",
            actor_id=actor_id,
        ),
    )
    return bind_capture(
        authority,
        source,
        access,
        outcome,
        recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        execution_id="message/tool-1",
        timezone=UTC,
        claims=claims,
    )


@pytest.mark.parametrize(
    "veto", ["unregistered", "no-grant", "off", "pause", "invalid"]
)
def test_daily_admission_denies_before_vault_metadata_or_content_access(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
    veto: str,
) -> None:
    authority, scope, access = daily
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    if veto == "unregistered":
        source = ExecutionBinding("unregistered")
    elif veto == "no-grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-06.md",))
        )
    elif veto == "off":
        authority.set_capture(scope, False)
    elif veto == "pause":
        authority.global_pause(True)
    else:
        authority.invalidate_root(scope)

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Denied daily admission accessed vault metadata/content")

    with monkeypatch.context() as boundary:
        for method in ("lstat", "stat", "open", "iterdir"):
            boundary.setattr(Path, method, forbidden)
        with pytest.raises(CaptureDenied):
            bind_capture(
                authority,
                source,
                access,
                planned(),
                recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
                execution_id="tool-1",
                timezone=UTC,
            )


def test_capture_appends_evidenced_planning_without_changing_human_bytes(
    tmp_path: Path,
) -> None:
    """Exercise a granted WorkPlanning source; preserve original bytes and stages."""
    (tmp_path / "dev/daily").mkdir(parents=True)
    note = tmp_path / "dev/daily/2026-11-05.md"
    human = (
        b"---\r\ntitle: Human day\r\ntype: project\r\n---\r\n"
        b"Human prose.\r\n- [ ] Human task\r\n"
    )
    note.write_bytes(human)
    authority = CaptureAuthority(tmp_path, daily_directory="dev/daily")
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",)))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "incarnation"),
    )
    access = ReadAccess(
        tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    outcome = DailyOutcome(
        "activity-1",
        "Plan a synthetic check",
        "planned",
        (Evidence("Agreed check remains planned, not executed."),),
        "synthetic v1",
    )
    binding = bind_capture(
        authority,
        source,
        access,
        outcome,
        recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        execution_id="message/tool-1",
        timezone=UTC,
    )
    result = capture(binding, outcome)
    assert result.status == "applied"
    assert result.job_id is None
    assert result.files[0].ref.path == "dev/daily/2026-11-05.md"
    assert note.read_bytes().startswith(human)
    assert b"Action: planned" in note.read_bytes()
    assert b"Agreed check remains planned" in note.read_bytes()
    saved = note.read_bytes()
    assert capture(binding, outcome).status == "applied"
    assert note.read_bytes() == saved


@pytest.mark.parametrize(
    "payload", [None, {}, {"root": "fake", "grant": True}, (), [planned()]]
)
def test_capture_malformed_payload_is_structured_and_has_no_effects(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    payload: object,
) -> None:
    """Untrusted shapes cannot turn receipt history or model controls into authority."""
    binding = bound(daily, planned())
    result = capture(binding, payload)  # ty: ignore[invalid-argument-type] - hostile boundary
    assert result.status == "failed"
    assert result.files == ()
    assert result.job_id is None
    assert not (daily[2].vault / "dev/daily/2026-11-05.md").exists()


@pytest.mark.parametrize(
    "outcome",
    [
        replace(planned(), activity_id="../escape"),
        replace(planned(), summary="password=fakeSecretNeverPersist"),
        replace(planned(), scope="api_key=fakeSecretNeverPersist"),
        replace(planned(), evidence=()),
        replace(planned(), evidence=(Evidence("token=fakeSecretNeverPersist"),)),
        replace(
            planned(), evidence=(Evidence("Excerpt\ntoken=fakeSecretNeverPersist"),)
        ),
        replace(planned(), evidence=(Evidence("Excerpt\n<!-- invalid marker -->"),)),
        replace(planned(), evidence=(Evidence("Excerpt\r\nAnother line"),)),
        replace(planned(), evidence=(Evidence("Excerpt\nAnother\u2028line"),)),
        replace(planned(), evidence=(Evidence("Excerpt\n" + "é" * 512),)),
        replace(planned(), evidence=(Evidence("invented source", role="source"),)),
        replace(planned(), action_stage="sent"),  # type: ignore[arg-type] - hostile stage
        replace(planned(), source_role="controller"),  # type: ignore[arg-type] - hostile role
        replace(planned(), communication_stage="sent"),
        replace(planned(), summary="claim\n<!-- injected marker -->"),
        replace(planned(), correction_of="activity-1"),
        replace(planned(), follow_up=FollowUp("human\n", "steal task")),
    ],
)
def test_capture_invalid_claims_never_persist_or_echo_sensitive_payload(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    outcome: DailyOutcome,
) -> None:
    """Bad stages/roles/markers and fake secrets fail before side effects."""
    binding = bound(daily, planned())
    result = capture(binding, outcome)
    assert result.status == "failed"
    assert "fakeSecretNeverPersist" not in repr(result)
    assert not (daily[2].vault / "dev/daily/2026-11-05.md").exists()


@pytest.mark.parametrize("stage", ["completed", "verified", "attempted"])
def test_parent_action_stage_requires_exact_host_receipt(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    stage: str,
) -> None:
    """Worker confidence/proposal completion is not parent execution evidence."""
    outcome = replace(planned(), action_stage=stage, source_role="root-action")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="receipt"):
        bound(daily, outcome)
    mismatched = ClaimReceipt(
        "Another action",
        "verified",
        None,
        "root-action",
        "Different check ran.",
        "proof-1",
    )
    with pytest.raises(ValueError, match="receipt"):
        bound(daily, outcome, claims=(mismatched,))
    assert not (daily[2].vault / "dev/daily/2026-11-05.md").exists()


@pytest.mark.parametrize("stage", ["planned", "attempted", "completed", "verified"])
def test_supported_action_stages_remain_explicit_in_durable_note(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    stage: str,
) -> None:
    """A trusted exact result supports only its stated stage, without promotion."""
    outcome = replace(planned(), action_stage=stage, source_role="root-action")  # type: ignore[arg-type]
    proof = ClaimReceipt(
        outcome.summary,
        outcome.action_stage,
        None,
        "root-action",
        "Synthetic command result supports this exact check.",
        "proof-1",
        scope=outcome.scope,
    )
    result = capture(bound(daily, outcome, claims=(proof,)), outcome)
    assert result.status == "applied"
    content = (daily[2].vault / "dev/daily/2026-11-05.md").read_text()
    assert f"Action: {stage}" in content
    assert "Receipt proof-1: Synthetic command result" in content
    assert "type: project" in content and "memory-kind: daily-history" in content
    assert "owner: agent" not in content and "type: daily" not in content


@pytest.mark.parametrize("communication", ["draft", "approved-draft", "sent"])
def test_communication_stage_never_confuses_draft_with_sent(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    communication: str,
) -> None:
    """Approved/sent require compatible actual host receipts, not worker assertion."""
    stage = "completed" if communication == "sent" else "planned"
    outcome = replace(
        planned(),
        action_stage=stage,
        communication_stage=communication,
        source_role="root-communication",
    )  # type: ignore[arg-type]
    if communication != "draft":
        with pytest.raises(ValueError, match="receipt"):
            bound(daily, outcome)
    proof = ClaimReceipt(
        outcome.summary,
        outcome.action_stage,
        outcome.communication_stage,
        outcome.source_role,
        "Synthetic host observation of this exact communication state.",
        "communication-1",
        scope=outcome.scope,
    )
    assert capture(bound(daily, outcome, claims=(proof,)), outcome).status == "applied"
    assert (
        f"Communication: {communication}"
        in (daily[2].vault / "dev/daily/2026-11-05.md").read_text()
    )


def test_human_edit_after_snapshot_returns_pending_without_overwrite(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A human intervening edit conflicts with the sealed expected bytes."""
    outcome = planned()
    binding = bound(daily, outcome)
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    human = b"Human intervened.\n- [x] Human task completed\n"
    note.write_bytes(human)
    result = capture(binding, outcome)
    assert result.status == "pending" and not result.files
    assert note.read_bytes() == human


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
def test_current_authority_vetoes_sealed_daily_application(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
) -> None:
    """Historical sealed origin never freezes current application permission."""
    authority, scope, access = daily
    outcome = planned()
    binding = bound(daily, outcome)
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-06.md",))
        )
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)
    assert capture(binding, outcome).status == "pending"
    assert not (access.vault / "dev/daily/2026-11-05.md").exists()


@pytest.fixture
def actual_daily_runtime(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
) -> Generator[tuple[WorkerRuntime, ReceiptController, ReadAccess], None, None]:
    """Reuse the genuine sealed-origin fixture; yield opted-in daily host scope."""
    runtime, controller = receipt_runtime
    vault = runtime.directory / "vault"
    (vault / "dev/daily").mkdir(parents=True)
    controller.authority = CaptureAuthority(vault, daily_directory="dev/daily")
    access = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    yield runtime, controller, access


@pytest.mark.parametrize("grant", [True, False])
def test_real_plan_origin_evidenced_capture_requires_independent_grant(
    actual_daily_runtime: tuple[WorkerRuntime, ReceiptController, ReadAccess],
    grant: bool,
) -> None:
    """Observe actual restricted child/tool/incarnation; Plan alone grants no writes."""
    runtime, controller, access = actual_daily_runtime
    root, child = controller.create(grant=grant, mode="plan")
    child_id = text_field(child, "id")
    authority = controller.authority
    assert authority is not None
    scope = controller.scopes[child_id]
    if grant:
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
        origin = controller.origins[child_id]
        controller.bindings[child_id] = authority.bind_worker(
            child_id,
            scope,
            origin.location,
            origin=origin,
        )
    outcome = planned()
    # The literal synthetic tool payload is compared to the actual observed result,
    # not trusted because a model said it completed or supplied origin/grant labels.
    payload = json.dumps(asdict(outcome), sort_keys=True, ensure_ascii=False)
    runtime.scripts["daily-source-observation"] = one_tool(
        "memory_propose",
        {"destination": "dev/daily/2026-11-05.md", "content": payload},
    )
    prompt_worker(runtime, child, "daily-source-observation")
    wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    handle = controller.observe_completed(child_id)
    observed = controller.observations[handle]
    assert observed.proposal.content == payload
    assert observed.proposal.destination == "dev/daily/2026-11-05.md"
    note = access.vault / "dev/daily/2026-11-05.md"
    assert not note.exists()
    runtime.completed_turn(text_field(root, "id"), "daily-parent-progress")
    if not grant:
        assert observed.binding is None
        with pytest.raises(CaptureDenied):
            controller.seal_observed(handle)
        assert not note.exists()
        return
    assert observed.binding is not None
    binding = bind_capture(
        authority,
        observed.binding,
        access,
        outcome,
        recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        execution_id=observed.execution_id,
        timezone=UTC,
    )
    # The sealed source is historical. Native chat deletion does not revoke the
    # current independent application grant or require re-reading live sessions.
    runtime.api(
        f"/api/session/{text_field(root, 'id')}",
        method="DELETE",
        deadline=Deadline.after(15),
    )
    result = capture(binding, outcome)
    assert result.status == "applied"
    assert result.files[0].new_revision == sha256(note.read_bytes()).hexdigest()
    assert observed.execution_id in note.read_text()
    assert "Agreed check remains planned" in note.read_text()
    assert (access.vault / "protected.md").read_text() == "synthetic-protected\n"


def test_newline_only_human_edit_during_atomic_write_is_a_real_conflict(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LF-to-CRLF is an intervening byte change, including the final commit check."""
    import os

    note = daily[2].vault / "dev/daily/2026-11-05.md"
    note.write_bytes(b"Human prose.\n- [ ] Immutable human task\n")
    outcome = planned()
    binding = bound(daily, outcome)
    original_fsync = os.fsync
    human = b"Human prose.\r\n- [ ] Immutable human task\r\n"

    def intervening_edit(fd: int) -> None:
        """Flush fd, emulate human save; return None; I/O errors propagate."""
        original_fsync(fd)
        note.write_bytes(human)

    monkeypatch.setattr(os, "fsync", intervening_edit)
    result = capture(binding, outcome)
    assert result.status == "pending"
    assert not result.files
    assert note.read_bytes() == human
    assert not tuple(note.parent.glob(".capture-*"))


def test_same_sealed_daily_outcome_can_resume_only_under_current_grant(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Off preserves history; deliberate resume checks current authority."""
    authority, scope, _ = daily
    outcome = planned()
    binding = bound(daily, outcome)
    authority.set_capture(scope, False)
    assert capture(binding, outcome).status == "pending"
    authority.set_capture(scope, True)
    assert capture(binding, outcome).status == "applied"


@pytest.mark.parametrize(
    "header",
    [
        "---\ntitle: A\ntitle: B\n---\nHuman task\n",
        "---\ntitle: !!python/object/apply:os.system [echo unsafe]\n---\n",
        "---\ntitle: unclosed\nHuman prose\n",
    ],
)
def test_malformed_human_metadata_is_preserved_and_capture_fails_safely(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    header: str,
) -> None:
    """Reuse the shared safe parser; never repair or dump human metadata implicitly."""
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    original = header.encode()
    note.write_bytes(original)
    outcome = planned()
    assert capture(bound(daily, outcome), outcome).status == "failed"
    assert note.read_bytes() == original


def test_trusted_daily_folder_configuration_rejects_existing_symlink_escape(
    tmp_path: Path,
) -> None:
    """Even trusted host configuration cannot opt in raw/ADR/policy or symlink scope."""
    (tmp_path / "raw/daily").mkdir(parents=True)
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev/daily").symlink_to(
        tmp_path / "raw/daily", target_is_directory=True
    )
    with pytest.raises(CaptureDenied):
        CaptureAuthority(tmp_path, daily_directory="dev/daily")


def test_routine_capture_never_has_a_multifile_or_arbitrary_path_interface(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """There is one dated target per logical application, no split-able target batch."""
    authority, scope, access = daily
    with pytest.raises(CaptureDenied):
        authority.register_grant(
            MemoryCaptureGrant(
                scope,
                tuple(f"dev/daily/2026-11-{day:02}.md" for day in range(1, 7)),
            )
        )
    binding = bound(daily, planned())
    result = capture(binding, tuple(planned(f"activity-{i}") for i in range(6)))  # ty: ignore[invalid-argument-type]
    assert result.status == "failed"
    assert not (access.vault / "dev/daily/2026-11-05.md").exists()


def test_followup_completion_requires_receipt_for_exact_task_and_scope(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """An unrelated completed command cannot certify an agent task completion."""
    first = replace(planned(), follow_up=FollowUp("task-1", "Check synthetic result"))
    assert capture(bound(daily, first), first).status == "applied"
    outcome = replace(
        planned("activity-2"),
        action_stage="verified",
        source_role="root-action",
        follow_up=FollowUp("task-1", "Check synthetic result", "completed"),
    )
    unrelated = ClaimReceipt(
        outcome.summary,
        "verified",
        None,
        "root-action",
        "Different task was verified.",
        "proof-1",
    )
    with pytest.raises(ValueError, match="receipt"):
        bound(daily, outcome, claims=(unrelated,))
    exact = replace(
        unrelated,
        scope=outcome.scope,
        follow_up=outcome.follow_up,
        observation="Exact task result was checked by the synthetic host.",
    )
    assert capture(bound(daily, outcome, claims=(exact,)), outcome).status == "applied"


@pytest.mark.parametrize(
    "destination",
    [
        "raw/daily/2026-11-05.md",
        "AGENTS.md",
        "CLAUDE.md",
        "dev/adr/Decision.md",
        "dev/projects/Work-Memory.md",
        "dev/daily/arbitrary.md",
        "dev/daily/../escape.md",
        "/tmp/escape.md",
        "dev/daily/20261105.md",
        "dev/daily/2026-11-05.md/child.md",
    ],
)
def test_exact_daily_zone_extension_cannot_grant_arbitrary_or_protected_targets(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    destination: str,
) -> None:
    """Only canonical dated direct shared daily children may extend wiki grants."""
    authority, scope, access = daily
    before = {p: p.read_bytes() for p in access.vault.rglob("*.md")}
    with pytest.raises(CaptureDenied):
        authority.register_grant(MemoryCaptureGrant(scope, (destination,)))
    assert {p: p.read_bytes() for p in access.vault.rglob("*.md")} == before


def test_symlink_replacement_after_seal_never_writes_outside_vault(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    tmp_path: Path,
) -> None:
    """A replaced target symlink is refused with both protected destinations intact."""
    outcome = planned()
    binding = bound(daily, outcome)
    original = tmp_path / "raw/daily/2026-11-05.md"
    before = original.read_bytes()
    (tmp_path / "dev/daily/2026-11-05.md").symlink_to(original)
    assert capture(binding, outcome).status == "failed"
    assert original.read_bytes() == before


def test_long_shared_history_keeps_full_bytes_and_bounds_only_new_entry(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A >8 KiB existing collaborative history is preserved without truncation."""
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    human = ("Human line.\n" * 2000).encode()
    note.write_bytes(human)
    outcome = planned()
    assert capture(bound(daily, outcome), outcome).status == "applied"
    assert note.read_bytes().startswith(human)
    assert len(note.read_bytes()) > 8192


def test_cited_source_is_resolved_and_durable_with_exact_revision(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Capture retains concise exact source support, not only ephemeral session IDs."""
    source = daily[2].vault / "raw/daily/2026-11-05.md"
    original = source.read_bytes()
    citation = Citation(
        NoteRef("raw/daily/2026-11-05.md"), 1, 1, sha256(original).hexdigest()
    )
    outcome = replace(
        planned(),
        evidence=(Evidence("protected synthetic original", citation, "source"),),
    )
    assert capture(bound(daily, outcome), outcome).status == "applied"
    saved = (daily[2].vault / "dev/daily/2026-11-05.md").read_text()
    assert "[[raw/daily/2026-11-05]] lines 1-1, sha256 " + citation.revision in saved
    assert source.read_bytes() == original


def test_cited_multiline_evidence_is_literal_and_retains_provenance(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Persist the exact cited excerpt and keep its Markdown inside the quote."""
    source = daily[2].vault / "raw/daily/2026-11-05.md"
    quote = (
        "Fictional excerpt\n# Heading\n```\n- [ ] Task with [[raw/daily/2026-11-05]]"
    )
    original = (quote + "\n").encode()
    source.write_bytes(original)
    citation = Citation(
        NoteRef("raw/daily/2026-11-05.md"), 1, 4, sha256(original).hexdigest()
    )
    outcome = replace(planned(), evidence=(Evidence(quote, citation, "source"),))
    binding = bound(daily, outcome)
    assert capture(binding, outcome).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    saved = note.read_text()
    (fence,) = [
        token
        for token in MarkdownIt("commonmark").parse(saved)
        if token.type == "fence"
    ]
    assert fence.content == quote + "\n"
    assert "[[raw/daily/2026-11-05]] lines 1-4, sha256 " + citation.revision in saved
    assert source.read_bytes() == original
    assert capture(binding, outcome).status == "applied"
    assert note.read_text() == saved


@pytest.mark.parametrize("fault", ["revision", "range", "quote", "path", "selector"])
def test_invalid_source_support_fails_without_note_side_effects(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    fault: str,
) -> None:
    """Missing/stale sources and invalid ranges/selectors cannot become evidence."""
    source = daily[2].vault / "raw/daily/2026-11-05.md"
    citation = Citation(
        NoteRef("raw/daily/2026-11-05.md"),
        1,
        1,
        sha256(source.read_bytes()).hexdigest(),
    )
    quote = "protected synthetic original"
    if fault == "revision":
        citation = replace(citation, revision="0" * 64)
    elif fault == "range":
        citation = replace(citation, end_line=10)
    elif fault == "path":
        citation = replace(citation, ref=NoteRef("../raw/daily/2026-11-05.md"))
    elif fault == "selector":
        citation = replace(citation, ref=NoteRef(citation.ref.path, "Missing"))
    else:
        quote = "An invented fact"
    outcome = replace(planned(), evidence=(Evidence(quote, citation, "source"),))
    binding = bound(daily, planned() if fault == "path" else outcome)
    assert capture(binding, outcome).status == "failed"
    assert not (daily[2].vault / "dev/daily/2026-11-05.md").exists()


def test_corrections_and_agent_followup_state_append_without_rewriting_history(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Later corrections/tasks refer to identifiable prior agent activity only."""
    first = replace(planned(), follow_up=FollowUp("task-1", "Check synthetic result"))
    assert capture(bound(daily, first), first).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    before = note.read_bytes()
    correction = replace(
        planned("activity-2"),
        correction_of="activity-1",
        follow_up=FollowUp("task-1", "Check synthetic result", "cancelled"),
    )
    assert capture(bound(daily, correction), correction).status == "applied"
    assert note.read_bytes().startswith(before)
    assert b"Correction of: `activity-1`" in note.read_bytes()
    assert b"state: cancelled" in note.read_bytes()
    unchanged = note.read_bytes()
    invalid = replace(
        planned("activity-3"),
        follow_up=FollowUp("human-task", "Human task", "cancelled"),
    )
    assert capture(bound(daily, invalid), invalid).status == "failed"
    assert note.read_bytes() == unchanged


def test_retry_through_fresh_host_binding_deduplicates_stable_activity(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Fresh source registration with same activity does not append a duplicate."""
    outcome = planned()
    assert capture(bound(daily, outcome), outcome).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    before = note.read_bytes()
    assert capture(bound(daily, outcome), outcome).status == "applied"
    assert note.read_bytes() == before
    changed = replace(outcome, summary="A conflicting same-ID claim")
    assert capture(bound(daily, changed), changed).status == "failed"
    assert note.read_bytes() == before


def test_retry_does_not_certify_an_entry_edited_under_unchanged_activity_marker(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Stable IDs alone are not proof that the originally applied outcome remains."""
    outcome = planned()
    assert capture(bound(daily, outcome), outcome).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    changed = note.read_bytes().replace(
        b"Plan a synthetic check", b"Human revised claim"
    )
    note.write_bytes(changed)
    result = capture(bound(daily, outcome), outcome)
    assert result.status == "failed"
    assert not result.files
    assert note.read_bytes() == changed


@pytest.mark.parametrize("control", ["off", "pause", "policy", "grant", "invalid"])
def test_same_binding_retry_honors_current_veto_without_revoking_past_receipt(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Current veto returns pending; the earlier actual save remains historical."""
    import os

    authority, scope, access = daily
    outcome = planned()
    binding = bound(daily, outcome)
    saved_result = capture(binding, outcome)
    assert saved_result.status == "applied"
    note = access.vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    saved_revision = saved_result.files[0].new_revision
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "policy":
        authority.reload_policy()
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-06.md",))
        )
    else:
        authority.invalidate_root(scope)

    def no_rewrite(source: str | Path, destination: str | Path) -> None:
        """Fail any source/destination rename; a retry has no new file effect."""
        pytest.fail("Already-persisted retry must not rewrite")

    monkeypatch.setattr(os, "replace", no_rewrite)
    retried = capture(binding, outcome)
    assert retried.status == "pending"
    assert not retried.files and retried.job_id is None
    assert note.read_bytes() == saved
    assert saved_result.status == "applied"
    assert saved_result.files[0].new_revision == saved_revision


def test_snapshot_and_retry_do_not_use_unbounded_note_reads(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Public host admission and capture use bounded exact reads, including CRLF."""
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    human = b"Human prose.\r\n- [ ] Human task\r\n"
    note.write_bytes(human)
    original_read = Path.read_bytes

    def forbid_unbounded(path: Path) -> bytes:
        """Reject unbounded note reads; return other path bytes; I/O propagates."""
        if path == note:
            pytest.fail("Daily note read must be bounded before allocation")
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", forbid_unbounded)
    outcome = planned()
    binding = bound(daily, outcome)
    assert capture(binding, outcome).status == "applied"
    assert capture(binding, outcome).status == "applied"
    assert capture(bound(daily, outcome), outcome).status == "applied"
    assert original_read(note).startswith(human)


@pytest.mark.parametrize("retry", ["not-yet-applied", "same-binding", "fresh-binding"])
def test_giant_intervening_save_refuses_application_and_stable_id_retry(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    retry: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An over-limit human save stays untouched; stable IDs cannot bypass the bound."""
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    note.write_bytes(b"Human prose.\r\n- [ ] Immutable human task\r\n")
    outcome = planned()
    binding = bound(daily, outcome)
    if retry != "not-yet-applied":
        assert capture(binding, outcome).status == "applied"
    if retry == "fresh-binding":
        binding = bound(daily, outcome)
    prefix = note.read_bytes()
    human = prefix + b"privateSensitiveFixtureDoNotEcho\r\n" + b"x" * (2 * 1048576)
    note.write_bytes(human)
    original_read = Path.read_bytes

    def forbid_unbounded(path: Path) -> bytes:
        """Reject unbounded note reads; preserve other paths; I/O propagates."""
        if path == note:
            pytest.fail("Oversized daily note must never be read without a bound")
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", forbid_unbounded)
    result = capture(binding, outcome)
    assert result.status == "pending"
    assert not result.files and result.job_id is None
    assert "privateSensitiveFixtureDoNotEcho" not in repr(result)
    assert original_read(note) == human


@pytest.mark.parametrize(
    "other_project,actor_id",
    [
        ("/synthetic/other-project", "synthetic-actor-a"),
        ("/synthetic/project", "synthetic-actor-b"),
    ],
)
@pytest.mark.parametrize("state", ["cancelled", "completed"])
def test_unrelated_origin_cannot_change_another_actors_followup(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    other_project: str,
    actor_id: str,
    state: Literal["cancelled", "completed"],
) -> None:
    """A valid grant is not ownership of another project's exact agent task line."""
    first = replace(planned(), follow_up=FollowUp("task-1", "Check synthetic result"))
    assert capture(bound(daily, first), first).status == "applied"
    authority, _, access = daily
    note = access.vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    other = authority.register_scope(other_project, mode="work-build")
    authority.register_grant(MemoryCaptureGrant(other, ("dev/daily/2026-11-05.md",)))
    source = authority.bind_worker(
        "other-child",
        other,
        other_project,
        origin=VerifiedOrigin(
            "other-child", "other-root", other_project, "other-life", actor_id=actor_id
        ),
    )
    update = replace(
        planned("activity-2"),
        action_stage="verified" if state == "completed" else "planned",
        follow_up=FollowUp("task-1", "Check synthetic result", state),
    )
    proof = ClaimReceipt(
        update.summary,
        update.action_stage,
        None,
        update.source_role,
        "Exact synthetic task result was checked.",
        "proof-ownership",
        scope=update.scope,
        follow_up=update.follow_up,
    )
    binding = bind_capture(
        authority,
        source,
        access,
        update,
        recorded_at=datetime(2026, 11, 5, 13, tzinfo=UTC),
        execution_id="other-message/tool",
        timezone=UTC,
        claims=(proof,),
    )
    assert capture(binding, update).status == "failed"
    assert note.read_bytes() == saved


def test_same_logical_actor_project_can_update_followup_from_a_later_root(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Trusted ownership survives native root/worker/incarnation lifetime changes."""
    first = replace(planned(), follow_up=FollowUp("task-1", "Check synthetic result"))
    assert capture(bound(daily, first), first).status == "applied"
    authority, _, access = daily
    note = access.vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    later = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(later, ("dev/daily/2026-11-05.md",)))
    source = authority.bind_worker(
        "later-child",
        later,
        "/synthetic/project",
        origin=VerifiedOrigin(
            "later-child",
            "later-root",
            "/synthetic/project",
            "later-incarnation",
            actor_id="synthetic-actor-a",
        ),
    )
    update = replace(
        planned("activity-2"),
        follow_up=FollowUp("task-1", "Check synthetic result", "cancelled"),
    )
    binding = bind_capture(
        authority,
        source,
        access,
        update,
        recorded_at=datetime(2026, 11, 5, 13, tzinfo=UTC),
        execution_id="later-message/tool",
        timezone=UTC,
    )
    assert capture(binding, update).status == "applied"
    assert note.read_bytes().startswith(saved)
    assert note.read_bytes().count(b"Agent owner: ") == 2


def test_intact_legacy_followup_without_owner_is_unknown_not_shared(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Missing ownership stays unknown despite intact markers and checksum."""
    first = replace(planned(), follow_up=FollowUp("task-1", "Check synthetic result"))
    assert capture(bound(daily, first), first).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    text = note.read_text()
    start = text.index("<!-- work-memory:activity ")
    checksum_start = text.index("<!-- work-memory:entry-sha256 ")
    prefix = "".join(
        line
        for line in text[start:checksum_start].splitlines(keepends=True)
        if not line.startswith("Agent owner: ")
    )
    old_checksum = text[checksum_start:].split(" -->", 1)[0].rsplit(" ", 1)[1]
    legacy = (
        (text[:start] + prefix + text[checksum_start:])
        .replace(
            old_checksum,
            sha256(prefix.encode()).hexdigest(),
        )
        .encode()
    )
    note.write_bytes(legacy)
    update = replace(
        planned("activity-2"),
        follow_up=FollowUp("task-1", "Check synthetic result", "cancelled"),
    )
    assert capture(bound(daily, update), update).status == "failed"
    assert note.read_bytes() == legacy


@pytest.mark.parametrize("control", [None, "off", "pause", "policy", "grant"])
def test_actorless_nontask_fresh_retry_is_idempotent_under_current_authority(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Optional actor identity cannot break an otherwise valid exact non-task retry."""
    import os

    authority, scope, access = daily
    outcome = planned()
    first = capture(bound(daily, outcome, actor_id=""), outcome)
    assert first.status == "applied"
    note = access.vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    fresh = bound(daily, outcome, actor_id="")
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "policy":
        authority.reload_policy()
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-06.md",))
        )

    def no_rewrite(source: str | Path, destination: str | Path) -> None:
        """Reject source/destination rename; exact actorless retries are read-only."""
        pytest.fail("Actorless retry must not rewrite the saved note")

    monkeypatch.setattr(os, "replace", no_rewrite)
    retried = capture(fresh, outcome)
    assert retried.status == ("applied" if control is None else "pending")
    assert note.read_bytes() == saved
    assert first.status == "applied"
    if control is None:
        assert retried.files[0].new_revision == sha256(saved).hexdigest()
    else:
        assert not retried.files


@pytest.mark.parametrize("state", ["cancelled", "completed"])
def test_actorless_retry_exception_cannot_authorize_followup_state_changes(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    state: Literal["cancelled", "completed"],
) -> None:
    """The non-task retry exception never grants unknown actors task ownership."""
    task = FollowUp("task-1", "Check synthetic result")
    first = replace(planned(), follow_up=task)
    assert capture(bound(daily, first), first).status == "applied"
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    update = replace(
        planned("activity-2"),
        action_stage="verified",
        follow_up=replace(task, state=state),
    )
    proof = ClaimReceipt(
        update.summary,
        update.action_stage,
        None,
        update.source_role,
        "Exact synthetic task result was checked.",
        "proof-unknown",
        scope=update.scope,
        follow_up=update.follow_up,
    )
    assert (
        capture(bound(daily, update, actor_id="", claims=(proof,)), update).status
        == "failed"
    )
    assert note.read_bytes() == saved


def test_actorless_nontask_retry_does_not_certify_another_original_project(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Exact non-task retry still requires the same original verified project."""
    authority, _, access = daily
    outcome = planned()
    assert capture(bound(daily, outcome, actor_id=""), outcome).status == "applied"
    note = access.vault / "dev/daily/2026-11-05.md"
    saved = note.read_bytes()
    project = "/synthetic/another-project"
    scope = authority.register_scope(project, mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",)))
    source = authority.bind_worker(
        "new-worker",
        scope,
        project,
        origin=VerifiedOrigin("new-worker", "new-root", project, "new-life"),
    )
    binding = bind_capture(
        authority,
        source,
        access,
        outcome,
        recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        execution_id="new-execution",
        timezone=UTC,
    )
    assert capture(binding, outcome).status == "failed"
    assert note.read_bytes() == saved


def test_host_timezone_derives_date_and_worker_cannot_supply_a_target(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """The host calendar fixes daily location, including midnight boundaries."""
    authority, scope, access = daily
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "incarnation"),
    )
    outcome = planned()
    binding = bind_capture(
        authority,
        source,
        access,
        outcome,
        recorded_at=datetime(2026, 11, 6, 1, tzinfo=UTC),
        execution_id="message/tool",
        timezone=timezone(timedelta(hours=-3)),
    )
    assert capture(binding, outcome).files[0].ref.path == "dev/daily/2026-11-05.md"
    assert not (access.vault / "dev/daily/2026-11-06.md").exists()


def test_forged_sealed_receipt_and_readonly_origin_have_no_write_authority(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Copied tokens/root names and read-only modes cannot create grants."""
    authority, _, access = daily
    outcome = planned()
    binding = replace(bound(daily, outcome), sealed=SealedProposal("fake"))
    assert capture(binding, outcome).status == "pending"
    readonly = authority.register_scope("/synthetic/project", mode="readonly")
    with pytest.raises(CaptureDenied):
        authority.register_grant(
            MemoryCaptureGrant(readonly, ("dev/daily/2026-11-05.md",))
        )
    grantless = authority.register_scope("/synthetic/project", mode="work-plan")
    with pytest.raises(CaptureDenied):
        authority.bind_worker("child", grantless, "/synthetic/project")
    assert not (access.vault / "dev/daily/2026-11-05.md").exists()


@pytest.mark.parametrize(
    "access_change",
    [
        {"context": "personal"},
        {"context": "ineligible"},
        {"routing_profile": ""},
        {"routing_profile": "worker-claimed-approved-provider"},
    ],
)
def test_unverified_read_scope_profile_cannot_use_a_sealed_capture_binding(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    access_change: dict[str, str],
) -> None:
    """A worker's model/provider/root labels cannot substitute for trusted routing."""
    outcome = planned()
    binding = bound(daily, outcome)
    hostile = replace(binding.access, **access_change)
    result = capture(replace(binding, access=hostile), outcome)
    assert result.status == "failed"
    assert not (daily[2].vault / "dev/daily/2026-11-05.md").exists()


def test_failed_actual_file_write_is_never_reported_as_applied(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Actual I/O error yields no receipt or fabricated durable accepted job."""
    import os

    outcome = planned()
    binding = bound(daily, outcome)

    def failed_replace(source: str | Path, destination: str | Path) -> None:
        """Reject synthetic source/destination rename with an actual OSError."""
        raise OSError("synthetic disk unavailable")

    monkeypatch.setattr(os, "replace", failed_replace)
    with pytest.raises(OSError, match="disk unavailable"):
        capture(binding, outcome)
    note = daily[2].vault / "dev/daily/2026-11-05.md"
    assert not note.exists()
    assert not tuple(note.parent.glob(".capture-*"))


@pytest.mark.parametrize("role", ["observation", "interpretation"])
def test_shared_evidence_extraction_keeps_daily_observations_unpromoted(
    daily: tuple[CaptureAuthority, RootScope, ReadAccess],
    role: Literal["observation", "interpretation"],
) -> None:
    """Common evidence reuse does not invent stage proof or confirmation for daily."""
    outcome = replace(
        planned(),
        evidence=(Evidence("Synthetic hypothesis, not verified.", role=role),),
    )
    binding = bound(daily, outcome)
    result = capture(binding, outcome)
    assert result.status == "applied" and result.job_id is None
    note = daily[2].vault / result.files[0].ref.path
    saved = note.read_bytes()
    assert f"- {role}: Synthetic hypothesis, not verified.".encode() in saved
    assert b"Action: planned" in saved
    assert b"last-confirmed" not in saved and b"confirmation: confirmed" not in saved
    assert capture(bound(daily, outcome), outcome).status == "applied"
    assert note.read_bytes() == saved
