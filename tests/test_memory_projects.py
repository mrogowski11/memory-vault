"""Current project state through public binding, application and focused recall."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    RootScope,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    DailyOutcome,
    Evidence,
    FileReceipt,
    NoteRef,
    ProjectBinding,
    ProjectField,
    ProjectUpdate,
    ProjectVerification,
    ReadAccess,
    RecallRequest,
    bind_capture,
    bind_project_update,
    capture,
    recall,
    update_project,
)

TARGET = "dev/projects/Synthetic-Project.md"
SOURCE = "raw/check.md"
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
EARLIER = datetime(2026, 11, 4, 10, tzinfo=UTC)


@pytest.fixture
def host(tmp_path: Path) -> tuple[CaptureAuthority, RootScope, ReadAccess]:
    """Return synthetic exact-granted host, with immutable cited source."""
    (tmp_path / "dev/projects").mkdir(parents=True)
    (tmp_path / "dev/daily").mkdir()
    (tmp_path / "raw").mkdir()
    (tmp_path / "AGENTS.md").write_text("---\nowner: human\n---\n# Safeguards\n")
    (tmp_path / SOURCE).write_text(
        "# Check\nDeliver synthetic checks.\nWaiting for fixture.\n"
        "Run focused checks.\nUse offline fixtures.\nKeep accepted interface.\n"
        "Fixture available.\nDeliver expanded checks.\n"
    )
    authority = CaptureAuthority(
        tmp_path,
        daily_directory="dev/daily",
        publication_destinations=(TARGET,),
    )
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(
        MemoryCaptureGrant(scope, (TARGET, "dev/daily/2026-11-05.md"))
    )
    access = ReadAccess(
        tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    return authority, scope, access


def field(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    *,
    kind: Literal["goal", "constraint", "decision", "blocker", "next-step"] = "goal",
    text: str = "Deliver synthetic checks.",
    line: int = 2,
    at: datetime = EARLIER,
    replaces: str | None = None,
) -> ProjectField:
    """Return typed field with exact public source citation for the supplied text."""
    revision = sha256((host[2].vault / SOURCE).read_bytes()).hexdigest()
    return ProjectField(
        field_id=kind,
        kind=kind,
        text=text,
        evidence=Evidence(
            text, Citation(NoteRef(SOURCE), line, line, revision), "source"
        ),
        evidenced_at=at,
        verified_at=at,
        replaces=replaces,
    )


def bound(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    change: ProjectUpdate,
    *,
    actor: str = "actor",
    now: datetime = NOW,
) -> ProjectBinding:
    """Bind a verified synthetic source to one host-selected project note."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", actor),
    )
    return bind_project_update(
        authority,
        source,
        access,
        change,
        destination=NoteRef(TARGET),
        recorded_at=now,
        execution_id="tool-1",
        verifications=tuple(
            ProjectVerification(
                f, f.verified_at, f.kind == "decision", evidenced_at=f.evidenced_at
            )
            for f in change.fields
            if f.verified_at is not None
        ),
    )


def test_supported_project_creation_and_focused_later_retrieval(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    binding = bound(host, change)
    assert not (host[2].vault / TARGET).exists()
    result = update_project(binding, change)
    assert result.status == "applied" and result.job_id is None
    assert result.files[0].ref == NoteRef(TARGET)
    packet = recall(
        host[2],
        RecallRequest(
            "project-context", "synthetic", focus=(NoteRef(TARGET, "Current state"),)
        ),
    )
    assert packet.status == "ok"
    text = "\n".join(
        item.text for item in packet.items if item.citation.ref.path == TARGET
    )
    assert "Deliver synthetic checks." in text
    assert "Evidence time: 2026-11-04" in text
    assert "Verified: 2026-11-04" in text
    assert "Edited: 2026-11-05" in text
    assert all("daily" not in item.citation.ref.path for item in packet.items)


def test_newer_supported_delta_retains_other_fields_and_accepted_decision(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    initial = ProjectUpdate(
        "change-1",
        "Synthetic-Project",
        (
            field(host),
            field(host, kind="blocker", text="Waiting for fixture.", line=3),
            field(host, kind="decision", text="Keep accepted interface.", line=6),
        ),
    )
    assert update_project(bound(host, initial), initial).status == "applied"
    later = ProjectUpdate(
        "change-2",
        "Synthetic-Project",
        (
            field(
                host,
                kind="blocker",
                text="Fixture available.",
                line=7,
                at=NOW,
                replaces="Waiting for fixture.",
            ),
        ),
    )
    assert update_project(bound(host, later), later).status == "applied"
    packet = recall(
        host[2],
        RecallRequest("inspect", "project", focus=(NoteRef(TARGET, "Current state"),)),
    )
    text = "\n".join(
        item.text for item in packet.items if item.citation.ref.path == TARGET
    )
    assert "Deliver synthetic checks." in text
    assert "Keep accepted interface." in text
    assert "Fixture available." in text
    assert "Waiting for fixture." not in text


@pytest.mark.parametrize("selector", ["Check", "^goal-support"])
def test_retained_source_relationship_selector_survives_unrelated_delta(
    host: tuple[CaptureAuthority, RootScope, ReadAccess], selector: str
) -> None:
    if selector.startswith("^"):
        source = host[2].vault / SOURCE
        source.write_text(
            source.read_text().replace(
                "Deliver synthetic checks.\n",
                "Deliver synthetic checks. ^goal-support\n\n",
            )
        )
    goal = field(host)
    citation = goal.evidence.citation
    assert citation is not None
    goal = replace(
        goal,
        evidence=replace(
            goal.evidence, citation=replace(citation, ref=NoteRef(SOURCE, selector))
        ),
    )
    initial = ProjectUpdate("change-1", "Synthetic-Project", (goal,))
    assert update_project(bound(host, initial), initial).status == "applied"
    link = f"[[raw/check#{selector}]]"
    assert link in (host[2].vault / TARGET).read_text()
    later = ProjectUpdate(
        "change-2",
        "Synthetic-Project",
        (
            field(
                host,
                kind="blocker",
                text="Waiting for fixture.",
                line=4 if selector.startswith("^") else 3,
            ),
        ),
    )
    assert update_project(bound(host, later), later).status == "applied"
    packet = recall(
        host[2],
        RecallRequest(
            "inspect", "project", focus=(NoteRef(TARGET, "Source relationships"),)
        ),
    )
    text = "\n".join(
        item.text for item in packet.items if item.citation.ref.path == TARGET
    )
    assert link in text
    assert "[[raw/check]]" in text


@pytest.mark.parametrize(
    "scenario",
    ["older", "equal-conflict", "unacknowledged", "decision", "verification"],
)
def test_stale_or_contradictory_evidence_is_pending_without_rewriting_supported_state(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    scenario: str,
) -> None:
    kind = "decision" if scenario == "decision" else "goal"
    text = (
        "Keep accepted interface."
        if kind == "decision"
        else "Deliver synthetic checks."
    )
    line = 6 if kind == "decision" else 2
    initial_field = field(host, kind=kind, text=text, line=line, at=NOW)
    initial = ProjectUpdate("change-1", "Synthetic-Project", (initial_field,))
    assert update_project(bound(host, initial), initial).status == "applied"
    before = (host[2].vault / TARGET).read_bytes()
    at = EARLIER if scenario == "older" else NOW
    if scenario in ("unacknowledged", "decision", "verification"):
        at = NOW + timedelta(hours=1)
    incoming = field(
        host,
        kind=kind,
        text="Deliver expanded checks.",
        line=8,
        at=at,
        replaces=text if scenario != "unacknowledged" else None,
    )
    if scenario == "verification":
        dated = host[2].vault / "raw/later.md"
        quote = f"Evidence time: {at.isoformat()}. {text}"
        dated.write_text(quote + "\n")
        incoming = replace(
            incoming,
            text=text,
            evidence=Evidence(
                quote,
                Citation(
                    NoteRef("raw/later.md"),
                    1,
                    1,
                    sha256(dated.read_bytes()).hexdigest(),
                ),
                "source",
            ),
            verified_at=None,
        )
    later = ProjectUpdate("change-2", "Synthetic-Project", (incoming,))
    result = update_project(bound(host, later, now=NOW + timedelta(hours=2)), later)
    assert result.status == "pending" and not result.files
    assert result.diagnostics[0].code in (
        "stale-project-evidence",
        "disputed-project-update",
    )
    assert (host[2].vault / TARGET).read_bytes() == before


def test_proposed_followup_and_unconfirmed_decision_are_not_current_commitments(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    initial = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    assert update_project(bound(host, initial), initial).status == "applied"
    proposed = replace(
        field(host, kind="next-step", text="Run focused checks.", line=4),
        confirmation="proposed",
        verified_at=None,
    )
    decision = replace(
        field(host, kind="decision", text="Keep accepted interface.", line=6),
        confirmation="disputed",
        verified_at=None,
    )
    later = ProjectUpdate("change-2", "Synthetic-Project", (proposed, decision))
    assert update_project(bound(host, later), later).status == "applied"
    packet = recall(
        host[2],
        RecallRequest("inspect", "project", focus=(NoteRef(TARGET, "Current state"),)),
    )
    text = "\n".join(
        item.text for item in packet.items if item.citation.ref.path == TARGET
    )
    assert "Deliver synthetic checks." in text
    assert "Run focused checks." not in text
    pending = recall(
        host[2],
        RecallRequest(
            "inspect", "project", focus=(NoteRef(TARGET, "Pending and disputed"),)
        ),
    )
    pending_text = "\n".join(
        item.text for item in pending.items if item.citation.ref.path == TARGET
    )
    assert "next-step (proposed): Run focused checks." in pending_text
    assert "decision (disputed): Keep accepted interface." in pending_text
    assert "Not accepted, completed, or a user commitment." in pending_text
    assert b"- [x]" not in (host[2].vault / TARGET).read_bytes()


@pytest.mark.parametrize("confirmation", ["proposed", "disputed"])
@pytest.mark.parametrize("same_claim", [False, True])
def test_distinct_provisional_claims_and_evidence_survive_later_updates_and_recall(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    confirmation: Literal["proposed", "disputed"],
    same_claim: bool,
) -> None:
    initial = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    assert update_project(bound(host, initial), initial).status == "applied"
    claims = (
        "Deliver expanded checks.",
        "Deliver expanded checks." if same_claim else "Use offline fixtures.",
    )
    candidates: list[ProjectField] = []
    for number, text in enumerate(claims, start=1):
        path = f"raw/dispute-{number}.md"
        source = host[2].vault / path
        source.write_text(text + "\n")
        candidate = replace(
            field(host),
            text=text,
            evidence=Evidence(
                text,
                Citation(NoteRef(path), 1, 1, sha256(source.read_bytes()).hexdigest()),
                "source",
            ),
            confirmation=confirmation,
            verified_at=None,
        )
        candidates.append(candidate)
        change = ProjectUpdate(f"dispute-{number}", "Synthetic-Project", (candidate,))
        assert update_project(bound(host, change), change).status == "applied"
    # A new delta repeating the exact record must not consume another retained slot.
    repeat = ProjectUpdate("dispute-repeat", "Synthetic-Project", (candidates[-1],))
    assert update_project(bound(host, repeat), repeat).status == "applied"
    pending = recall(
        host[2],
        RecallRequest(
            "inspect", "project", focus=(NoteRef(TARGET, "Pending and disputed"),)
        ),
    )
    pending_text = "\n".join(
        item.text for item in pending.items if item.citation.ref.path == TARGET
    )
    if same_claim:
        assert pending_text.count(f"goal ({confirmation}): {claims[0]}") == 2
    else:
        assert all(f"goal ({confirmation}): {text}" in pending_text for text in claims)
    relationships = recall(
        host[2],
        RecallRequest(
            "inspect", "project", focus=(NoteRef(TARGET, "Source relationships"),)
        ),
    )
    relationship_text = "\n".join(
        item.text for item in relationships.items if item.citation.ref.path == TARGET
    )
    assert "[[raw/dispute-1]]" in relationship_text
    assert "[[raw/dispute-2]]" in relationship_text
    current = recall(
        host[2],
        RecallRequest("inspect", "project", focus=(NoteRef(TARGET, "Current state"),)),
    )
    current_text = "\n".join(
        item.text for item in current.items if item.citation.ref.path == TARGET
    )
    assert "Deliver synthetic checks." in current_text
    assert all(text not in current_text for text in claims)


def test_project_links_actual_applied_daily_receipt_without_rewriting_history(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    authority, scope, access = host
    # Shared policy relationship required by the existing daily renderer.
    (access.vault / "dev/projects/Work-Memory.md").write_text("# Work memory\n")
    source = authority.bind_worker(
        "daily-child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin(
            "daily-child", "parent", "/synthetic/project", "v1", "actor"
        ),
    )
    outcome = DailyOutcome(
        "history-1",
        "Plan synthetic checks",
        "planned",
        (Evidence("The check remains planned."),),
        "synthetic",
    )
    daily = capture(
        bind_capture(
            authority,
            source,
            access,
            outcome,
            recorded_at=NOW,
            execution_id="daily-tool",
            timezone=UTC,
        ),
        outcome,
    )
    assert daily.status == "applied"
    daily_path = access.vault / daily.files[0].ref.path
    saved = daily_path.read_bytes()
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    project_source = authority.bind_worker(
        "project-child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin(
            "project-child", "parent", "/synthetic/project", "v1", "actor"
        ),
    )
    binding = bind_project_update(
        authority,
        project_source,
        access,
        change,
        destination=NoteRef(TARGET),
        recorded_at=NOW,
        execution_id="project-tool",
        history=daily.files[0],
        verifications=(
            ProjectVerification(change.fields[0], EARLIER, evidenced_at=EARLIER),
        ),
    )
    result = update_project(binding, change)
    assert result.status == "applied" and len(result.files) == 1
    assert daily_path.read_bytes() == saved
    note = (access.vault / TARGET).read_text()
    assert "[[dev/daily/2026-11-05]]" in note
    assert "history-1" in note
    packet = recall(
        access,
        RecallRequest(
            "project-context",
            "synthetic",
            focus=(NoteRef(TARGET, "Current state"),),
            max_notes=1,
        ),
    )
    assert all("daily" not in item.citation.ref.path for item in packet.items)


def test_unproved_worker_event_time_cannot_make_an_old_quote_current(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    source = host[2].vault / "raw/dated.md"
    old_text = "Deliver synthetic checks."
    new_text = "Deliver expanded checks."
    old_quote = f"Evidence time: {EARLIER.isoformat()}. {old_text}"
    new_quote = f"Evidence time: {NOW.isoformat()}. {new_text}"
    source.write_text(old_quote + "\n" + new_quote + "\n")
    revision = sha256(source.read_bytes()).hexdigest()
    current = replace(
        field(host),
        text=new_text,
        evidence=Evidence(
            new_quote, Citation(NoteRef("raw/dated.md"), 2, 2, revision), "source"
        ),
        evidenced_at=NOW,
        verified_at=None,
    )
    initial = ProjectUpdate("change-1", "Synthetic-Project", (current,))
    assert update_project(bound(host, initial), initial).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    stale = replace(
        current,
        text=old_text,
        evidence=Evidence(
            old_quote, Citation(NoteRef("raw/dated.md"), 1, 1, revision), "source"
        ),
        evidenced_at=NOW + timedelta(hours=1),
        replaces=new_text,
    )
    change = ProjectUpdate("change-2", "Synthetic-Project", (stale,))
    with pytest.raises(ValueError, match="evidence time|event time"):
        bound(host, change, now=NOW + timedelta(hours=2))
    actual_stale = replace(stale, evidenced_at=EARLIER)
    stale_change = replace(change, fields=(actual_stale,))
    result = update_project(bound(host, stale_change), stale_change)
    assert result.status == "pending" and not result.files
    assert result.diagnostics[0].code == "stale-project-evidence"
    assert (host[2].vault / TARGET).read_bytes() == saved
    packet = recall(
        host[2],
        RecallRequest("inspect", "project", focus=(NoteRef(TARGET, "Current state"),)),
    )
    text = "\n".join(i.text for i in packet.items if i.citation.ref.path == TARGET)
    assert new_text in text and old_text not in text


@pytest.mark.parametrize("event_time", [None, NOW])
def test_host_check_time_alone_or_mismatched_event_time_is_not_event_support(
    host: tuple[CaptureAuthority, RootScope, ReadAccess], event_time: datetime | None
) -> None:
    authority, scope, access = host
    candidate = field(host)
    change = ProjectUpdate("change-1", "Synthetic-Project", (candidate,))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    with pytest.raises(ValueError, match="event time|verification"):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
            verifications=(
                ProjectVerification(candidate, EARLIER, evidenced_at=event_time),
            ),
        )
    assert not (access.vault / TARGET).exists()


def test_host_verification_receipt_cannot_be_discarded_by_an_unverified_field(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    authority, scope, access = host
    candidate = replace(field(host), verified_at=None)
    change = ProjectUpdate("change-1", "Synthetic-Project", (candidate,))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    with pytest.raises(ValueError, match="verification|Verification"):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
            verifications=(ProjectVerification(candidate, EARLIER),),
        )
    assert not (access.vault / TARGET).exists()


def test_worker_verification_date_or_supported_decision_label_is_not_host_confirmation(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    change = ProjectUpdate(
        "change-1",
        "Synthetic-Project",
        (field(host, kind="decision", text="Keep accepted interface.", line=6),),
    )
    with pytest.raises(ValueError, match="verification|confirmation"):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
        )
    assert not (access.vault / TARGET).exists()


def test_all_five_supported_fields_have_focused_current_state_and_planned_next_step(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    fields = (
        field(host),
        field(host, kind="constraint", text="Use offline fixtures.", line=5),
        field(host, kind="decision", text="Keep accepted interface.", line=6),
        field(host, kind="blocker", text="Waiting for fixture.", line=3),
        field(host, kind="next-step", text="Run focused checks.", line=4),
    )
    change = ProjectUpdate("change-1", "Synthetic-Project", fields)
    assert update_project(bound(host, change), change).status == "applied"
    packet = recall(
        host[2],
        RecallRequest(
            "inspect",
            "synthetic",
            focus=(NoteRef(TARGET, "Current state"),),
            max_notes=1,
        ),
    )
    text = "\n".join(item.text for item in packet.items)
    assert all(f.text in text for f in fields)
    assert "Planned follow-up only; not completed or a user commitment." in text


def test_human_frontmatter_prose_tasks_and_accepted_decisions_are_byte_preserved(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    initial = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    assert update_project(bound(host, initial), initial).status == "applied"
    note = host[2].vault / TARGET
    header, section = note.read_bytes().split(b"---\n", 2)[1:]
    prefix = (
        b"---\n"
        + header.replace(b"scope: work\n", b"scope: work\naliases: [Human-Name]\n")
        + b"---\nHuman introduction.\r\n- [ ] Human task\r\n"
        + b"Accepted human decision: preserve compatibility.\r\n"
    )
    suffix = b"\r\nHuman postscript.\r\n"
    note.write_bytes(prefix + section + suffix)
    technical = host[2].vault / "dev/projects/Technical-Article.md"
    technical.write_bytes(b"# Technical article\r\nHuman accepted explanation.\r\n")
    article = technical.read_bytes()
    raw = (host[2].vault / SOURCE).read_bytes()
    later = ProjectUpdate(
        "change-2",
        "Synthetic-Project",
        (
            field(
                host,
                text="Deliver expanded checks.",
                line=8,
                at=NOW,
                replaces="Deliver synthetic checks.",
            ),
        ),
    )
    result = update_project(bound(host, later), later)
    assert result.status == "applied"
    assert note.read_bytes().startswith(prefix) and note.read_bytes().endswith(suffix)
    assert technical.read_bytes() == article
    assert (host[2].vault / SOURCE).read_bytes() == raw
    assert len(result.files) == 1


@pytest.mark.parametrize(
    "owner", ["unmanaged-human", "other-actor", "other-project", "edited-section"]
)
def test_no_claimed_owner_or_grant_can_take_over_human_or_other_project_content(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    owner: str,
) -> None:
    initial = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    assert update_project(bound(host, initial), initial).status == "applied"
    note = host[2].vault / TARGET
    if owner == "unmanaged-human":
        note.write_text(
            "---\ntitle: Human project\ntype: project\nowner: agent\n---\n"
            "Human accepted decision.\n"
        )
    elif owner == "edited-section":
        note.write_bytes(
            note.read_bytes().replace(
                b"Deliver synthetic checks.", b"Human revised state."
            )
        )
    saved = note.read_bytes()
    change = ProjectUpdate(
        "change-2",
        "Synthetic-Project",
        (field(host, kind="blocker", text="Waiting for fixture.", line=3),),
    )
    if owner == "other-project":
        authority, _, access = host
        scope = authority.register_scope("/synthetic/other", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        source = authority.bind_worker(
            "other",
            scope,
            "/synthetic/other",
            origin=VerifiedOrigin(
                "other", "parent-other", "/synthetic/other", "v2", "actor"
            ),
        )
        binding = bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="other-tool",
            verifications=(
                ProjectVerification(change.fields[0], EARLIER, evidenced_at=EARLIER),
            ),
        )
    else:
        binding = bound(
            host, change, actor="other" if owner == "other-actor" else "actor"
        )
    result = update_project(binding, change)
    assert result.status in ("pending", "failed") and not result.files
    assert note.read_bytes() == saved


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
@pytest.mark.parametrize("retry", [False, True])
def test_current_authority_vetoes_project_application_and_retry(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
    retry: bool,
) -> None:
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    binding = bound(host, change)
    if retry:
        applied = update_project(binding, change)
        assert applied.status == "applied"
    note = host[2].vault / TARGET
    saved = note.read_bytes() if note.exists() else None
    authority, scope, _ = host
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)
    result = update_project(binding, change)
    assert result.status == "pending" and not result.files
    assert (note.read_bytes() if note.exists() else None) == saved


@pytest.mark.parametrize("fresh", [False, True])
def test_intact_retry_is_noop_and_does_not_advance_verification_or_editing(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    fresh: bool,
) -> None:
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    binding = bound(host, change)
    assert update_project(binding, change).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    if fresh:
        binding = bound(host, change, now=NOW + timedelta(days=1))
    result = update_project(binding, change)
    assert result.status == "applied" and result.job_id is None
    assert (host[2].vault / TARGET).read_bytes() == saved


@pytest.mark.parametrize(
    "scenario", ["uncited", "quote", "future", "invalid-kind", "duplicate-id"]
)
def test_invalid_or_unjustified_supported_updates_have_no_effects(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    scenario: str,
) -> None:
    candidate = field(host)
    if scenario == "uncited":
        candidate = replace(candidate, evidence=Evidence(candidate.text))
    elif scenario == "quote":
        candidate = replace(
            candidate, evidence=replace(candidate.evidence, text="Invented support.")
        )
    elif scenario == "future":
        candidate = replace(
            candidate, evidenced_at=NOW + timedelta(days=1), verified_at=None
        )
    elif scenario == "invalid-kind":
        candidate = replace(candidate, kind="completion")
    fields = (candidate, candidate) if scenario == "duplicate-id" else (candidate,)
    change = ProjectUpdate("change-1", "Synthetic-Project", fields)
    with pytest.raises(ValueError, match="project|Project|Supported|Duplicate"):
        bound(host, change)
    assert not (host[2].vault / TARGET).exists()


def test_sealed_delta_cannot_be_replaced_and_source_revision_is_checked_again(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    binding = bound(host, change)
    assert (
        update_project(binding, replace(change, title="Different-Project")).status
        == "failed"
    )
    source = host[2].vault / SOURCE
    source.write_bytes(source.read_bytes() + b"Intervening edit.\n")
    assert update_project(binding, change).status == "failed"
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("scenario", ["missing", "non-daily", "invented-id"])
def test_invented_history_receipts_are_rejected_without_saved_history_claims(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    scenario: str,
) -> None:
    authority, scope, access = host
    path = "dev/daily/2026-11-05.md" if scenario != "non-daily" else SOURCE
    receipt = FileReceipt(NoteRef(path), None, "0" * 64, ("invented",))
    if scenario == "invented-id":
        daily = access.vault / path
        daily.write_text("---\nmemory-kind: daily-history\n---\nHuman history only.\n")
        receipt = replace(receipt, new_revision=sha256(daily.read_bytes()).hexdigest())
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    with pytest.raises(ValueError, match="History|history|Invalid isoformat"):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
            history=receipt,
            verifications=(
                ProjectVerification(change.fields[0], EARLIER, evidenced_at=EARLIER),
            ),
        )
    assert not (access.vault / TARGET).exists()


@pytest.mark.parametrize(
    "path",
    [
        "dev/projects/Work-Memory.md",
        "dev/projects/work-memory/V1-Contract.md",
        "wiki/concepts/State.md",
    ],
)
def test_policy_and_technical_knowledge_are_not_project_state_targets(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    path: str,
) -> None:
    authority, scope, access = host
    change = ProjectUpdate("change-1", "Synthetic-Project", (field(host),))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    with pytest.raises((ValueError, CaptureDenied)):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(path),
            recorded_at=NOW,
            execution_id="tool-1",
            verifications=(ProjectVerification(change.fields[0], EARLIER),),
        )
    assert not (access.vault / path).exists()


def test_uncited_provisional_interpretation_is_retained_without_current_status_claim(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    (host[2].vault / "dev/projects/Work-Memory.md").write_text("# Work memory\n")
    proposed = replace(
        field(host, kind="next-step", text="Run focused checks.", line=4),
        confirmation="proposed",
        verified_at=None,
        evidence=Evidence("Perhaps focused checks could help.", role="interpretation"),
    )
    change = ProjectUpdate("change-1", "Synthetic-Project", (proposed,))
    result = update_project(bound(host, change), change)
    assert result.status == "applied"
    packet = recall(
        host[2],
        RecallRequest(
            "inspect",
            "synthetic",
            focus=(NoteRef(TARGET, "Pending and disputed"),),
            max_notes=1,
        ),
    )
    assert any(
        "next-step (proposed): Run focused checks." in i.text for i in packet.items
    )
    current = recall(
        host[2],
        RecallRequest(
            "inspect",
            "synthetic",
            focus=(NoteRef(TARGET, "Current state"),),
            max_notes=1,
        ),
    )
    assert all("Run focused checks." not in i.text for i in current.items)


def test_bounded_retained_state_overflow_is_pending_without_truncating_prior_fields(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    text = "Synthetic goal " + "x" * 340 + "."
    source = host[2].vault / SOURCE
    source.write_bytes(source.read_bytes() + (text + "\n").encode())
    prior: bytes | None = None
    for number in range(1, 13):
        candidate = replace(field(host, text=text, line=9), field_id=f"goal-{number}")
        change = ProjectUpdate(f"change-{number}", "Synthetic-Project", (candidate,))
        result = update_project(bound(host, change), change)
        if result.status != "applied":
            assert result.status == "pending" and not result.files
            assert (host[2].vault / TARGET).read_bytes() == prior
            break
        prior = (host[2].vault / TARGET).read_bytes()
    else:
        pytest.fail("Retained state was not bounded")


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
def test_project_history_is_not_read_before_current_source_grant_admission(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
    control: str,
) -> None:
    authority, scope, access = host
    candidate = replace(
        field(host),
        confirmation="proposed",
        verified_at=None,
        evidence=Evidence("Potential synthetic goal.", role="interpretation"),
    )
    change = ProjectUpdate("change-1", "Synthetic-Project", (candidate,))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    history = FileReceipt(
        NoteRef("dev/daily/2026-11-05.md"), None, "0" * 64, ("history-1",)
    )
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)

    def forbidden_read(*args: object, **kwargs: object) -> None:
        raise AssertionError("Denied project admission accessed vault content")

    monkeypatch.setattr(Path, "open", forbidden_read)
    with pytest.raises(CaptureDenied):
        bind_project_update(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
            history=history,
        )
