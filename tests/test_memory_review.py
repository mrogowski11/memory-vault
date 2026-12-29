"""Bounded review and actual-delivery acknowledgement at public host seams."""

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from test_memory_adapters import NOW, fixture_host, operation
from test_memory_jobs import PLAN, accepted, setup
from test_memory_preferences import bind as bind_preference_fixture
from test_memory_preferences import change as preference_change
from test_memory_preferences import host as preference_fixture
from test_memory_preferences import proof as preference_proof
from test_memory_projects import bound as bind_project_fixture
from test_memory_projects import field as project_field
from test_memory_projects import host as project_fixture

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    RootScope,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    JobPlan,
    LocalDeliveryReceipt,
    ProjectUpdate,
    PublicationChange,
    ReviewAccess,
    accept_job,
    acknowledge_delivery,
    authorize_job,
    bind_job,
    capture_preference,
    inspect_job,
    inspect_review,
    local_delivery_receipt,
    open_digest_store,
    open_jobs,
    prepare_digest,
    resume_job,
    update_project,
)
from work_memory_runtime.memory.recall import NoteRef, ReadAccess

preference_host = preference_fixture
project_host = project_fixture


def access(vault: Path) -> ReviewAccess:
    """Return synthetic host-selected read scope; no capture grant is issued."""
    return ReviewAccess(
        ReadAccess(
            vault,
            "verified-work",
            "trusted-compatible-text-http-explicit-key",
            lexical_roots=("wiki/allowed",),
        ),
        "synthetic-reader-a",
    )


def note(vault: Path, path: str, confirmation: str = "provisional") -> None:
    """Create synthetic observation; propagate filesystem errors."""
    target = vault / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "---\ntitle: Never echo this title\ntype: concept\n"
        "tags: [technical-observation]\nsources: []\n"
        f"confirmation: {confirmation}\n---\n"
        "# Private transcript\npassword=synthetic-secret\n",
        encoding="utf-8",
    )


def test_review_is_read_only_bounded_and_host_scoped(tmp_path: Path) -> None:
    note(tmp_path, "wiki/allowed/Uncertain.md")
    note(tmp_path, "wiki/other/Excluded.md")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*.md")}
    result = inspect_review(access(tmp_path))
    assert result.status == "ok"
    assert len(result.candidates) == 1
    assert result.candidates[0].ref == NoteRef("wiki/allowed/Uncertain.md")
    assert result.candidates[0].status == "provisional"
    assert result.candidates[0].domain == "observation"
    assert "password" not in repr(result)
    assert "Never echo" not in result.summary
    assert "[[wiki/allowed/Uncertain]]" in result.summary
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*.md")}


def test_prepare_is_not_delivery_and_only_exact_host_receipt_advances_day(
    tmp_path: Path,
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/Uncertain.md")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    reader = access(vault)
    now = datetime(2026, 11, 6, 23, 30, tzinfo=UTC)
    with open_digest_store(
        reader,
        state_directory=state,
        timezone=ZoneInfo("Europe/Warsaw"),
        surface="synthetic-local",
    ) as store:
        prepared = prepare_digest(store, reader, now=now)
        assert prepared.status == "ready" and prepared.local_date == "2026-11-07"
        assert prepare_digest(store, reader, now=now).status == "ready"
        assert not (state / "review-delivery.json").exists()
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=now
        )
        assert acknowledge_delivery(store, reader, receipt, now=now) == "recorded"
        assert prepare_digest(store, reader, now=now).status == "unchanged"
    with open_digest_store(
        reader,
        state_directory=state,
        timezone=ZoneInfo("Europe/Warsaw"),
        surface="synthetic-local",
    ) as store:
        assert prepare_digest(store, reader, now=now).status == "unchanged"


def test_retired_preparation_cannot_issue_receipt_or_exhaust_capacity(
    tmp_path: Path,
) -> None:
    from work_memory_runtime.memory.review import retire_prepared_digest

    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/Uncertain.md")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    reader = access(vault)
    now = datetime(2026, 11, 6, 23, 30, tzinfo=UTC)
    with open_digest_store(
        reader,
        state_directory=state,
        timezone=ZoneInfo("UTC"),
        surface="synthetic-local",
    ) as store:
        for _ in range(40):
            prepared = prepare_digest(store, reader, now=now)
            assert prepared.status == "ready"
            assert retire_prepared_digest(store, replace(prepared)) is False
            assert retire_prepared_digest(store, prepared) is True
            assert retire_prepared_digest(store, prepared) is False
            with pytest.raises(ValueError, match="mismatch"):
                local_delivery_receipt(
                    store, prepared, delivered_text=prepared.summary, delivered_at=now
                )
        assert not (state / "review-delivery.json").exists()


def test_bounds_fingerprint_all_omitted_candidates_without_merging_conflicts(
    tmp_path: Path,
) -> None:
    for name in ("A", "B", "C"):
        note(tmp_path, f"wiki/allowed/{name}.md", "disputed")
    result = inspect_review(access(tmp_path), max_items=1, max_bytes=512)
    assert result.status == "ok" and len(result.candidates) == 1
    assert result.omitted == 5
    assert len(result.summary.encode()) <= 512
    assert result.candidates[0].status == "disputed"
    note(tmp_path, "wiki/allowed/C.md", "provisional")
    assert (
        inspect_review(access(tmp_path), max_items=1).fingerprint != result.fingerprint
    )


@pytest.mark.parametrize("context", ["personal", "ineligible"])
def test_denied_before_vault_or_private_state_access(
    tmp_path: Path, context: str
) -> None:
    reader = access(tmp_path / "absent")
    reader = replace(reader, read=replace(reader.read, context=context))
    assert inspect_review(reader).status == "denied"
    with pytest.raises(CaptureDenied, match="Verified work"):
        open_digest_store(
            reader,
            state_directory=tmp_path / "absent-state",
            timezone=ZoneInfo("UTC"),
            surface="local",
        )
    assert not (tmp_path / "absent-state").exists()


def test_job_history_remains_honest_under_current_off_pause_and_no_regrant(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        reader = ReviewAccess(read, "host-reader", jobs, (job_id,))
        reviewed = inspect_review(reader)
        assert reviewed.jobs[0].status == "accepted"
        assert reviewed.jobs[0].accepted and reviewed.jobs[0].cursor == 0
        authority.set_capture(scope, False)
        authority.global_pause(True)
        assert resume_job(jobs, job_id).status == "pending"
        # The persisted public inspection is accepted, not the transient retry veto.
        assert (
            inspect_review(reader).jobs[0].status
            == inspect_job(jobs, job_id).status
            == "accepted"
        )
        assert not inspect_review(ReviewAccess(read, "other-reader", jobs)).jobs
        assert not (read.vault / "wiki/concepts/Result.md").exists()
    with open_jobs(CaptureAuthority(read.vault), read, state_directory=state) as jobs:
        assert (
            inspect_review(ReviewAccess(read, "host-reader", jobs, (job_id,)))
            .jobs[0]
            .status
            == "accepted"
        )
        assert resume_job(jobs, job_id).status == "pending"


def test_applied_receipts_are_historical_after_note_edit(tmp_path: Path) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        applied = resume_job(jobs, job_id)
        assert applied.status == "applied"
        (read.vault / "wiki/concepts/Result.md").write_text("Human changed this.\n")
        reviewed = inspect_review(ReviewAccess(read, "host-reader", jobs, (job_id,)))
        assert reviewed.jobs[0].status == "applied"
        assert reviewed.jobs[0].historical_receipts == applied.files
        assert reviewed.jobs[0].applied_refs == (NoteRef("wiki/concepts/Result.md"),)
        assert "Human changed" not in reviewed.summary


@pytest.mark.parametrize(
    ("start", "same_day", "next_day"),
    [
        (
            "2026-03-29T00:30:00+00:00",
            "2026-03-29T01:30:00+00:00",
            "2026-03-29T22:00:00+00:00",
        ),
        (
            "2026-10-25T00:30:00+00:00",
            "2026-10-25T01:30:00+00:00",
            "2026-10-25T23:00:00+00:00",
        ),
    ],
)
def test_local_calendar_day_handles_dst_and_changed_backlog(
    tmp_path: Path, start: str, same_day: str, next_day: str
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    instant = datetime.fromisoformat(start)
    with open_digest_store(
        reader,
        state_directory=state,
        timezone=ZoneInfo("Europe/Warsaw"),
        surface="local",
    ) as store:
        prepared = prepare_digest(store, reader, now=instant)
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=instant
        )
        assert acknowledge_delivery(store, reader, receipt, now=instant) == "recorded"
        assert (
            prepare_digest(store, reader, now=datetime.fromisoformat(same_day)).status
            == "unchanged"
        )
        assert (
            prepare_digest(store, reader, now=datetime.fromisoformat(next_day)).status
            == "ready"
        )
        note(vault, "wiki/allowed/B.md")
        assert (
            prepare_digest(store, reader, now=datetime.fromisoformat(same_day)).status
            == "ready"
        )


def test_arbitrary_copied_foreign_or_stale_receipts_cannot_record_delivery(
    tmp_path: Path,
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    with open_digest_store(
        reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
    ) as store:
        prepared = prepare_digest(store, reader, now=now)
        for copy, text, at in (
            (replace(prepared), prepared.summary, now),
            (prepared, "context injected", now),
            (prepared, prepared.summary, datetime(2026, 11, 7, 12, tzinfo=UTC)),
        ):
            with pytest.raises(ValueError, match="mismatch"):
                local_delivery_receipt(
                    store, copy, delivered_text=text, delivered_at=at
                )
        assert (
            acknowledge_delivery(store, reader, LocalDeliveryReceipt(), now=now)
            == "rejected"
        )
        assert acknowledge_delivery(store, reader, True, now=now) == "rejected"  # ty: ignore[invalid-argument-type]
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=now
        )
        other = replace(reader, audience_key="other-verified-reader")
        assert acknowledge_delivery(store, other, receipt, now=now) == "rejected"
        assert not (state / "review-delivery.json").exists()
        prepared = prepare_digest(store, reader, now=now)
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=now
        )
        note(vault, "wiki/allowed/B.md")
        assert acknowledge_delivery(store, reader, receipt, now=now) == "rejected"
        assert not (state / "review-delivery.json").exists()


@pytest.mark.parametrize("boundary", ["receipt", "ack"])
@pytest.mark.parametrize("forward", [True, False])
def test_fallback_fold_orders_delivery_and_ack_by_instant(
    tmp_path: Path, boundary: str, forward: bool
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    zone = ZoneInfo("Europe/Warsaw")
    first = datetime(2026, 10, 25, 2, 30, tzinfo=zone, fold=0)
    second = datetime(2026, 10, 25, 2, 15, tzinfo=zone, fold=1)
    earlier, later = (first, second) if forward else (second, first)
    with open_digest_store(
        reader, state_directory=state, timezone=zone, surface="synthetic-local"
    ) as store:
        prepared = prepare_digest(store, reader, now=earlier)
        assert prepared.status == "ready" and prepared.local_date == "2026-10-25"
        if boundary == "receipt" and not forward:
            with pytest.raises(ValueError, match="mismatch"):
                local_delivery_receipt(
                    store,
                    prepared,
                    delivered_text=prepared.summary,
                    delivered_at=later,
                )
        else:
            receipt = local_delivery_receipt(
                store,
                prepared,
                delivered_text=prepared.summary,
                delivered_at=later if boundary == "receipt" else earlier,
            )
            assert acknowledge_delivery(store, reader, receipt, now=later) == (
                "recorded" if forward else "rejected"
            )
        assert (state / "review-delivery.json").exists() is forward
        assert prepare_digest(store, reader, now=second).status == (
            "unchanged" if forward else "ready"
        )


def test_current_read_authority_is_required_at_acknowledgement(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    with open_digest_store(
        reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
    ) as store:
        prepared = prepare_digest(store, reader, now=now)
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=now
        )
        revoked = replace(
            reader, read=replace(reader.read, routing_profile="unapproved")
        )
        assert prepare_digest(store, revoked, now=now).status == "denied"
        assert acknowledge_delivery(store, revoked, receipt, now=now) == "denied"
        assert not (state / "review-delivery.json").exists()


def test_threaded_preparations_reuse_exact_handle_and_ack_is_one_shot(
    tmp_path: Path,
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    with open_digest_store(
        reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
    ) as store:

        def prepare(_: int) -> object:
            return prepare_digest(store, reader, now=now)

        with ThreadPoolExecutor(max_workers=4) as pool:
            prepared = list(pool.map(prepare, range(50)))
        assert all(p is prepared[0] for p in prepared)
        digest = prepare_digest(store, reader, now=now)
        receipt = local_delivery_receipt(
            store, digest, delivered_text=digest.summary, delivered_at=now
        )
        assert acknowledge_delivery(store, reader, receipt, now=now) == "recorded"
        assert acknowledge_delivery(store, reader, receipt, now=now) == "rejected"
        saved = json.loads((state / "review-delivery.json").read_text())
        assert len(saved["deliveries"]) == 1
        assert (state / "review-delivery.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "fault",
    [
        "symlink-root",
        "symlink-record",
        "hardlink-record",
        "mode-root",
        "mode-record",
        "corrupt",
        "oversized",
        "second-owner",
    ],
)
def test_private_state_rejects_unsafe_or_concurrently_owned_paths(
    tmp_path: Path, fault: str
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    record = state / "review-delivery.json"
    if fault == "symlink-root":
        link = tmp_path / "link"
        link.symlink_to(state)
        state = link
    elif fault == "symlink-record":
        record.symlink_to(tmp_path / "missing")
    elif fault in ("hardlink-record", "mode-record", "corrupt", "oversized"):
        record.write_text("x" * 65537 if fault == "oversized" else "bad")
        record.chmod(0o644 if fault == "mode-record" else 0o600)
        if fault == "hardlink-record":
            os.link(record, tmp_path / "linked")
    elif fault == "mode-root":
        state.chmod(0o755)
    if fault == "second-owner":
        with open_digest_store(
            reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
        ):
            with pytest.raises((OSError, ValueError)):
                open_digest_store(
                    reader,
                    state_directory=state,
                    timezone=ZoneInfo("UTC"),
                    surface="local",
                )
    else:
        with pytest.raises((OSError, ValueError)):
            open_digest_store(
                reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
            )


def test_storage_failure_never_successfully_acknowledges_or_changes_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = tmp_path / "vault"
    note(vault, "wiki/allowed/A.md")
    reader = access(vault)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    before = (vault / "wiki/allowed/A.md").read_bytes()
    with open_digest_store(
        reader, state_directory=state, timezone=ZoneInfo("UTC"), surface="local"
    ) as store:
        prepared = prepare_digest(store, reader, now=now)
        receipt = local_delivery_receipt(
            store, prepared, delivered_text=prepared.summary, delivered_at=now
        )

        def fail_fsync(fd: int) -> None:
            raise OSError("private exception token=do-not-echo")

        monkeypatch.setattr(os, "fsync", fail_fsync)
        assert acknowledge_delivery(store, reader, receipt, now=now) == "failed"
        assert prepare_digest(store, reader, now=now).status == "invalid"
        assert not (state / "review-delivery.json").exists()
    assert before == (vault / "wiki/allowed/A.md").read_bytes()


def test_provisional_preference_resolution_uses_same_domain_path_with_fresh_proof(
    preference_host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    proposal = preference_change()
    assert (
        capture_preference(
            bind_preference_fixture(preference_host, proposal), proposal
        ).status
        == "applied"
    )
    reader = ReviewAccess(preference_host[2], "host-user")
    reviewed = inspect_review(reader)
    assert reviewed.candidates[0].domain == "preference"
    assert reviewed.candidates[0].status == "provisional"
    before = (reader.read.vault / "wiki/Email-Preference.md").read_bytes()
    assert inspect_review(reader) == reviewed
    assert before == (reader.read.vault / "wiki/Email-Preference.md").read_bytes()
    fresh = replace(proposal, change_id="explicit-resolution")
    assert (
        capture_preference(
            bind_preference_fixture(preference_host, fresh, preference_proof(fresh)),
            fresh,
        ).status
        == "applied"
    )
    assert not inspect_review(reader).candidates


def test_project_pending_and_disputed_refs_do_not_promote_fields(
    project_host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    pending = replace(
        project_field(project_host), verified_at=None, confirmation="proposed"
    )
    disputed = replace(
        project_field(
            project_host, kind="blocker", text="Waiting for fixture.", line=3
        ),
        verified_at=None,
        confirmation="disputed",
    )
    change = ProjectUpdate("unresolved", "Synthetic-Project", (pending, disputed))
    assert (
        update_project(bind_project_fixture(project_host, change), change).status
        == "applied"
    )
    result = inspect_review(ReviewAccess(project_host[2], "host-user"))
    assert result.status == "ok"
    assert {c.status for c in result.candidates} == {"pending", "disputed"}
    assert {c.ref for c in result.candidates} == {
        NoteRef("dev/projects/Synthetic-Project.md", "Pending and disputed")
    }
    assert "Waiting for fixture" not in result.summary
    assert all(c.domain == "project" for c in result.candidates)


@pytest.mark.parametrize("kind", ["preference", "observation"])
def test_damaged_confirmed_support_remains_in_review_and_digest(
    tmp_path: Path, kind: str
) -> None:
    authority, read, state = fixture_host(tmp_path)
    op = operation(read, kind)
    plan = JobPlan("confirmed-1", (op,))
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        accepted = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert accepted.job_id is not None
        authorize_job(jobs, accepted.job_id, current_scope=scope)
        assert resume_job(jobs, accepted.job_id).status == "applied"
    reader = ReviewAccess(read, "host-reader")
    assert inspect_review(reader).status == "ok"
    assert not inspect_review(reader).candidates
    target = read.vault / op.destination.path
    text = target.read_text()
    fence = "work-memory-preference" if kind == "preference" else "json"
    match = re.search(r"```" + fence + r"\n([^\n]+)\n```", text)
    assert match is not None
    record = json.loads(match[1])
    if kind == "preference":
        record["events"][0]["confirmation"]["receipt_id"] = "invalid receipt !"
    else:
        record["verification"]["evidence"] = {"grant": True}
    target.write_text(
        text[: match.start(1)] + json.dumps(record) + text[match.end(1) :]
    )
    damaged = target.read_bytes()
    result = inspect_review(reader)
    assert result.status == "ok"
    assert [(c.domain, c.status, c.ref) for c in result.candidates] == [
        (kind, "provisional", op.destination)
    ]
    assert "grant" not in result.summary and "invalid receipt" not in result.summary
    digest_state = tmp_path / "digest-state"
    digest_state.mkdir(mode=0o700)
    with open_digest_store(
        reader,
        state_directory=digest_state,
        timezone=ZoneInfo("UTC"),
        surface="synthetic-local",
    ) as store:
        prepared = prepare_digest(store, reader, now=NOW)
        assert prepared.status == "ready"
        assert "provisional" in prepared.summary
        assert not (digest_state / "review-delivery.json").exists()
    assert target.read_bytes() == damaged


@pytest.mark.parametrize(
    "fault",
    [
        "note-symlink",
        "root-symlink",
        "fifo",
        "malformed-preference",
        "oversized-note",
        "many-notes",
    ],
)
def test_candidate_input_is_bounded_canonical_and_errors_do_not_echo(
    tmp_path: Path, fault: str
) -> None:
    note(tmp_path, "wiki/allowed/A.md")
    target = tmp_path / "wiki/allowed/B.md"
    if fault == "note-symlink":
        target.symlink_to(tmp_path / "wiki/allowed/A.md")
    elif fault == "root-symlink":
        target = tmp_path / "wiki/linked"
        target.symlink_to(tmp_path / "wiki/allowed")
    elif fault == "fifo":
        os.mkfifo(target)
    elif fault == "malformed-preference":
        target.write_text("---\nmemory-kind: preference\n---\npassword=private\n")
    elif fault == "oversized-note":
        target.write_text("x" * 1048577)
    else:
        for i in range(257):
            note(tmp_path, f"wiki/allowed/C{i}.md")
    reader = access(tmp_path)
    if fault == "root-symlink":
        reader = replace(
            reader, read=replace(reader.read, lexical_roots=("wiki/linked",))
        )
    result = inspect_review(reader)
    # Damaged preference support is provisional, never confirmed.
    if fault == "malformed-preference":
        assert result.status == "ok"
        assert any(
            c.domain == "preference" and c.status == "provisional"
            for c in result.candidates
        )
    else:
        assert (
            result.status == "invalid" and not result.candidates and not result.summary
        )
    assert "password" not in repr(result)


def test_closed_job_owner_and_corrupt_job_records_are_safe_inspection_failures(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        _, job_id, _ = accepted(jobs)
        reader = ReviewAccess(read, "host-reader", jobs, (job_id,))
        (state / "jobs" / (job_id + ".json")).write_text("token=private-state-error")
        result = inspect_review(reader)
        assert result.status == "invalid" and not result.jobs
        assert "private-state" not in repr(result)
    assert inspect_review(reader).status == "invalid"


def test_core_has_no_arbitrary_resolution_callback_or_outward_write_api(
    tmp_path: Path,
) -> None:
    reader = access(tmp_path)
    with pytest.raises(TypeError):
        inspect_review(reader, resolve=lambda: None)  # ty: ignore[unknown-argument]
    with pytest.raises(TypeError):
        ReviewAccess(reader.read, "host-reader", subject="project=other grant=true")  # ty: ignore[unknown-argument]


def test_partial_job_keeps_pending_status_and_actual_applied_history(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    first = PLAN.changes[0]
    assert isinstance(first, PublicationChange)
    second = replace(first, destination=NoteRef("wiki/concepts/Other.md"))
    plan = replace(PLAN, changes=(first, second))
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs, plan)
        authorize_job(jobs, job_id, current_scope=scope)
        (read.vault / "wiki/concepts/Other.md").write_text("Human concurrent edit.\n")
        assert resume_job(jobs, job_id).status == "pending"
        reviewed = inspect_review(ReviewAccess(read, "host-reader", jobs, (job_id,)))
        assert reviewed.jobs[0].status == "pending"
        assert reviewed.jobs[0].cursor == 1
        assert reviewed.jobs[0].file_states == ("applied", "pending")
        assert reviewed.jobs[0].applied_refs == (NoteRef("wiki/concepts/Result.md"),)
        assert (
            read.vault / "wiki/concepts/Other.md"
        ).read_text() == "Human concurrent edit.\n"


def test_applied_only_history_is_inspectable_without_an_unresolved_daily_digest(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    digest_state = tmp_path / "digest-state"
    digest_state.mkdir(mode=0o700)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).status == "applied"
        reader = ReviewAccess(read, "host-reader", jobs, (job_id,))
        assert inspect_review(reader).jobs[0].status == "applied"
        with open_digest_store(
            reader,
            state_directory=digest_state,
            timezone=ZoneInfo("UTC"),
            surface="local",
        ) as store:
            assert (
                prepare_digest(
                    store, reader, now=datetime(2026, 11, 6, 12, tzinfo=UTC)
                ).status
                == "empty"
            )
