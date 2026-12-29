"""Typed domain jobs through the public host seam, never worker proof issuers."""

import json
import multiprocessing
import os
from dataclasses import asdict, replace
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
from importlib import import_module
from multiprocessing.connection import Connection
from pathlib import Path

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    DailyChange,
    DailyOutcome,
    Evidence,
    ExampleReceipt,
    JobAccess,
    JobPlan,
    NoteRef,
    Observation,
    ObservationOperation,
    ObservationVerification,
    OwnerUnavailable,
    PreferenceChange,
    PreferenceOperation,
    ProjectField,
    ProjectOperation,
    ProjectUpdate,
    ProjectVerification,
    ReadAccess,
    RecallRequest,
    TaskFacts,
    UserConfirmation,
    WritingExample,
    accept_job,
    authorize_job,
    bind_capture,
    bind_job,
    bind_observation,
    bind_preference,
    bind_project_update,
    canonical_job_payload,
    capture,
    capture_preference,
    decode_observation,
    decode_project_update,
    inspect_job,
    list_jobs,
    open_jobs,
    promote_observation,
    recall,
    resume_job,
    select_job_ids,
    update_project,
)
from work_memory_runtime.memory.recall import _Document

NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
TARGET = "wiki/concepts/Preference.md"


def test_typed_preference_restart_requires_current_authority(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    (vault / "wiki/concepts").mkdir(parents=True)
    (vault / "AGENTS.md").write_text("---\nowner: human\n---\n# Human safeguards\n")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    access = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    authority = CaptureAuthority(vault)
    change = PreferenceChange(
        "preference-1",
        "drafts",
        "Lead with the result.",
        TaskFacts("writing"),
        (Evidence("Synthetic user feedback."),),
        "explicit-durable",
    )
    plan = JobPlan("logical-1", (PreferenceOperation(NoteRef(TARGET), change),))
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert result.status == "accepted" and result.job_id is not None
        job_id = result.job_id
        assert select_job_ids(
            jobs, original_project="/synthetic/project", actor_id="actor"
        ) == (job_id,)
        assert not (vault / TARGET).exists()
    with open_jobs(CaptureAuthority(vault), access, state_directory=state) as jobs:
        assert inspect_job(jobs, job_id).status == "accepted"
        assert select_job_ids(
            jobs, original_project="/synthetic/project", actor_id="actor"
        ) == (job_id,)
        assert resume_job(jobs, job_id).status == "pending"
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        authorize_job(jobs, job_id, current_scope=scope)
        result = resume_job(jobs, job_id)
        assert result.status == "applied" and result.files[0].ref == NoteRef(TARGET)
        text = (vault / TARGET).read_text()
        assert "## provisional" in text and "## confirmed" not in text
        assert "Lead with the result." in text


type Operation = PreferenceOperation | ObservationOperation | ProjectOperation


def fixture_host(tmp_path: Path) -> tuple[CaptureAuthority, ReadAccess, Path]:
    """Create isolated fictional source material, never live vault citations."""
    vault = tmp_path / "vault"
    (vault / "wiki/concepts").mkdir(parents=True)
    (vault / "dev/projects").mkdir(parents=True)
    (vault / "dev/daily").mkdir()
    (vault / "AGENTS.md").write_text("---\nowner: human\n---\n# Human safeguards\n")
    source = vault / "wiki/concepts/Source.md"
    source.write_text(
        "# Source\nLead with the result.\n"
        "2026-11-04: Retry fails. Environment: simulator. Version: 1.2. "
        "Verified: 2026-11-05.\n"
        "Keep the tested interface. Evidence time: 2026-11-05T12:00:00+00:00.\n"
    )
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    authority = CaptureAuthority(
        vault,
        daily_directory="dev/daily",
        publication_destinations=("dev/projects/Fixture.md",),
    )
    access = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    return authority, access, state


def operation(access: ReadAccess, kind: str, *, proof: bool = True) -> Operation:
    """Issue explicit synthetic host proof from known fixture events at exact times."""
    source = access.vault / "wiki/concepts/Source.md"
    lines = source.read_text().splitlines()
    revision = sha256(source.read_bytes()).hexdigest()
    line = {"preference": 2, "observation": 3, "project": 4}[kind]
    evidence = Evidence(
        lines[line - 1],
        Citation(NoteRef("wiki/concepts/Source.md"), line, line, revision),
        "source",
    )
    if kind == "preference":
        change = PreferenceChange(
            "pref-1",
            "drafts",
            "Lead with the result.",
            TaskFacts("writing"),
            (evidence,),
            "explicit-durable",
        )
        confirmation = (
            UserConfirmation(
                change.statement, change.scope, change.evidence, NOW, "user-event-1"
            )
            if proof
            else None
        )
        return PreferenceOperation(NoteRef(TARGET), change, confirmation)
    if kind == "observation":
        observation = Observation(
            "obs-1",
            "Retry",
            "Retry fails.",
            "simulator",
            "1.2",
            date(2026, 11, 4),
            (evidence,),
        )
        return ObservationOperation(
            NoteRef("wiki/concepts/Retry.md"),
            observation,
            ObservationVerification(NOW.date(), evidence) if proof else None,
        )
    field = ProjectField(
        "decision", "decision", "Keep the tested interface.", evidence, NOW, NOW
    )
    return ProjectOperation(
        NoteRef("dev/projects/Fixture.md"),
        ProjectUpdate("project-1", "Fixture", (field,)),
        verifications=(ProjectVerification(field, NOW, True),) if proof else (),
    )


@pytest.mark.parametrize("kind", ["observation", "project"])
def test_typed_job_does_not_parse_unrelated_note_bodies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Daily plus a typed write uses exact sources, with cheap topic lookup."""
    authority, access, state = fixture_host(tmp_path)
    unrelated = "wiki/concepts/Unrelated.md"
    (access.vault / unrelated).write_text(
        "---\ntitle: Unrelated\naliases: [Other page]\n---\n"
        "# Unrelated\n\nUnrelated body must not be parsed.\n"
    )
    recall_module = import_module("work_memory_runtime.memory.recall")
    document = recall_module._document

    def parse_document(path: str, raw: bytes) -> _Document:
        if path == unrelated:
            assert b"Unrelated body" not in raw
        return document(path, raw)

    monkeypatch.setattr(recall_module, "_document", parse_document)
    op = operation(access, kind)
    assert isinstance(op, ObservationOperation | ProjectOperation)
    evidence = (
        op.observation.evidence[0]
        if isinstance(op, ObservationOperation)
        else op.change.fields[0].evidence
    )
    daily = authority.daily_destination(NOW.date())
    plan = JobPlan(
        "typed-with-daily",
        (
            DailyChange(
                DailyOutcome(
                    "plan-check",
                    "Check the fixture.",
                    "planned",
                    (evidence,),
                    "fixture",
                )
            ),
            op,
        ),
    )
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, (daily, op.destination.path))
        )
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        binding = bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        accepted = accept_job(binding, plan)
        assert accepted.job_id is not None and accepted.status == "accepted"
        authorize_job(jobs, accepted.job_id, current_scope=scope)
        applied = resume_job(jobs, accepted.job_id)
        assert applied.status == "applied" and applied.cursor == 2


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
def test_direct_and_typed_job_have_exact_bytes_and_receipts(
    tmp_path: Path, kind: str
) -> None:
    """Host proof and semantics match, including canonical selectors and check dates."""
    direct_authority, direct_access, _ = fixture_host(tmp_path / "direct")
    op = operation(direct_access, kind)
    scope = direct_authority.register_scope("/synthetic/project", mode="work-plan")
    direct_authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))
    source = direct_authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    if isinstance(op, PreferenceOperation):
        binding = bind_preference(
            direct_authority,
            source,
            direct_access,
            op.change,
            destination=op.destination,
            recorded_at=NOW,
            execution_id="tool-1",
            confirmation=op.confirmation,
        )
        direct = capture_preference(binding, op.change)
    elif isinstance(op, ObservationOperation):
        change = replace(op.observation, verification=op.verification)
        binding = bind_observation(
            direct_authority,
            source,
            direct_access,
            change,
            destination=op.destination,
            recorded_at=NOW,
            execution_id="tool-1",
        )
        direct = promote_observation(binding, change)
    else:
        binding = bind_project_update(
            direct_authority,
            source,
            direct_access,
            op.change,
            destination=op.destination,
            recorded_at=NOW,
            execution_id="tool-1",
            verifications=op.verifications,
        )
        direct = update_project(binding, op.change)
    assert direct.status == "applied"
    expected = (direct_access.vault / op.destination.path).read_bytes()
    authority, access, state = fixture_host(tmp_path / "jobs")
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        binding = bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        accepted = accept_job(binding, plan)
        assert accepted.status == "accepted" and accepted.job_id is not None
        assert accept_job(binding, plan).job_id == accepted.job_id
        assert len(list_jobs(jobs)) == 1
        authorize_job(jobs, accepted.job_id, current_scope=scope)
        result = resume_job(jobs, accepted.job_id)
        assert result.status == "applied" and result.files == direct.files
        assert (access.vault / op.destination.path).read_bytes() == expected


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
def test_accepted_domain_source_deletion_replay_never_reissues_proof(
    tmp_path: Path, kind: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        assert accepted.accepted and accepted.job_id is not None
        job_id = accepted.job_id
    # This is deletion only of our isolated fictional citation, not a raw original.
    (access.vault / "wiki/concepts/Source.md").unlink()
    with open_jobs(
        CaptureAuthority(
            access.vault, publication_destinations=("dev/projects/Fixture.md",)
        ),
        access,
        state_directory=state,
    ) as jobs:
        assert resume_job(jobs, job_id).status == "pending"
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))
        authorize_job(jobs, job_id, current_scope=scope)
        result = resume_job(jobs, job_id)
        assert result.status == "applied" and result.cursor == 1
        text = (access.vault / op.destination.path).read_text()
        assert "Source" in text and "2026-11-05" in text
        assert "2026-11-06" not in text
        assert inspect_job(jobs, job_id).files == result.files


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
def test_changed_domain_target_is_preserved_without_semantic_rebase(
    tmp_path: Path, kind: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        human = b"Human task.\r\n- [ ] Keep this\r\n"
        (access.vault / op.destination.path).write_bytes(human)
        result = resume_job(jobs, accepted.job_id)
        assert result.status == "pending" and result.cursor == 0 and not result.files
        assert (access.vault / op.destination.path).read_bytes() == human


def test_worker_decoders_never_issue_observation_or_project_verification(
    tmp_path: Path,
) -> None:
    _, access, _ = fixture_host(tmp_path)
    obs = operation(access, "observation")
    assert isinstance(obs, ObservationOperation)
    raw = asdict(obs.observation)
    raw["observed_on"] = obs.observation.observed_on.isoformat()
    raw.pop("verification")
    encoded = json.dumps(raw, sort_keys=True, ensure_ascii=False)
    assert decode_observation(encoded) == obs.observation
    for key in ("verification", "grant", "destination", "arbitraryNoteUpdate"):
        with pytest.raises(ValueError, match="fields"):
            decode_observation(
                json.dumps({**raw, key: None}, sort_keys=True, ensure_ascii=False)
            )
    project = operation(access, "project")
    assert isinstance(project, ProjectOperation)
    plan = JobPlan("logical-1", (project,))
    payload = json.loads(canonical_job_payload(plan))["changes"][0]["payload"]
    envelope = json.loads(payload)
    fields = json.loads(envelope["canonical_payload"])
    proposal = {
        "change_id": project.change.change_id,
        "title": fields["title"],
        "fields": fields["fields"],
    }
    assert (
        decode_project_update(json.dumps(proposal, sort_keys=True, ensure_ascii=False))
        == project.change
    )
    with pytest.raises(ValueError, match="fields"):
        decode_project_update(
            json.dumps(
                {**proposal, "verifications": []}, sort_keys=True, ensure_ascii=False
            )
        )


def test_project_worker_verified_and_decision_labels_cannot_supply_host_proof(
    tmp_path: Path,
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, "project", proof=False)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        with pytest.raises(ValueError, match="preparation failed"):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs) and not (access.vault / op.destination.path).exists()


def test_one_source_seals_mixed_domain_manifest_once(tmp_path: Path) -> None:
    authority, access, state = fixture_host(tmp_path)
    operations = tuple(
        operation(access, kind) for kind in ("preference", "observation", "project")
    )
    plan = JobPlan("mixed-1", operations)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, tuple(op.destination.path for op in operations))
        )
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        binding = bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        with pytest.raises(CaptureDenied, match="consumed"):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        result = accept_job(binding, plan)
        assert result.status == "accepted" and result.job_id is not None
        authorize_job(jobs, result.job_id, current_scope=scope)
        applied = resume_job(jobs, result.job_id)
        assert applied.status == "applied" and applied.cursor == 3
        assert tuple(receipt.ref for receipt in applied.files) == tuple(
            op.destination for op in operations
        )


@pytest.mark.parametrize("kind", ["preference", "observation"])
@pytest.mark.parametrize("stage", ["accept", "commit"])
def test_new_duplicate_or_topic_vetoes_acceptance_and_pending_commit(
    tmp_path: Path, kind: str, stage: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    other = replace(op, destination=NoteRef("wiki/concepts/Other.md"))
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, (op.destination.path, other.destination.path))
        )
        first_source = authority.bind_worker(
            "first",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "first", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        plan = JobPlan("first-1", (op,))
        first = bind_job(
            jobs, first_source, plan, recorded_at=NOW, execution_id="tool-1"
        )
        if stage == "commit":
            accepted = accept_job(first, plan)
            assert accepted.job_id is not None
            authorize_job(jobs, accepted.job_id, current_scope=scope)
        source = authority.bind_worker(
            "second",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "second", "parent", "/synthetic/project", "v2", "actor"
            ),
        )
        other_plan = JobPlan("other-1", (other,))
        result = accept_job(
            bind_job(jobs, source, other_plan, recorded_at=NOW, execution_id="tool-2"),
            other_plan,
        )
        assert result.job_id is not None
        authorize_job(jobs, result.job_id, current_scope=scope)
        assert resume_job(jobs, result.job_id).status == "applied"
        before = (access.vault / other.destination.path).read_bytes()
        if stage == "accept":
            result = accept_job(first, plan)
        else:
            assert accepted.job_id is not None
            result = resume_job(jobs, accepted.job_id)
        assert result.status == "pending" and not result.files
        assert not (access.vault / op.destination.path).exists()
        assert (access.vault / other.destination.path).read_bytes() == before


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
def test_typed_jobs_cannot_inherit_historical_authority(
    tmp_path: Path, kind: str, control: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert result.job_id is not None
        authorize_job(jobs, result.job_id, current_scope=scope)
        if control == "off":
            authority.set_capture(scope, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "grant":
            authority.register_grant(
                MemoryCaptureGrant(scope, ("wiki/concepts/Other.md",))
            )
        elif control == "policy":
            authority.reload_policy()
        else:
            authority.invalidate_root(scope)
        pending = resume_job(jobs, result.job_id)
        assert pending.status == "pending" and pending.accepted
        assert inspect_job(jobs, result.job_id).status == "accepted"
        assert not (access.vault / op.destination.path).exists()


@pytest.mark.parametrize("attack", ["scope", "time", "example"])
def test_preference_host_proof_must_match_actual_statement_stage_scope_and_time(
    tmp_path: Path, attack: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, "preference")
    assert isinstance(op, PreferenceOperation) and op.confirmation is not None
    if attack == "scope":
        op = replace(
            op, confirmation=replace(op.confirmation, scope=TaskFacts("debugging"))
        )
    elif attack == "time":
        op = replace(
            op,
            confirmation=replace(op.confirmation, confirmed_at=NOW + timedelta(days=1)),
        )
    else:
        example = WritingExample("Synthetic draft", "sent", op.change.evidence)
        op = replace(
            op,
            change=replace(op.change, examples=(example,)),
            examples=(
                ExampleReceipt(
                    replace(example, status="approved-draft"), NOW, "stage-1"
                ),
            ),
        )
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        with pytest.raises(ValueError):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs)


def test_project_history_is_frozen_before_source_and_daily_disappear(
    tmp_path: Path,
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, "project")
    assert isinstance(op, ProjectOperation)
    daily_path = "dev/daily/2026-11-05.md"
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, (op.destination.path, daily_path))
        )
        source = authority.bind_worker(
            "daily-child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "daily-child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        outcome = DailyOutcome(
            "outcome-1",
            "Synthetic check",
            "attempted",
            (Evidence("Synthetic attempt."),),
            "fixture",
        )
        daily = capture(
            bind_capture(
                authority,
                source,
                access,
                outcome,
                recorded_at=NOW,
                execution_id="daily-1",
            ),
            outcome,
        )
        assert daily.status == "applied"
        op = replace(op, history=daily.files[0])
        plan = JobPlan("logical-1", (op,))
        source = authority.bind_worker(
            "project-child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "project-child", "parent", "/synthetic/project", "v2", "actor"
            ),
        )
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert result.status == "accepted" and result.job_id is not None
        job_id = result.job_id
    (access.vault / daily_path).unlink()
    (access.vault / "wiki/concepts/Source.md").unlink()
    with open_jobs(
        CaptureAuthority(
            access.vault,
            daily_directory="dev/daily",
            publication_destinations=(op.destination.path,),
        ),
        access,
        state_directory=state,
    ) as jobs:
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).status == "applied"
        text = (access.vault / op.destination.path).read_text()
        assert "Historical outcomes" in text and "outcome-1" in text
        assert daily.files[0].new_revision in text
        assert not (access.vault / daily_path).exists()


def test_operator_sensitive_conflicts_and_applicability_survive_typed_job(
    tmp_path: Path,
) -> None:
    authority, access, state = fixture_host(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        for index, statement in enumerate(("Use x < 5.", "Use x > 5.")):
            change = PreferenceChange(
                f"pref-{index}",
                "operators",
                statement,
                TaskFacts("writing", "fixture"),
                (Evidence("Synthetic feedback."),),
                "explicit-durable",
            )
            confirmation = UserConfirmation(
                statement, change.scope, change.evidence, NOW, f"user-{index}"
            )
            plan = JobPlan(
                f"logical-{index}",
                (PreferenceOperation(NoteRef(TARGET), change, confirmation),),
            )
            source = authority.bind_worker(
                f"child-{index}",
                scope,
                "/synthetic/project",
                origin=VerifiedOrigin(
                    f"child-{index}",
                    "parent",
                    "/synthetic/project",
                    f"v{index}",
                    "actor",
                ),
            )
            result = accept_job(
                bind_job(
                    jobs, source, plan, recorded_at=NOW, execution_id=f"tool-{index}"
                ),
                plan,
            )
            assert result.job_id is not None
            authorize_job(jobs, result.job_id, current_scope=scope)
            assert resume_job(jobs, result.job_id).status == "applied"
        text = (access.vault / TARGET).read_text()
        assert "Use x < 5." in text and "Use x > 5." in text
        assert "## disputed" in text
        applicable = recall(
            access,
            RecallRequest("writing", "operators", task=TaskFacts("writing", "fixture")),
        )
        assert any(item.citation.ref.path == TARGET for item in applicable.items)
        excluded = recall(
            access,
            RecallRequest("writing", "operators", task=TaskFacts("writing", "other")),
        )
        assert not any(item.citation.ref.path == TARGET for item in excluded.items)


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
def test_missing_live_source_is_still_rejected_at_fresh_admission(
    tmp_path: Path, kind: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    (access.vault / "wiki/concepts/Source.md").unlink()
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        with pytest.raises(ValueError):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs)


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
@pytest.mark.parametrize("attack", ["schema", "host-fields", "dates", "bytes"])
def test_rehashed_historical_domain_corruption_is_rejected(
    tmp_path: Path, kind: str, attack: str
) -> None:
    """Closed codec, not checksums alone, rejects substituted historical material."""
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert result.job_id is not None
        path = state / "jobs" / f"{result.job_id}.json"
    encoded = json.loads(path.read_text())
    envelope = encoded["data"]["envelope"]
    frozen = envelope["files"][0]
    proof = json.loads(frozen["proofs"][0])
    if attack == "schema":
        proof["schema"] = "domain-proof-v99"
    elif attack == "host-fields":
        proof["proof"]["grant"] = True
    elif attack == "dates":
        proof["recorded_at"] = "2026-11-06T12:00:00+00:00"
    else:
        frozen["new"] += "Human prose.\n"
        proof["new_sha256"] = sha256(frozen["new"].encode()).hexdigest()

    def canonical(value: object) -> str:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)

    frozen["proofs"] = [canonical(proof)]
    encoded["data"]["envelope_sha256"] = sha256(
        canonical(envelope).encode()
    ).hexdigest()
    encoded["sha256"] = sha256(canonical(encoded["data"]).encode()).hexdigest()
    path.write_text(canonical(encoded))
    with pytest.raises(OwnerUnavailable, match="domain proof"):
        open_jobs(
            CaptureAuthority(
                access.vault,
                daily_directory="dev/daily",
                publication_destinations=("dev/projects/Fixture.md",),
            ),
            access,
            state_directory=state,
        )
    assert not (access.vault / op.destination.path).exists()


def inherited_resume(jobs: JobAccess, job_id: str, connection: Connection) -> None:
    """Exercise only public application on a fork-inherited host handle."""
    with connection:
        try:
            result = resume_job(jobs, job_id)
            connection.send(result.status)
        except OwnerUnavailable:
            connection.send("inherited-denied")


@pytest.mark.parametrize(
    "exclusion",
    [
        "empty-list",
        "empty-dict",
        "zero",
        "false",
        "none",
        "malformed-evidence",
        "evidence",
        "verification-evidence",
        "related",
        "destination",
        "unrelated",
    ],
)
def test_rehashed_observation_exclusions_match_fresh_admission_on_restart(
    tmp_path: Path, exclusion: str
) -> None:
    """Public restart rejects incompatible history, not privileged-host forgery."""
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, "observation")
    assert isinstance(op, ObservationOperation) and op.verification is not None
    checked = access.vault / "wiki/concepts/Verification.md"
    checked.write_bytes((access.vault / "wiki/concepts/Source.md").read_bytes())
    (access.vault / "wiki/concepts/Related.md").write_text("# Related\n")
    evidence = op.verification.evidence
    assert evidence.citation is not None
    verification = replace(
        op.verification,
        evidence=replace(
            evidence,
            citation=replace(
                evidence.citation, ref=NoteRef("wiki/concepts/Verification.md")
            ),
        ),
    )
    op = replace(
        op,
        observation=replace(
            op.observation, related=(NoteRef("wiki/concepts/Related.md"),)
        ),
        verification=verification,
    )
    selector: object = {
        "empty-list": [],
        "empty-dict": {},
        "zero": 0,
        "false": False,
        "none": None,
        "malformed-evidence": [],
    }.get(exclusion, "")
    excluded_path = {
        "malformed-evidence": "wiki/concepts/Source.md",
        "evidence": "wiki/concepts/Source.md",
        "verification-evidence": "wiki/concepts/Verification.md",
        "related": "wiki/concepts/Related.md",
        "destination": op.destination.path,
    }.get(exclusion, "wiki/concepts/Unrelated.md")
    excluded = NoteRef(excluded_path, selector)  # ty: ignore[invalid-argument-type]
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))

        def source(name: str) -> ExecutionBinding:
            return authority.bind_worker(
                name,
                scope,
                "/synthetic/project",
                origin=VerifiedOrigin(
                    name, "parent", "/synthetic/project", name, "actor"
                ),
            )

        invalid_plan = JobPlan(
            "excluded-1", (replace(op, excluded_sources=(excluded,)),)
        )
        if exclusion != "unrelated":
            with pytest.raises(ValueError, match="[Ee]xcluded"):
                bind_job(
                    jobs,
                    source("fresh"),
                    invalid_plan,
                    recorded_at=NOW,
                    execution_id="fresh-1",
                )
        plan = JobPlan("accepted-1", (op,))
        result = accept_job(
            bind_job(
                jobs, source("accepted"), plan, recorded_at=NOW, execution_id="tool-1"
            ),
            plan,
        )
        assert result.status == "accepted" and result.job_id is not None
        path = state / "jobs" / f"{result.job_id}.json"
    encoded = json.loads(path.read_text())
    envelope = encoded["data"]["envelope"]
    frozen = envelope["files"][0]
    proof = json.loads(frozen["proofs"][0])
    proof["proof"]["excluded_sources"] = [{"path": excluded_path, "selector": selector}]

    def canonical(value: object) -> str:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)

    frozen["proofs"] = [canonical(proof)]
    encoded["data"]["envelope_sha256"] = sha256(
        canonical(envelope).encode()
    ).hexdigest()
    encoded["sha256"] = sha256(canonical(encoded["data"]).encode()).hexdigest()
    path.write_text(canonical(encoded))
    retained = path.read_bytes()
    if exclusion == "unrelated":
        with open_jobs(
            CaptureAuthority(access.vault), access, state_directory=state
        ) as jobs:
            assert inspect_job(jobs, result.job_id).status == "accepted"
    else:
        with pytest.raises(OwnerUnavailable, match="domain proof"):
            open_jobs(CaptureAuthority(access.vault), access, state_directory=state)
    assert path.read_bytes() == retained
    assert not (access.vault / op.destination.path).exists()


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
def test_forked_owner_cannot_apply_typed_job_or_inherit_authority(
    tmp_path: Path, kind: str
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1"), plan
        )
        assert result.job_id is not None
        authorize_job(jobs, result.job_id, current_scope=scope)
        context = multiprocessing.get_context("fork")
        parent, child = context.Pipe()
        with parent, child:
            process = context.Process(
                target=inherited_resume, args=(jobs, result.job_id, child)
            )
            process.start()
            assert parent.poll(10)
            assert parent.recv() == "inherited-denied"
            process.join(10)
            assert process.exitcode == 0
        assert not (access.vault / op.destination.path).exists()
        assert resume_job(jobs, result.job_id).status == "applied"


def test_scoped_observation_conflict_keeps_warning_and_prior_supported_claim(
    tmp_path: Path,
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, "observation")
    assert isinstance(op, ObservationOperation)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (op.destination.path,)))
        for index in range(2):
            if index:
                source_path = access.vault / "wiki/concepts/Second.md"
                quote = (
                    "2026-11-04: Retry succeeds. Environment: simulator. Version: 1.2."
                )
                source_path.write_text("# Second\n" + quote + "\n")
                evidence = Evidence(
                    quote,
                    Citation(
                        NoteRef("wiki/concepts/Second.md"),
                        2,
                        2,
                        sha256(source_path.read_bytes()).hexdigest(),
                    ),
                    "source",
                )
                op = replace(
                    op,
                    observation=replace(
                        op.observation,
                        observation_id="obs-2",
                        statement="Retry succeeds.",
                        evidence=(evidence,),
                    ),
                    verification=None,
                )
            plan = JobPlan(f"logical-{index}", (op,))
            source = authority.bind_worker(
                f"child-{index}",
                scope,
                "/synthetic/project",
                origin=VerifiedOrigin(
                    f"child-{index}",
                    "parent",
                    "/synthetic/project",
                    f"v{index}",
                    "actor",
                ),
            )
            result = accept_job(
                bind_job(
                    jobs, source, plan, recorded_at=NOW, execution_id=f"tool-{index}"
                ),
                plan,
            )
            assert result.job_id is not None
            authorize_job(jobs, result.job_id, current_scope=scope)
            result = resume_job(jobs, result.job_id)
            assert result.status == "applied"
        assert "observation-conflict" in {d.code for d in result.diagnostics}
        text = (access.vault / op.destination.path).read_text()
        assert "Retry succeeds." in text and "Retry fails." in text
        assert "Verification: disputed" in text and "Verification: confirmed" in text


@pytest.mark.parametrize("kind", ["preference", "observation", "project"])
@pytest.mark.parametrize("denial", ["off", "no-grant", "unregistered"])
def test_typed_admission_denies_before_vault_metadata_or_content_reads(
    tmp_path: Path, kind: str, denial: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority, access, state = fixture_host(tmp_path)
    op = operation(access, kind)
    plan = JobPlan("logical-1", (op,))
    with open_jobs(authority, access, state_directory=state) as jobs:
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
        if denial == "off":
            authority.set_capture(scope, False)
        elif denial == "no-grant":
            authority.reload_policy()
            jobs.confirm_policy()
        elif denial == "unregistered":
            source = replace(source, token="unknown")

        def watch_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            if path.is_relative_to(access.vault):
                pytest.fail("Denied typed admission touched vault metadata")
            return original_stat(path, follow_symlinks=follow_symlinks)

        def watch_lstat(path: Path) -> os.stat_result:
            if path.is_relative_to(access.vault):
                pytest.fail("Denied typed admission touched vault metadata")
            return original_lstat(path)

        original_stat = Path.stat
        original_lstat = Path.lstat
        with monkeypatch.context() as patch:
            patch.setattr(Path, "stat", watch_stat)
            patch.setattr(Path, "lstat", watch_lstat)
            with pytest.raises(CaptureDenied):
                bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs) and not (access.vault / op.destination.path).exists()
