"""Durable bounded jobs through the public trusted-host interface."""

import multiprocessing
import os
from dataclasses import replace
from datetime import UTC, datetime
from multiprocessing.connection import Connection
from pathlib import Path
from threading import Event, Thread

import pytest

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
    ClaimReceipt,
    DailyChange,
    DailyOutcome,
    Evidence,
    JobAccess,
    JobBinding,
    JobPlan,
    NoteRef,
    NoteUpdate,
    OwnerUnavailable,
    Publication,
    PublicationChange,
    ReadAccess,
    accept_job,
    authorize_job,
    bind_job,
    canonical_job_payload,
    inspect_job,
    list_jobs,
    open_jobs,
    resume_job,
    select_job_ids,
)

TARGET = "wiki/concepts/Result.md"
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
PLAN = JobPlan(
    "logical-1",
    (
        PublicationChange(
            NoteRef(TARGET),
            Publication("change-1", '{"result": "synthetic"}', (Evidence("Support."),)),
            NoteUpdate(
                "---\ntitle: Result\ntype: concept\ntags: [test]\n"
                'sources: ["[[wiki/concepts/Source]]"]\ncreated: 2026-11-05\n'
                "updated: 2026-11-05\n---\n# Result\n[[wiki/concepts/Source]]\n"
            ),
        ),
    ),
)


def setup(tmp_path: Path) -> tuple[CaptureAuthority, ReadAccess, Path]:
    """Create a synthetic vault and existing private state directory."""
    vault = tmp_path / "vault"
    (vault / "wiki/concepts").mkdir(parents=True)
    (vault / "wiki/concepts/Source.md").write_text("# Source\nSupport.\n")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    return (
        CaptureAuthority(vault),
        ReadAccess(vault, "verified-work", "trusted-compatible-text-http-explicit-key"),
        state,
    )


def test_acceptance_is_durable_and_distinct_from_application(tmp_path: Path) -> None:
    """Restart exposes acceptance without restoring grant or native identities."""
    authority, access, state = setup(tmp_path)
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
        binding = bind_job(jobs, source, PLAN, recorded_at=NOW, execution_id="tool-1")
        result = accept_job(binding, PLAN)
        assert result.status == "accepted" and result.accepted and result.cursor == 0
        assert not (access.vault / TARGET).exists()
        assert result.job_id is not None
        job_id = result.job_id
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        assert inspect_job(jobs, job_id).status == "accepted"
        assert resume_job(jobs, job_id).status == "pending"
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        authorize_job(jobs, job_id, current_scope=scope)
        result = resume_job(jobs, job_id)
        assert result.status == "applied" and result.cursor == 1
        assert result.files[0].ref == NoteRef(TARGET)
        assert inspect_job(jobs, job_id).files == result.files


def accepted(
    jobs: "JobAccess", plan: JobPlan = PLAN
) -> tuple["RootScope", str, "JobBinding"]:
    """Admit a genuinely host-verified synthetic source through public seams."""
    authority = jobs.authority
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    targets = tuple(
        c.destination.path for c in plan.changes if isinstance(c, PublicationChange)
    )
    authority.register_grant(MemoryCaptureGrant(scope, targets))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    binding = bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
    result = accept_job(binding, plan)
    assert result.accepted and result.job_id is not None
    return scope, result.job_id, binding


def test_multiple_current_scopes_cannot_overwrite_original_off_control(
    tmp_path: Path,
) -> None:
    """A second scope cannot become a competing controller for one original job."""
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        other = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(other, (TARGET,)))
        with pytest.raises(CaptureDenied, match="association"):
            authorize_job(jobs, job_id, current_scope=other)
        authority.set_capture(scope, False)
        authority.register_grant(MemoryCaptureGrant(other, (TARGET,)))
        assert resume_job(jobs, job_id).status == "pending"
        assert not (access.vault / TARGET).exists()


@pytest.mark.parametrize("control", ["off", "invalid"])
def test_current_scope_cannot_detach_historical_control_across_two_restarts(
    tmp_path: Path, control: str
) -> None:
    authority, access, state = setup(tmp_path)
    other = "wiki/concepts/Other.md"
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, first_id, _ = accepted(jobs)
        change = PLAN.changes[0]
        assert isinstance(change, PublicationChange)
        second = replace(
            PLAN,
            logical_id="logical-2",
            changes=(replace(change, destination=NoteRef(other)),),
        )
        second_scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(second_scope, (other,)))
        source = authority.bind_worker(
            "child-b",
            second_scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child-b", "parent-b", "/synthetic/project", "v2", "actor"
            ),
        )
        result = accept_job(
            bind_job(jobs, source, second, recorded_at=NOW, execution_id="tool-2"),
            second,
        )
        assert result.accepted and result.job_id is not None
        second_id = result.job_id
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET, other)))
        authorize_job(jobs, first_id, current_scope=scope)
        with pytest.raises(CaptureDenied, match="association|associated"):
            authorize_job(jobs, second_id, current_scope=scope)
        if control == "off":
            jobs.authority.set_capture(scope, False)
        else:
            jobs.authority.invalidate_root(scope)
        for job_id in (first_id, second_id):
            denied = resume_job(jobs, job_id)
            assert denied.status == "pending" and denied.accepted
            assert inspect_job(jobs, job_id).status == "accepted"
        assert not (access.vault / TARGET).exists()
        assert not (access.vault / other).exists()
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET, other)))
        # Fresh grants/policy are not capture-on or repair of invalidation.
        with pytest.raises(CaptureDenied, match="capture veto"):
            authorize_job(jobs, first_id, current_scope=scope)
        assert resume_job(jobs, first_id).status == "pending"
        assert inspect_job(jobs, first_id).accepted
        assert not (access.vault / TARGET).exists()
        # The rejected reassociation never transferred the first job's control.
        authorize_job(jobs, second_id, current_scope=scope)
        assert resume_job(jobs, second_id).status == "applied"


def two_files() -> JobPlan:
    """One completed proposal contains two distinct exact host publications."""
    change = PLAN.changes[0]
    assert isinstance(change, PublicationChange)
    return replace(
        PLAN,
        changes=(
            change,
            replace(
                change,
                destination=NoteRef("wiki/concepts/Other.md"),
                publication=replace(change.publication, change_id="change-2"),
            ),
        ),
    )


@pytest.mark.parametrize(
    "control", ["off", "pause", "grant", "policy", "invalid", "application"]
)
def test_every_effective_control_vetoes_retry_and_preserves_history(
    tmp_path: Path, control: str
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        applied = resume_job(jobs, job_id)
        assert applied.status == "applied"
        before = (access.vault / TARGET).read_bytes()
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
        elif control == "invalid":
            authority.invalidate_root(scope)
        else:
            jobs.confirm_policy(allowed=False)
        denied = resume_job(jobs, job_id)
        assert denied.status == "pending" and denied.accepted
        assert denied.files == applied.files
        assert inspect_job(jobs, job_id).status == "applied"
        assert (access.vault / TARGET).read_bytes() == before


def test_duplicate_acceptance_and_whole_manifest_mismatch_are_observable(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, binding = accepted(jobs, two_files())
        assert len(list_jobs(jobs)) == 1
        assert accept_job(binding, two_files()).job_id == job_id
        assert accept_job(binding, PLAN).status == "failed"
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).cursor == 2
        assert accept_job(binding, two_files()).job_id == job_id
        assert len(list_jobs(jobs)) == 1
        assert (access.vault / TARGET).read_text().count("Change: change-1") == 1


def test_second_file_human_conflict_preserves_first_durable_receipt(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs, two_files())
        authorize_job(jobs, job_id, current_scope=scope)
        other = access.vault / "wiki/concepts/Other.md"
        other.write_bytes(b"Human task.\r\n- [ ] Human\r\n")
        result = resume_job(jobs, job_id)
        assert result.status == "pending" and result.cursor == 1
        assert len(result.files) == 1 and result.file_states == ("applied", "pending")
        assert other.read_bytes() == b"Human task.\r\n- [ ] Human\r\n"


@pytest.mark.parametrize("control", ["off", "pause", "invalid", "application"])
def test_independent_controls_survive_owner_restart(
    tmp_path: Path, control: str
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        if control == "off":
            authority.set_capture(scope, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "invalid":
            authority.invalidate_root(scope)
        else:
            jobs.confirm_policy(allowed=False)
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        # Explicit policy verification does not silently undo application denial.
        jobs.confirm_policy(allowed=control != "application")
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        with pytest.raises(CaptureDenied):
            authorize_job(jobs, job_id, current_scope=scope)
        assert inspect_job(jobs, job_id).accepted
        assert not (access.vault / TARGET).exists()


def test_restart_requires_policy_even_for_direct_source_binding(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, job_id, _ = accepted(jobs)
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        with pytest.raises(CaptureDenied, match="policy"):
            jobs.authority.bind_worker("child", scope, "/synthetic/project")
        assert resume_job(jobs, job_id).status == "pending"


def test_consumed_source_cannot_expand_manifest(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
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
        binding = bind_job(jobs, source, PLAN, recorded_at=NOW, execution_id="tool-1")
        assert accept_job(binding, PLAN).accepted
        with pytest.raises(CaptureDenied, match="consumed"):
            bind_job(jobs, source, PLAN, recorded_at=NOW, execution_id="tool-2")


@pytest.mark.parametrize("kind", ["too-many", "duplicate", "unsupported", "oversized"])
def test_invalid_whole_plan_cannot_be_encoded_or_accepted(kind: str) -> None:
    plan = PLAN
    if kind == "too-many":
        plan = replace(PLAN, changes=PLAN.changes * 6)
    elif kind == "unsupported":
        plan = replace(PLAN, changes=("filesystem-command",))  # type: ignore[arg-type]
    elif kind == "oversized":
        change = PLAN.changes[0]
        assert isinstance(change, PublicationChange)
        plan = replace(
            PLAN,
            changes=(
                replace(
                    change,
                    publication=replace(
                        change.publication,
                        canonical_payload='{"result": "' + "x" * 8192 + '"}',
                    ),
                ),
            ),
        )
    else:
        # Distinct-target validation happens at binding; encoding rejects it too.
        plan = replace(PLAN, changes=PLAN.changes * 2)
    with pytest.raises(ValueError):
        canonical_job_payload(plan)


def _crash_writer(
    vault: Path, state: Path, phase: str, index: int, after: bool
) -> None:
    """Kill an actual owner process at a selected durable storage boundary."""
    authority = CaptureAuthority(vault)
    access = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    replace_file = os.replace
    sync = os.fsync
    record_writes = 0
    with open_jobs(authority, access, state_directory=state) as jobs:
        # OS-call wrapping is fault injection, not a private-state assertion.
        def replace_at(
            source: str | os.PathLike[str],
            destination: str | os.PathLike[str],
            **kwargs: int | None,
        ) -> None:
            nonlocal record_writes
            target = Path(str(destination))
            match = False
            if target.parent == state / "jobs" and target.suffix == ".json":
                record_writes += 1
                wanted = (
                    1
                    if phase == "accept"
                    else 2 + index * 2
                    if phase == "intent"
                    else 3 + index * 2
                )
                match = (
                    phase in ("accept", "intent", "receipt") and record_writes == wanted
                )
            elif target.parent == vault / "wiki/concepts":
                match = phase == "rename" and target.name == (
                    "Result.md" if index == 0 else "Other.md"
                )
            if match and not after:
                os._exit(91)
            replace_file(source, destination, **kwargs)
            if match and after:
                os._exit(91)

        def sync_at(fd: int) -> None:
            target = os.readlink(f"/proc/self/fd/{fd}")
            match = (
                phase == "temporary-fsync"
                and Path(target).name.startswith(".capture-")
                and record_writes == 2 + index * 2
            ) or (
                phase == "parent-fsync"
                and target == str(vault / "wiki/concepts")
                and record_writes == 2 + index * 2
            )
            if match and not after:
                os._exit(91)
            sync(fd)
            if match and after:
                os._exit(91)

        patch = pytest.MonkeyPatch()
        patch.setattr(os, "replace", replace_at)
        patch.setattr(os, "fsync", sync_at)
        scope, job_id, _ = accepted(jobs, two_files())
        authorize_job(jobs, job_id, current_scope=scope)
        resume_job(jobs, job_id)
        raise AssertionError("Crash boundary not reached")


@pytest.mark.parametrize(
    "phase",
    ["accept", "intent", "temporary-fsync", "rename", "parent-fsync", "receipt"],
)
@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("after", [False, True])
def test_real_process_crash_reconciles_only_durably_accepted_exact_files(
    tmp_path: Path,
    phase: str,
    index: int,
    after: bool,
) -> None:
    _, access, state = setup(tmp_path)
    process = multiprocessing.get_context("fork").Process(
        target=_crash_writer, args=(access.vault, state, phase, index, after)
    )
    process.start()
    process.join(timeout=10)
    assert not process.is_alive() and process.exitcode == 91
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        records = list_jobs(jobs)
        if phase == "accept" and not after:
            assert not records
            assert not (access.vault / TARGET).exists()
            return
        assert len(records) == 1 and records[0].accepted
        job_id = records[0].job_id
        assert job_id is not None
        assert resume_job(jobs, job_id).status == "pending"
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(
            MemoryCaptureGrant(scope, (TARGET, "wiki/concepts/Other.md"))
        )
        authorize_job(jobs, job_id, current_scope=scope)
        result = resume_job(jobs, job_id)
        assert result.status == "applied" and result.cursor == 2
        assert len(result.files) == 2
        for target, change_id in (
            (TARGET, "change-1"),
            ("wiki/concepts/Other.md", "change-2"),
        ):
            assert (access.vault / target).read_text().count(
                "Change: " + change_id + " "
            ) == 1


def _contending_owner(vault: Path, state: Path) -> None:
    access = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    try:
        with open_jobs(CaptureAuthority(vault), access, state_directory=state):
            os._exit(2)
    except OwnerUnavailable:
        os._exit(0)


def test_crossprocess_owner_lock_rejects_competing_controller(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state):
        process = multiprocessing.get_context("fork").Process(
            target=_contending_owner, args=(access.vault, state)
        )
        process.start()
        process.join(timeout=10)
        assert not process.is_alive() and process.exitcode == 0


def test_historical_daily_sources_and_claims_survive_restart_without_reverification(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    (access.vault / "dev/daily").mkdir(parents=True)
    authority = CaptureAuthority(access.vault, daily_directory="dev/daily")
    source_note = access.vault / "wiki/concepts/Source.md"
    from hashlib import sha256

    outcome = DailyOutcome(
        "daily-1",
        "Verified synthetic check",
        "verified",
        (
            Evidence(
                "Support.",
                Citation(
                    NoteRef("wiki/concepts/Source.md"),
                    2,
                    2,
                    sha256(source_note.read_bytes()).hexdigest(),
                ),
                "source",
            ),
        ),
        "synthetic v1",
    )
    plan = JobPlan("daily-logical", (DailyChange(outcome),))
    claim = ClaimReceipt(
        outcome.summary,
        "verified",
        None,
        "worker-analysis",
        "Actual synthetic check passed.",
        "proof-1",
        outcome.scope,
    )
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        with pytest.raises(ValueError, match="claim"):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        binding = bind_job(
            jobs, source, plan, recorded_at=NOW, execution_id="tool-1", claims=(claim,)
        )
        result = accept_job(binding, plan)
        assert result.job_id is not None
        job_id = result.job_id
    source_note.write_text("# Changed source\nNo previous quote.\n")
    with open_jobs(
        CaptureAuthority(access.vault, daily_directory="dev/daily"),
        access,
        state_directory=state,
    ) as jobs:
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).status == "applied"
    note = (access.vault / "dev/daily/2026-11-05.md").read_text()
    assert "Receipt proof-1: Actual synthetic check passed." in note
    assert "Recorded: 2026-11-05T12:00:00+00:00" in note
    assert "- source: Support." in note


def test_human_save_after_rename_is_not_certified_by_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        replace_file = os.replace

        def human_save(
            source: str | os.PathLike[str], destination: str | os.PathLike[str]
        ) -> None:
            replace_file(source, destination)
            if Path(destination) == access.vault / TARGET:
                with Path(destination).open("ab") as stream:
                    stream.write(b"Human save after rename.\r\n")

        monkeypatch.setattr(os, "replace", human_save)
        result = resume_job(jobs, job_id)
        assert result.status == "pending" and result.cursor == 0 and not result.files
        assert inspect_job(jobs, job_id).file_states == ("intent",)
        assert (
            (access.vault / TARGET)
            .read_bytes()
            .endswith(b"Human save after rename.\r\n")
        )


def _request_off(connection: Connection) -> None:
    """Synthetic narrow trusted host ingress, not a deployed production adapter."""
    connection.send("off")
    assert connection.poll(5) and connection.recv() == "effective"
    connection.close()


def test_crossprocess_control_ack_is_effective_before_held_application(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        release = Event()
        results: list[str] = []

        def apply() -> None:
            assert release.wait(5)
            results.append(resume_job(jobs, job_id).status)

        thread = Thread(target=apply)
        thread.start()
        parent, child = multiprocessing.Pipe()
        process = multiprocessing.get_context("spawn").Process(
            target=_request_off, args=(child,)
        )
        try:
            process.start()
            assert parent.poll(5) and parent.recv() == "off"
            # ACK only AFTER the owner persists effective control under its lock.
            authority.set_capture(scope, False)
            parent.send("effective")
            process.join(timeout=5)
            assert process.exitcode == 0
        finally:
            release.set()
            thread.join(timeout=5)
            parent.close()
            child.close()
        assert results == ["pending"]
        assert not (access.vault / TARGET).exists()


def _inherited_control(jobs: JobAccess) -> None:
    try:
        jobs.authority.global_pause(True)
    except OwnerUnavailable:
        os._exit(0)
    os._exit(2)


def test_fork_inherited_owner_cannot_ack_controls(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        process = multiprocessing.get_context("fork").Process(
            target=_inherited_control, args=(jobs,)
        )
        process.start()
        process.join(timeout=5)
        assert process.exitcode == 0
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).status == "applied"


@pytest.mark.parametrize("after", [False, True])
def test_crash_after_rename_does_not_reconcile_human_bytes_or_revoked_authority(
    tmp_path: Path, after: bool
) -> None:
    _, access, state = setup(tmp_path)
    process = multiprocessing.get_context("fork").Process(
        target=_crash_writer, args=(access.vault, state, "rename", 0, True)
    )
    process.start()
    process.join(timeout=10)
    assert process.exitcode == 91
    note = access.vault / TARGET
    if after:
        with note.open("ab") as stream:
            stream.write(b"Human post-crash save.\r\n")
    original = note.read_bytes()
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        job_id = list_jobs(jobs)[0].job_id
        assert job_id is not None
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(
            MemoryCaptureGrant(scope, (TARGET, "wiki/concepts/Other.md"))
        )
        authorize_job(jobs, job_id, current_scope=scope)
        if not after:
            jobs.authority.set_capture(scope, False)
        result = resume_job(jobs, job_id)
        assert result.status == "pending" and result.cursor == 0 and not result.files
        assert note.read_bytes() == original


@pytest.mark.parametrize("failure", ["corrupt", "symlink", "permissions", "cursor"])
def test_unverified_private_records_never_become_application_authority(
    tmp_path: Path, failure: str
) -> None:
    import json
    from hashlib import sha256

    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, job_id, _ = accepted(jobs)
    ledger = state / "jobs" / f"{job_id}.json"
    if failure == "corrupt":
        ledger.write_bytes(b"not JSON")
    elif failure == "permissions":
        ledger.chmod(0o644)
    elif failure == "symlink":
        # Move owned synthetic ledger to create a symlink, never a protected source.
        os.rename(ledger, state / "saved.json")
        ledger.symlink_to(state / "saved.json")
    else:
        wrapper = json.loads(ledger.read_bytes())
        wrapper["data"]["cursor"] = 1
        wrapper["sha256"] = sha256(
            json.dumps(
                wrapper["data"], sort_keys=True, ensure_ascii=False, allow_nan=False
            ).encode()
        ).hexdigest()
        ledger.write_text(json.dumps(wrapper))
    with pytest.raises(OwnerUnavailable):
        open_jobs(CaptureAuthority(access.vault), access, state_directory=state)
    assert not (access.vault / TARGET).exists()


@pytest.mark.parametrize("character", ["x", "é"])
@pytest.mark.parametrize("room", [0, 8192])
def test_full_frozen_daily_utf8_bound_keeps_existing_jobs_inspectable_on_restart(
    tmp_path: Path, character: str, room: int
) -> None:
    _, access, state = setup(tmp_path)
    (access.vault / "dev/daily").mkdir(parents=True)
    daily_path = "dev/daily/2026-11-05.md"
    daily_note = access.vault / daily_path
    prefix = "# Human daily\n"
    remaining = 1048576 - room - len(prefix.encode()) - 1
    width = len(character.encode())
    human = (
        prefix + character * (remaining // width) + "x" * (remaining % width) + "\n"
    ).encode()
    assert len(human) == 1048576 - room
    daily_note.write_bytes(human)
    authority = CaptureAuthority(access.vault, daily_directory="dev/daily")
    near_id: str | None = None
    with open_jobs(authority, access, state_directory=state) as jobs:
        good_scope, good_id, _ = accepted(jobs)
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (daily_path,)))
        source = authority.bind_worker(
            "daily-child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "daily-child", "daily-parent", "/synthetic/project", "v2", "actor"
            ),
        )
        plan = JobPlan(
            "daily-logical",
            (
                DailyChange(
                    DailyOutcome(
                        "daily-1",
                        "Plan synthetic checks",
                        "planned",
                        (Evidence("Checks remain planned."),),
                        "synthetic",
                    )
                ),
            ),
        )
        if room == 0:
            with pytest.raises(ValueError, match="frozen|bound|MiB"):
                bind_job(
                    jobs,
                    source,
                    plan,
                    recorded_at=NOW,
                    execution_id="daily-tool",
                    timezone=UTC,
                )
            assert tuple(r.job_id for r in list_jobs(jobs)) == (good_id,)
        else:
            result = accept_job(
                bind_job(
                    jobs,
                    source,
                    plan,
                    recorded_at=NOW,
                    execution_id="daily-tool",
                    timezone=UTC,
                ),
                plan,
            )
            assert result.status == "accepted" and result.job_id is not None
            near_id = result.job_id
            assert inspect_job(jobs, near_id).accepted
        assert daily_note.read_bytes() == human
        assert inspect_job(jobs, good_id).accepted
        authorize_job(jobs, good_id, current_scope=good_scope)
        assert resume_job(jobs, good_id).status == "applied"
    with open_jobs(
        CaptureAuthority(access.vault, daily_directory="dev/daily"),
        access,
        state_directory=state,
    ) as jobs:
        assert inspect_job(jobs, good_id).status == "applied"
        assert len(list_jobs(jobs)) == (1 if room == 0 else 2)
        if near_id is not None:
            assert inspect_job(jobs, near_id).status == "accepted"
        assert daily_note.read_bytes() == human


@pytest.mark.parametrize("character", ["x", "é"])
def test_acceptance_checks_recovery_schema_before_ack_without_poisoning_good_jobs(
    tmp_path: Path, character: str
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, good_id, _ = accepted(jobs)
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        source = authority.bind_worker(
            "long-source",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "long-source",
                "long-parent",
                "/synthetic/project",
                character * 4097,
                "actor",
            ),
        )
        plan = replace(PLAN, logical_id="codec-bound")
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="long-tool"),
            plan,
        )
        assert (
            result.status == "failed" and not result.accepted and result.job_id is None
        )
        assert result.diagnostics[0].code == "invalid-frozen-record"
        assert inspect_job(jobs, good_id).accepted
        assert tuple(r.job_id for r in list_jobs(jobs)) == (good_id,)
        assert not (access.vault / TARGET).exists()
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        assert inspect_job(jobs, good_id).accepted
        assert tuple(r.job_id for r in list_jobs(jobs)) == (good_id,)


def test_control_persistence_failure_produces_no_ack_and_blocks_direct_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        original = os.replace

        def fail_control(
            source: str | os.PathLike[str], destination: str | os.PathLike[str]
        ) -> None:
            if Path(destination) == state / "controller.json":
                raise OSError("Synthetic storage failure")
            original(source, destination)

        monkeypatch.setattr(os, "replace", fail_control)
        with pytest.raises(OSError, match="Synthetic storage"):
            authority.set_capture(scope, False)
        with pytest.raises(OwnerUnavailable):
            resume_job(jobs, job_id)
        with pytest.raises(OwnerUnavailable):
            authority.global_pause(False)
        assert not (access.vault / TARGET).exists()


def test_off_on_requires_deliberate_current_mapping_refresh(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        authority.set_capture(scope, False)
        assert resume_job(jobs, job_id).status == "pending"
        authority.set_capture(scope, True)
        assert resume_job(jobs, job_id).status == "pending"
        authorize_job(jobs, job_id, current_scope=scope)
        assert resume_job(jobs, job_id).status == "applied"


def test_job_scope_is_explicit_original_project_and_exact_destinations(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, job_id, _ = accepted(jobs)
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        jobs.confirm_policy()
        wrong = jobs.authority.register_scope(
            "/synthetic/other-project", mode="work-plan"
        )
        jobs.authority.register_grant(MemoryCaptureGrant(wrong, (TARGET,)))
        with pytest.raises(CaptureDenied, match="project"):
            authorize_job(jobs, job_id, current_scope=wrong)
        grantless = jobs.authority.register_scope(
            "/synthetic/project", mode="work-plan"
        )
        with pytest.raises(CaptureDenied):
            authorize_job(jobs, job_id, current_scope=grantless)
        narrow = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(
            MemoryCaptureGrant(narrow, ("wiki/concepts/Other.md",))
        )
        with pytest.raises(CaptureDenied, match="grant"):
            authorize_job(jobs, job_id, current_scope=narrow)
        assert not (access.vault / TARGET).exists()


def test_duplicate_daily_marker_remains_a_checked_noop_not_an_extra_entry(
    tmp_path: Path,
) -> None:
    _, access, state = setup(tmp_path)
    (access.vault / "dev/daily").mkdir(parents=True)
    authority = CaptureAuthority(access.vault, daily_directory="dev/daily")
    outcome = DailyOutcome(
        "daily-1",
        "Plan a check",
        "planned",
        (Evidence("Agreed plan."),),
        "synthetic v1",
    )
    plan = JobPlan("daily-logical-1", (DailyChange(outcome),))
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )

        def admission(logical: str, execution: str) -> str:
            source = authority.bind_worker(
                "child",
                scope,
                "/synthetic/project",
                origin=VerifiedOrigin(
                    "child", "parent", "/synthetic/project", "v1", "actor"
                ),
            )
            job_plan = replace(plan, logical_id=logical)
            result = accept_job(
                bind_job(
                    jobs, source, job_plan, recorded_at=NOW, execution_id=execution
                ),
                job_plan,
            )
            assert result.job_id is not None
            return result.job_id

        first = admission("daily-logical-1", "tool-1")
        authorize_job(jobs, first, current_scope=scope)
        assert resume_job(jobs, first).status == "applied"
        note = access.vault / "dev/daily/2026-11-05.md"
        original = note.read_bytes()
        second = admission("daily-logical-2", "tool-2")
        authorize_job(jobs, second, current_scope=scope)
        result = resume_job(jobs, second)
        assert result.status == "applied"
        assert result.files[0].old_revision == result.files[0].new_revision
        assert note.read_bytes() == original


@pytest.mark.parametrize("veto", ["unregistered", "off", "no-grant"])
@pytest.mark.parametrize("operation", ["publication", "daily"])
def test_job_admission_authority_precedes_any_vault_evidence_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    veto: str,
    operation: str,
) -> None:
    authority, access, state = setup(tmp_path)
    target = TARGET
    if operation == "daily":
        (access.vault / "dev/daily").mkdir(parents=True)
        authority = CaptureAuthority(access.vault, daily_directory="dev/daily")
        target = "dev/daily/2026-11-05.md"
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (target,)))
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        if veto == "off":
            authority.set_capture(scope, False)
        elif veto == "no-grant":
            authority.reload_policy()
            jobs.confirm_policy()
        else:
            source = ExecutionBinding("unregistered")
        change = PLAN.changes[0]
        assert isinstance(change, PublicationChange)
        plan = replace(
            PLAN,
            changes=(
                replace(
                    change,
                    publication=replace(
                        change.publication,
                        evidence=(
                            Evidence(
                                "Support.",
                                Citation(
                                    NoteRef("wiki/concepts/Source.md"), 2, 2, "a" * 64
                                ),
                                "source",
                            ),
                        ),
                    ),
                ),
            ),
        )
        if operation == "daily":
            publication = plan.changes[0]
            assert isinstance(publication, PublicationChange)
            plan = replace(
                plan,
                changes=(
                    DailyChange(
                        DailyOutcome(
                            "daily-1",
                            "Plan synthetic checks",
                            "planned",
                            publication.publication.evidence,
                            "synthetic",
                        )
                    ),
                ),
            )

        def forbidden(*args: object, **kwargs: object) -> None:
            raise AssertionError("Denied admission read vault evidence")

        original_lstat = Path.lstat
        original_stat = Path.stat

        def checked_lstat(path: Path) -> os.stat_result:
            if path == access.vault or path.is_relative_to(access.vault):
                raise AssertionError("Denied admission traversed vault metadata")
            return original_lstat(path)

        def checked_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            if path == access.vault or path.is_relative_to(access.vault):
                raise AssertionError("Denied admission inspected vault metadata")
            return original_stat(path, follow_symlinks=follow_symlinks)

        monkeypatch.setattr(Path, "open", forbidden)
        monkeypatch.setattr(Path, "iterdir", forbidden)
        monkeypatch.setattr(Path, "lstat", checked_lstat)
        monkeypatch.setattr(Path, "stat", checked_stat)
        with pytest.raises(CaptureDenied):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")


def test_session_off_does_not_pause_another_current_mapped_job(tmp_path: Path) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        first_scope, first_id, _ = accepted(jobs)
        change = PLAN.changes[0]
        assert isinstance(change, PublicationChange)
        plan = replace(
            PLAN,
            logical_id="other-logical",
            changes=(replace(change, destination=NoteRef("wiki/concepts/Other.md")),),
        )
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/concepts/Other.md",)))
        source = authority.bind_worker(
            "other-child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "other-child", "other-parent", "/synthetic/project", "v2", "actor"
            ),
        )
        result = accept_job(
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-2"), plan
        )
        assert result.job_id is not None
        authorize_job(jobs, first_id, current_scope=first_scope)
        authorize_job(jobs, result.job_id, current_scope=scope)
        authority.set_capture(first_scope, False)
        assert resume_job(jobs, first_id).status == "pending"
        assert resume_job(jobs, result.job_id).status == "applied"


def test_inspection_preserves_historical_receipts_when_target_becomes_unsafe(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        applied = resume_job(jobs, job_id)
        target = access.vault / TARGET
        target.rename(access.vault / "saved-target.md")
        outside = tmp_path / "outside.txt"
        outside.write_text("Protected synthetic outside bytes")
        target.symlink_to(outside)
        assert inspect_job(jobs, job_id).files == applied.files
        result = resume_job(jobs, job_id)
        assert result.status == "pending" and result.files == applied.files
        assert outside.read_text() == "Protected synthetic outside bytes"


def test_publication_job_cannot_replace_a_daily_history_target(tmp_path: Path) -> None:
    _, access, state = setup(tmp_path)
    (access.vault / "dev/daily").mkdir(parents=True)
    authority = CaptureAuthority(access.vault, daily_directory="dev/daily")
    change = PLAN.changes[0]
    assert isinstance(change, PublicationChange)
    plan = replace(
        PLAN, changes=(replace(change, destination=NoteRef("dev/daily/2026-11-05.md")),)
    )
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/daily/2026-11-05.md",))
        )
        source = authority.bind_worker(
            "child",
            scope,
            "/synthetic/project",
            origin=VerifiedOrigin(
                "child", "parent", "/synthetic/project", "v1", "actor"
            ),
        )
        with pytest.raises(ValueError, match="daily history"):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs)
        assert not (access.vault / "dev/daily/2026-11-05.md").exists()


def test_denied_acceptance_retry_does_not_erase_durable_applied_history(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, binding = accepted(jobs)
        authorize_job(jobs, job_id, current_scope=scope)
        applied = resume_job(jobs, job_id)
        authority.set_capture(scope, False)
        result = accept_job(binding, PLAN)
        assert (
            result.status == "pending" and result.accepted and result.job_id == job_id
        )
        assert result.files == applied.files


def test_historical_control_off_also_vetoes_direct_authority_source_admission(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id, _ = accepted(jobs)
        association = inspect_job(jobs, job_id).control_id
        assert association is not None
        jobs.restore_control(association, enabled=False)
        with pytest.raises(CaptureDenied):
            authority.bind_worker("fresh-child", scope, "/synthetic/project")
        assert resume_job(jobs, job_id).status == "pending"


@pytest.mark.parametrize(
    "metadata",
    [
        "memory-kind: preference",
        "memory-kind: current-project-state",
        "tags: [technical-observation]",
    ],
)
def test_generic_publication_job_cannot_skip_domain_validation_and_host_proof(
    tmp_path: Path, metadata: str
) -> None:
    authority, access, state = setup(tmp_path)
    change = PLAN.changes[0]
    assert isinstance(change, PublicationChange)
    assert change.update is not None
    update = NoteUpdate(
        change.update.content.replace(
            "tags: [test]\n", "tags: [test]\n" + metadata + "\n"
        )
        if not metadata.startswith("tags:")
        else change.update.content.replace("tags: [test]", metadata)
    )
    plan = replace(PLAN, changes=(replace(change, update=update),))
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
        with pytest.raises(ValueError, match="domain"):
            bind_job(jobs, source, plan, recorded_at=NOW, execution_id="tool-1")
        assert not list_jobs(jobs) and not (access.vault / TARGET).exists()


def admit_selection_job(
    jobs: JobAccess, project: str, actor: str, logical: str
) -> tuple[RootScope, str]:
    """Admit fictional host-provenance jobs through ordinary public boundaries."""
    change = PLAN.changes[0]
    assert isinstance(change, PublicationChange)
    target = "wiki/concepts/" + logical + ".md"
    plan = JobPlan(logical, (replace(change, destination=NoteRef(target)),))
    scope = jobs.authority.register_scope(project, mode="work-plan")
    jobs.authority.register_grant(MemoryCaptureGrant(scope, (target,)))
    source = jobs.authority.bind_worker(
        "child",
        scope,
        project,
        origin=VerifiedOrigin(
            "child", "parent", project, "original-incarnation", actor
        ),
    )
    result = accept_job(
        bind_job(jobs, source, plan, recorded_at=NOW, execution_id=logical), plan
    )
    assert result.accepted and result.job_id is not None
    return scope, result.job_id


def test_host_selection_filters_project_and_actor_without_exposing_provenance(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        _, wanted = admit_selection_job(jobs, "/synthetic/first", "trusted-a", "first")
        _, second = admit_selection_job(jobs, "/synthetic/first", "trusted-a", "second")
        admit_selection_job(jobs, "/synthetic/first", "trusted-b", "other-actor")
        admit_selection_job(jobs, "/synthetic/second", "trusted-a", "other-project")
        selected = select_job_ids(
            jobs, original_project="/synthetic/first", actor_id="trusted-a"
        )
        assert selected == tuple(sorted((wanted, second)))
        assert all(len(job_id) == 64 for job_id in selected)
        assert (
            select_job_ids(
                jobs, original_project="/synthetic/first", actor_id="missing"
            )
            == ()
        )
        assert (
            select_job_ids(
                jobs, original_project="/synthetic/missing", actor_id="trusted-a"
            )
            == ()
        )
        assert (
            select_job_ids(
                jobs, original_project="/synthetic/first/sub", actor_id="trusted-a"
            )
            == ()
        )
        assert len(list_jobs(jobs)) == 4
        assert all(
            inspect_job(jobs, job_id).status == "accepted" for job_id in selected
        )
        assert not any(
            (access.vault / ("wiki/concepts/" + name + ".md")).exists()
            for name in ("first", "second", "other-actor", "other-project")
        )


def test_host_selection_survives_off_and_restart_without_inheriting_authority(
    tmp_path: Path,
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        scope, job_id = admit_selection_job(
            jobs, "/synthetic/project", "trusted-a", "selected"
        )
        authority.set_capture(scope, False)
        assert select_job_ids(
            jobs, original_project="/synthetic/project", actor_id="trusted-a"
        ) == (job_id,)
        authority.invalidate_root(scope)
        assert select_job_ids(
            jobs, original_project="/synthetic/project", actor_id="trusted-a"
        ) == (job_id,)
    with open_jobs(
        CaptureAuthority(access.vault), access, state_directory=state
    ) as jobs:
        assert select_job_ids(
            jobs, original_project="/synthetic/project", actor_id="trusted-a"
        ) == (job_id,)
        assert resume_job(jobs, job_id).status == "pending"
        jobs.confirm_policy()
        copied = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        with pytest.raises(CaptureDenied):
            jobs.authority.bind_worker(
                "child",
                copied,
                "/synthetic/project",
                origin=VerifiedOrigin(
                    "child",
                    "parent",
                    "/synthetic/project",
                    "new-incarnation",
                    "trusted-a",
                ),
            )
        with pytest.raises(CaptureDenied):
            authorize_job(jobs, job_id, current_scope=copied)
        assert (
            select_job_ids(
                jobs, original_project="/synthetic/project", actor_id="parent"
            )
            == ()
        )
        assert inspect_job(jobs, job_id).status == "accepted"
        assert not (access.vault / "wiki/concepts/selected.md").exists()


@pytest.mark.parametrize(
    "project,actor",
    [
        ("relative/private/project", "actor"),
        ("/synthetic/project", ""),
        ("/synthetic/project", "password=hidden-value"),
    ],
)
def test_host_selection_rejects_invalid_selectors_without_echoing_private_text(
    tmp_path: Path, project: str, actor: str
) -> None:
    authority, access, state = setup(tmp_path)
    with open_jobs(authority, access, state_directory=state) as jobs:
        with pytest.raises(ValueError, match="Invalid host job selection") as error:
            select_job_ids(jobs, original_project=project, actor_id=actor)
        assert project not in str(error.value)
        if actor:
            assert actor not in str(error.value)
