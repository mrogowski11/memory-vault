"""Public authority contract and real installed-runtime capture proofs."""

import json
import os
import secrets
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock, Thread

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    PreparedCapture,
    Proposal,
    RootScope,
    SealedProposal,
    VerifiedOrigin,
)
from work_memory_runtime.deployment_config import STOCK_RUNTIME_VERSION
from work_memory_runtime.memory import (
    Evidence,
    JobAccess,
    JobBinding,
    JobPlan,
    NoteRef,
    NoteUpdate,
    Publication,
    PublicationChange,
    ReadAccess,
    accept_job,
    authorize_job,
    bind_job,
    canonical_job_payload,
    inspect_job,
    open_jobs,
    resume_job,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    ProviderReply,
    ProviderRequest,
    decode_json,
    synthetic_provider,
)
from work_memory_runtime.worker_runtime import (
    WorkerRuntime,
    object_list,
    object_value,
    one_tool,
    start_runtime,
    text_field,
    tool_reply,
    tool_reply_count,
)


@pytest.fixture
def authority(tmp_path: Path) -> CaptureAuthority:
    """Return controller for synthetic vault; filesystem errors propagate."""
    (tmp_path / "wiki").mkdir()
    return CaptureAuthority(tmp_path)


def test_checkpoint_lease_requires_current_grant_and_expires_on_off(
    authority: CaptureAuthority,
) -> None:
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    with pytest.raises(CaptureDenied):
        authority.checkpoint_authority(scope)
    authority.register_grant(MemoryCaptureGrant(scope, ("wiki/result.md",)))
    lease = authority.checkpoint_authority(scope)
    authority.check_checkpoint(lease)
    authority.set_capture(scope, False)
    authority.set_capture(scope, True)
    with pytest.raises(CaptureDenied):
        authority.check_checkpoint(lease)
    authority.check_checkpoint(authority.checkpoint_authority(scope))


def granted(authority: CaptureAuthority, root: str = "root") -> ExecutionBinding:
    """Register trusted root/grant/child; return binding or propagate denial."""
    authority.register_root(root, "/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(root, ("wiki/capture.md",)))
    return authority.bind_worker(root + "-worker", root, "/synthetic/project")


def test_work_plan_grant_commits_only_scoped_memory(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """Observe explicit purpose grant via committed file, not private state."""
    binding = granted(authority)
    prepared = authority.prepare(binding, Proposal("wiki/capture.md", "evidence\n"))
    assert authority.commit(prepared) == tmp_path / "wiki/capture.md"
    assert (tmp_path / "wiki/capture.md").read_text() == "evidence\n"


@pytest.mark.parametrize("mode", ["readonly", "unknown"])
def test_no_grant_modes_cannot_self_authorize(
    authority: CaptureAuthority, mode: str, tmp_path: Path
) -> None:
    """Observe no-grant roots cannot bind or persist despite model claims."""
    if mode == "readonly":
        authority.register_root("root", "/synthetic/project", mode="readonly")
    else:
        authority.register_root("root", "/synthetic/project", mode="unknown")
    with pytest.raises(CaptureDenied, match="eligible"):
        authority.register_grant(MemoryCaptureGrant("root", ("wiki/capture.md",)))
    with pytest.raises(CaptureDenied, match="absent"):
        authority.bind_worker("worker", "root", "/synthetic/project")
    assert not (tmp_path / "wiki/capture.md").exists()


def test_eligible_work_root_without_grant_is_still_denied(
    authority: CaptureAuthority,
) -> None:
    """Generic host/build permission is not a grant."""
    authority.register_root("root", "/synthetic/project", mode="work-build")
    with pytest.raises(CaptureDenied, match="absent"):
        authority.bind_worker("worker", "root", "/synthetic/project")


@pytest.mark.parametrize("control", ["off", "pause", "invalidate", "reload", "grant"])
def test_accepted_revocation_after_last_preparation_prevents_commit(
    authority: CaptureAuthority, tmp_path: Path, control: str
) -> None:
    """ACKed controls prevent the already prepared file, with no deletion."""
    binding = granted(authority)
    prepared = authority.prepare(binding, Proposal("wiki/capture.md", "pending\n"))
    if control == "off":
        authority.set_capture("root", False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "invalidate":
        authority.invalidate_root("root")
    elif control == "reload":
        authority.reload_policy()
    else:
        authority.register_grant(MemoryCaptureGrant("root", ("wiki/capture.md",)))
    with pytest.raises(CaptureDenied, match="paused|stale"):
        authority.commit(prepared)
    assert not (tmp_path / "wiki/capture.md").exists()


def test_off_before_admission_and_resume_require_fresh_authority(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """Off denies admission; on does not restore stale approval snapshots."""
    binding = granted(authority)
    authority.set_capture("root", False)
    with pytest.raises(CaptureDenied, match="paused"):
        authority.prepare(binding, Proposal("wiki/capture.md", "off"))
    authority.set_capture("root", True)
    with pytest.raises(CaptureDenied, match="stale"):
        authority.prepare(binding, Proposal("wiki/capture.md", "old"))
    fresh = authority.bind_worker("root-worker", "root", "/synthetic/project")
    authority.commit(authority.prepare(fresh, Proposal("wiki/capture.md", "fresh")))
    assert (tmp_path / "wiki/capture.md").read_text() == "fresh"


def test_session_off_isolated_and_global_pause_preserves_prior_commits(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """Observe earlier file persists and another root is unaffected by session off."""
    first = granted(authority, "first")
    second = granted(authority, "second")
    authority.commit(authority.prepare(first, Proposal("wiki/capture.md", "first")))
    authority.set_capture("first", False)
    pending = authority.prepare(second, Proposal("wiki/capture.md", "second", "first"))
    authority.global_pause(True)
    with pytest.raises(CaptureDenied, match="paused"):
        authority.commit(pending)
    assert (tmp_path / "wiki/capture.md").read_text() == "first"
    authority.global_pause(False)
    fresh = authority.bind_worker("second-worker", "second", "/synthetic/project")
    authority.commit(
        authority.prepare(fresh, Proposal("wiki/capture.md", "second", "first"))
    )
    assert (tmp_path / "wiki/capture.md").read_text() == "second"


@pytest.mark.parametrize(
    "destination",
    [
        "raw/source.md",
        "AGENTS.md",
        "wiki/../AGENTS.md",
        "/tmp/escape.md",
        "dev/adr/Accepted.md",
        "wiki/CLAUDE.md",
        "wiki//capture.md",
        "wiki/missing/file.md",
    ],
)
def test_unsafe_grant_destinations_rejected(
    authority: CaptureAuthority, destination: str, tmp_path: Path
) -> None:
    """Reject protected and arbitrary paths before any file effect."""
    authority.register_root("root", "/synthetic/project", mode="work-plan")
    with pytest.raises(CaptureDenied, match="destination|parent"):
        authority.register_grant(MemoryCaptureGrant("root", (destination,)))
    assert list((tmp_path / "wiki").iterdir()) == []


@pytest.mark.parametrize("ancestor", [False, True])
def test_symlink_destination_cannot_mutate_protected_original(
    authority: CaptureAuthority, tmp_path: Path, ancestor: bool
) -> None:
    """Validate destination and all parents again at the commit seam."""
    binding = granted(authority)
    prepared = authority.prepare(binding, Proposal("wiki/capture.md", "bad"))
    protected = tmp_path / "protected.md"
    protected.write_text("original")
    if ancestor:
        (tmp_path / "wiki").rename(tmp_path / "old-wiki")
        (tmp_path / "wiki").symlink_to(tmp_path / "old-wiki", target_is_directory=True)
    else:
        (tmp_path / "wiki/capture.md").symlink_to(protected)
    with pytest.raises(CaptureDenied, match="Symlink"):
        authority.commit(prepared)
    assert protected.read_text() == "original"


def test_forged_binding_preparation_and_concurrent_edits_denied(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """Forged identities/tokens cannot persist or overwrite a human edit."""
    binding = granted(authority)
    with pytest.raises(CaptureDenied, match="binding"):
        authority.prepare(
            replace(binding, token="forged"), Proposal("wiki/capture.md", "bad")
        )
    with pytest.raises(CaptureDenied, match="Unknown"):
        authority.commit(PreparedCapture("model-claimed-grant"))
    prepared = authority.prepare(binding, Proposal("wiki/capture.md", "bad"))
    (tmp_path / "wiki/capture.md").write_text("human")
    with pytest.raises(CaptureDenied, match="conflict"):
        authority.commit(prepared)
    assert (tmp_path / "wiki/capture.md").read_text() == "human"


def test_broker_reload_does_not_recognize_old_preparation(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """Restart is fail-closed, not a claim of durable queue recovery."""
    prepared = authority.prepare(granted(authority), Proposal("wiki/capture.md", "old"))
    restarted = CaptureAuthority(tmp_path)
    with pytest.raises(CaptureDenied, match="Unknown"):
        restarted.commit(prepared)


def test_newline_only_concurrent_edit_denies_commit_without_overwriting(
    authority: CaptureAuthority, tmp_path: Path
) -> None:
    """A human LF-to-CRLF edit is a byte conflict at the public commit seam."""
    binding = granted(authority)
    target = tmp_path / "wiki/capture.md"
    target.write_bytes(b"original\n")
    prepared = authority.prepare(
        binding, Proposal("wiki/capture.md", "replacement\n", "original\n")
    )
    target.write_bytes(b"original\r\n")
    with pytest.raises(CaptureDenied, match="Concurrent edit conflict"):
        authority.commit(prepared)
    assert target.read_bytes() == b"original\r\n"


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("original\r\n", "original\r\n"),
        ("original\r\n", "original\r\nadded\r\n"),
        ("café 🍵\r\n", "café 🍵\r\n記録\r\n"),
        ("café 🍵\n", "更新 🌿\n"),
    ],
)
def test_exact_utf8_expected_content_commits_without_newline_normalization(
    authority: CaptureAuthority, tmp_path: Path, original: str, replacement: str
) -> None:
    """Explicit CRLF and Unicode caller text retain their exact accepted bytes."""
    binding = granted(authority)
    target = tmp_path / "wiki/capture.md"
    target.write_bytes(original.encode("utf-8"))
    prepared = authority.prepare(
        binding, Proposal("wiki/capture.md", replacement, original)
    )
    assert authority.commit(prepared) == target
    assert target.read_bytes() == replacement.encode("utf-8")


@pytest.mark.parametrize("actual", [b"original\r\n", b"original\r", b"original\xff\n"])
def test_expected_utf8_bytes_reject_nonmatching_input_before_preparation(
    authority: CaptureAuthority, tmp_path: Path, actual: bytes
) -> None:
    """No newline conversion or permissive decoding admits mismatched input bytes."""
    binding = granted(authority)
    target = tmp_path / "wiki/capture.md"
    target.write_bytes(actual)
    with pytest.raises(CaptureDenied, match="Concurrent edit conflict"):
        authority.prepare(
            binding, Proposal("wiki/capture.md", "replacement\n", "original\n")
        )
    assert target.read_bytes() == actual


def test_multifile_off_keeps_first_file_and_second_pending(
    authority: CaptureAuthority,
    tmp_path: Path,
) -> None:
    """Off ACK between file commits preserves the actual partial application."""
    authority.register_root("root", "/synthetic/project", mode="work-plan")
    authority.register_grant(
        MemoryCaptureGrant("root", ("wiki/first.md", "wiki/second.md"))
    )
    binding = authority.bind_worker("worker", "root", "/synthetic/project")
    first = authority.prepare(binding, Proposal("wiki/first.md", "first"))
    second = authority.prepare(binding, Proposal("wiki/second.md", "second"))
    authority.commit(first)
    authority.set_capture("root", False)
    with pytest.raises(CaptureDenied, match="paused"):
        authority.commit(second)
    assert (tmp_path / "wiki/first.md").read_text() == "first"
    assert not (tmp_path / "wiki/second.md").exists()


def test_unknown_roots_and_locations_fail_closed(authority: CaptureAuthority) -> None:
    """Missing scope/host mode and root claims confer no authority."""
    with pytest.raises(CaptureDenied, match="Unknown root"):
        authority.bind_worker("worker", "model-root", "/synthetic/project")
    with pytest.raises(CaptureDenied, match="Missing"):
        authority.register_root("root", "", mode="work-build")
    granted(authority)
    with pytest.raises(CaptureDenied, match="binding"):
        authority.bind_worker("new-worker", "root", "/different/project")


def test_moved_vault_lifetime_binding_denies_old_preparation(
    authority: CaptureAuthority,
    tmp_path: Path,
) -> None:
    """Replacing the vault root is not silently accepted by an old broker."""
    prepared = authority.prepare(granted(authority), Proposal("wiki/capture.md", "bad"))
    tmp_path.rename(tmp_path.with_name(tmp_path.name + "-moved"))
    tmp_path.mkdir()
    (tmp_path / "wiki").mkdir()
    with pytest.raises(CaptureDenied, match="lifetime"):
        authority.commit(prepared)
    assert not (tmp_path / "wiki/capture.md").exists()


def test_sealed_origin_is_provenance_under_current_independent_scope(
    authority: CaptureAuthority,
    tmp_path: Path,
) -> None:
    """Public seal preserves origin without granting or bypassing current policy."""
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("wiki/capture.md",)))
    origin = VerifiedOrigin(
        "worker", "native-root", "/synthetic/project", "source-incarnation"
    )
    binding = authority.bind_worker(
        "worker", scope, "/synthetic/project", origin=origin
    )
    sealed = authority.seal(
        binding,
        Proposal("wiki/capture.md", "sealed"),
        execution_id="actual-message/tool-call",
    )
    receipt = authority.origin_receipt(sealed)
    assert receipt.origin == origin
    assert receipt.proposal == Proposal("wiki/capture.md", "sealed")
    assert not (tmp_path / "wiki/capture.md").exists()
    authority.set_capture(scope, False)
    with pytest.raises(CaptureDenied, match="paused"):
        authority.prepare_receipt(sealed)
    authority.set_capture(scope, True)
    authority.commit(authority.prepare_receipt(sealed))
    assert (tmp_path / "wiki/capture.md").read_text() == "sealed"
    with pytest.raises(CaptureDenied, match="consumed"):
        authority.seal(
            binding,
            Proposal("wiki/capture.md", "new"),
            execution_id="another-execution",
        )
    with pytest.raises(CaptureDenied, match="Unknown root"):
        authority.bind_worker(
            "new-worker", "native-root", "/synthetic/project", origin=origin
        )


@pytest.fixture
def publication_owner(
    tmp_path: Path,
) -> Generator[
    tuple[CaptureAuthority, JobAccess, RootScope, SealedProposal, Path], None, None
]:
    """Yield a public sealed publication with a real private durable jobs owner.

    tmp_path is an isolated controller vault, not native provenance certification.
    Controller-origin data follows the existing public seal unit-test convention.
    All owner/policy/filesystem guards are real; setup/cleanup/I/O errors propagate.
    """
    vault = tmp_path / "publication-vault"
    (vault / "dev/projects").mkdir(parents=True)
    (vault / "wiki").mkdir()
    target = vault / "dev/projects/Publication.md"
    target.write_text("original publication\n")
    authority = CaptureAuthority(
        vault, publication_destinations=("dev/projects/Publication.md",)
    )
    read = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    state = tmp_path / "publication-state"
    state.mkdir(mode=0o700)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/projects/Publication.md",))
        )
        origin = VerifiedOrigin(
            "publication-worker",
            "publication-producer",
            "/synthetic/project",
            "controller-verified-publication",
        )
        binding = authority.bind_worker(
            "publication-worker", scope, "/synthetic/project", origin=origin
        )
        sealed = authority.seal(
            binding,
            Proposal(
                "dev/projects/Publication.md",
                "proposed publication\n",
                "original publication\n",
            ),
            execution_id="controller-verified-execution",
        )
        yield authority, jobs, scope, sealed, target


def test_publication_read_folds_only_one_real_owner_guard(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Count and forward real guards; public read count is not safety proof.

    publication_owner supplies real policy/lock/files. monkeypatch forwards original
    methods/results/exceptions. Return None; unexpected controller/I/O errors propagate.
    """
    authority, jobs, _scope, sealed, _target = publication_owner
    guards = applications = 0
    original_guard, original_application = (
        JobAccess._guard,
        JobAccess._application_guard,
    )

    def guard(instance: JobAccess) -> None:
        """Count only this owner and forward its complete original lifetime guard."""
        nonlocal guards
        if instance is jobs:
            guards += 1
        original_guard(instance)

    def application(instance: JobAccess) -> None:
        """Count and forward real application policy, including its own guard."""
        nonlocal applications
        if instance is jobs:
            applications += 1
        original_application(instance)

    with monkeypatch.context() as patch:
        patch.setattr(JobAccess, "_guard", guard)
        patch.setattr(JobAccess, "_application_guard", application)
        started = time.monotonic_ns()
        assert authority.read_publication_receipt(sealed) == "original publication\n"
        elapsed_ms = (time.monotonic_ns() - started) / 1e6
    print(
        f"PUBLICATION_READ_OWNER_GUARDS={guards} APPLICATION_GUARDS={applications} "
        f"elapsed_ms={elapsed_ms:.3f}"
    )
    assert applications == 1
    assert guards == 3


@pytest.mark.parametrize("operation", ["read", "prepare"])
@pytest.mark.parametrize(
    "control", ["off", "pause", "scope", "grant", "policy", "closed"]
)
def test_publication_fold_keeps_real_owner_and_current_control_denials(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
    operation: str,
    control: str,
) -> None:
    """Deny current public read/preparation after real administrative/lifetime veto.

    publication_owner owns the sealed source and genuine jobs policy; arguments
    select operations/vetoes. Return None; unexpected owner/I/O errors propagate.
    """
    authority, jobs, scope, sealed, target = publication_owner
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "scope":
        authority.invalidate_root(scope)
    elif control == "grant":
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/other.md",)))
    elif control == "policy":
        authority.reload_policy()
    else:
        jobs.close()
    with pytest.raises((CaptureDenied, OSError)):
        if operation == "read":
            authority.read_publication_receipt(sealed)
        else:
            authority.prepare_publication_receipt(sealed, "checked publication\n")
    assert target.read_text() == "original publication\n"


@pytest.mark.parametrize("operation", ["read", "prepare"])
@pytest.mark.parametrize(
    "change", ["off-on", "pause-unpause", "regrant", "policy-confirm"]
)
def test_publication_fold_does_not_adopt_callback_changed_epoch_or_generation(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    change: str,
) -> None:
    """Reentrant callbacks cannot promote the old local snapshot to permission.

    publication_owner supplies actual public controls; monkeypatch forwards the
    full owner application guard before one callback mutation. No permission
    result/state is mocked. Return None; unexpected controller/I/O errors propagate.
    """
    authority, jobs, scope, sealed, target = publication_owner
    original = JobAccess._application_guard
    fired = False

    def application(instance: JobAccess) -> None:
        """Forward original current policy, then execute actual reentrant controls."""
        nonlocal fired
        original(instance)
        if instance is jobs and not fired:
            fired = True
            if change == "off-on":
                authority.set_capture(scope, False)
                authority.set_capture(scope, True)
            elif change == "pause-unpause":
                authority.global_pause(True)
                authority.global_pause(False)
            elif change == "regrant":
                authority.register_grant(
                    MemoryCaptureGrant(scope, ("dev/projects/Publication.md",))
                )
            else:
                authority.reload_policy()
                authority.register_grant(
                    MemoryCaptureGrant(scope, ("dev/projects/Publication.md",))
                )
                jobs.confirm_policy()

    with monkeypatch.context() as patch:
        patch.setattr(JobAccess, "_application_guard", application)
        with pytest.raises(CaptureDenied, match="stale|policy"):
            if operation == "read":
                authority.read_publication_receipt(sealed)
            else:
                authority.prepare_publication_receipt(sealed, "checked publication\n")
    assert fired and target.read_text() == "original publication\n"
    # A fresh operation may intentionally adopt the now-current original scope;
    # the failed operation/preparation was never repaired or reused.
    assert authority.read_publication_receipt(sealed) == "original publication\n"


def test_publication_missing_receipt_precedes_real_closed_owner_failure(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
) -> None:
    """Unknown receipt stays nonauthorizing; valid receipt still invokes owner guard.

    publication_owner supplies genuine sealed/public handles. Return None; expected
    closed-owner and receipt denials are asserted, unrelated I/O errors propagate.
    """
    authority, jobs, _scope, sealed, target = publication_owner
    jobs.close()
    with pytest.raises(CaptureDenied, match="Unknown sealed receipt"):
        authority.read_publication_receipt(SealedProposal("unissued-receipt"))
    with pytest.raises(CaptureDenied, match="Unknown sealed receipt"):
        authority.prepare_publication_receipt(SealedProposal("unissued-receipt"), "new")
    with pytest.raises(CaptureDenied, match="Owner unavailable|stale"):
        authority.read_publication_receipt(sealed)
    assert target.read_text() == "original publication\n"


def test_publication_fold_prepare_commit_conflict_and_percommit_veto(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
) -> None:
    """Retain sealed expectations and fresh commit guards, not cached permission.

    publication_owner supplies original file/seal/current controller. Return None;
    unrelated filesystem/controller errors propagate.
    """
    authority, _jobs, scope, sealed, target = publication_owner
    prepared = authority.prepare_publication_receipt(sealed, "checked publication\n")
    target.write_text("human changed publication\n")
    with pytest.raises(CaptureDenied, match="conflict|changed"):
        authority.commit(prepared)
    assert target.read_text() == "human changed publication\n"
    target.write_text("original publication\n")
    authority.set_capture(scope, False)
    with pytest.raises(CaptureDenied):
        authority.commit(prepared)
    authority.set_capture(scope, True)
    with pytest.raises(CaptureDenied):
        authority.commit(prepared)
    current = authority.prepare_publication_receipt(sealed, "checked publication\n")
    assert authority.commit(current) == target
    assert target.read_text() == "checked publication\n"


@pytest.mark.parametrize("phase", ["before-gate", "callback", "before-target"])
def test_publication_fold_rechecks_actual_owner_filesystem_after_local_snapshot(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    phase: str,
) -> None:
    """Real lifetime-path drift is denied by retained application/target guards.

    publication_owner owns the changed state directory. monkeypatch forwards real
    guard outcomes and only coordinates an actual mode change. Return None;
    unexpected owner/I/O errors propagate. No owner-success result is synthesized.
    """
    authority, jobs, _scope, sealed, target = publication_owner
    state = tmp_path / "publication-state"
    original_guard, original_application = (
        JobAccess._guard,
        JobAccess._application_guard,
    )
    count = 0
    changed = False

    def mutate() -> None:
        """Change only this real owned directory's mode; never repair owner state."""
        nonlocal changed
        state.chmod(0o755)
        changed = True

    def guard(instance: JobAccess) -> None:
        """Forward actual lifetime proof; place drift before retained target guard."""
        nonlocal count
        original_guard(instance)
        if instance is jobs:
            count += 1
            if phase == "before-target" and count == 2:
                mutate()

    def application(instance: JobAccess) -> None:
        """Forward full policy, then mutate at the actual reentrant callback seam."""
        original_application(instance)
        if instance is jobs and phase == "callback":
            mutate()

    with monkeypatch.context() as patch:
        patch.setattr(JobAccess, "_guard", guard)
        patch.setattr(JobAccess, "_application_guard", application)
        if phase == "before-gate":
            mutate()
        with pytest.raises(CaptureDenied, match="lifetime|unavailable|stale"):
            authority.read_publication_receipt(sealed)
    assert changed and target.read_text() == "original publication\n"


def test_publication_fold_post_fsync_current_veto_blocks_atomic_rename(
    publication_owner: tuple[
        CaptureAuthority, JobAccess, RootScope, SealedProposal, Path
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forward real fsync then revoke via public controller; final check must deny.

    publication_owner is genuine. monkeypatch never replaces valid I/O or proof.
    Return None; unrelated filesystem/control errors propagate. Original target is
    preserved and the denied preparation never becomes a publication receipt.
    """
    authority, _jobs, scope, sealed, target = publication_owner
    prepared = authority.prepare_publication_receipt(sealed, "must not replace\n")
    original = os.fsync
    fired = False

    def sync(fd: int) -> None:
        """Complete original OS sync, then enact one real reentrant off control."""
        nonlocal fired
        original(fd)
        if not fired:
            fired = True
            authority.set_capture(scope, False)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", sync)
        with pytest.raises(CaptureDenied):
            authority.commit(prepared)
    assert fired and target.read_text() == "original publication\n"


DENY_RULES: list[JSONValue] = [
    {"action": "*", "resource": "*", "effect": "deny"},
    {"action": "memory_capture", "resource": "*", "effect": "allow"},
]
ROOT_RULES: list[JSONValue] = [
    {"action": "*", "resource": "*", "effect": "allow"},
    {"action": "edit", "resource": "*", "effect": "deny"},
]


class RuntimeController:
    """Trusted fixture owner; /apply exists only in coupled regression mode."""

    def __init__(self, *, proposal_only: bool = False) -> None:
        """Create legacy or proposal fixture controller; return None."""
        self.operation = "memory_propose" if proposal_only else "memory_capture"
        self.credential = secrets.token_hex(32)
        self.runtime: WorkerRuntime | None = None
        self.authority: CaptureAuthority | None = None
        self.bindings: dict[str, ExecutionBinding] = {}
        self.sources: dict[str, tuple[str, str]] = {}
        self.prepared = Event()
        self.release_apply = Event()
        self.done = Event()
        self.lock = Lock()
        self.results: list[dict[str, str]] = []
        self.final_observed = Event()
        self.release_final = Event()

    def install(self, runtime: WorkerRuntime) -> None:
        """Bind synthetic vault/runtime; return None, filesystem errors propagate."""
        self.runtime = runtime
        (runtime.directory / "vault/wiki").mkdir()
        self.authority = CaptureAuthority(runtime.directory / "vault")

    def create(
        self, *, grant: bool = True, mode: str = "plan"
    ) -> tuple[dict[str, JSONValue], dict[str, JSONValue]]:
        """Create real root and restricted API child BEFORE prompting; return both.

        Trusted registration reads the public API, never synthetic model fields.
        API/shape/authority errors propagate. No native inheriting subagent tool.
        """
        runtime, authority = self.runtime, self.authority
        assert runtime is not None and authority is not None
        root = runtime.create_root(mode, ROOT_RULES)
        root_id = text_field(root, "id")
        observed = object_value(
            runtime.api(f"/api/session/{root_id}", deadline=Deadline.after(15))
        )
        assert not observed.get("parentID")
        assert observed["agent"] == mode
        location = text_field(object_value(observed.get("location")), "directory")
        if not grant:
            authority.register_root(root_id, location, mode="readonly")
        elif observed["agent"] == "plan":
            authority.register_root(root_id, location, mode="work-plan")
        else:
            authority.register_root(root_id, location, mode="work-build")
        if grant:
            authority.register_grant(MemoryCaptureGrant(root_id, ("wiki/capture.md",)))
        child = object_value(
            runtime.api(
                "/api/session",
                {
                    "parentID": root_id,
                    "agent": "writer",
                    "permissions": [
                        DENY_RULES[0],
                        {"action": self.operation, "resource": "*", "effect": "allow"},
                    ],
                    "title": "Synthetic purpose worker",
                },
                deadline=Deadline.after(15),
            )
        )
        assert child["parentID"] == root_id
        assert child["location"] == observed["location"]
        assert child["permissions"] == [
            DENY_RULES[0],
            {"action": self.operation, "resource": "*", "effect": "allow"},
        ]
        child_id = text_field(child, "id")
        self.sources[child_id] = root_id, location
        if grant:
            self.bindings[child_id] = authority.bind_worker(child_id, root_id, location)
        return root, child

    def verify_source(self, session_id: str, deadline: Deadline) -> tuple[str, str]:
        """Return registered actual root/Location; deny changed binding or missing API.

        Proposal permission changes are submission-only. Changes to role, ancestry,
        Location or nonproposal worker restrictions invalidate the binding instead.
        This observation is NOT an atomic native-lifecycle lease for the commit.
        """
        runtime, authority = self.runtime, self.authority
        assert runtime is not None and authority is not None
        source = self.sources.get(session_id)
        if source is None:
            raise CaptureDenied("Unregistered actual runtime source")
        root_id, location = source
        try:
            child = object_value(
                runtime.api(f"/api/session/{session_id}", deadline=deadline)
            )
            root = object_value(
                runtime.api(f"/api/session/{root_id}", deadline=deadline)
            )
            nonproposal_rules = [
                rule
                for rule in object_list(child.get("permissions"))
                if rule.get("action") != "memory_propose"
            ]
            if (
                child.get("id") != session_id
                or child.get("parentID") != root_id
                or child.get("agent") != "writer"
                or root.get("parentID")
                or child.get("location") != {"directory": location}
                or root.get("location") != child.get("location")
                or nonproposal_rules != [DENY_RULES[0]]
            ):
                raise CaptureDenied("Runtime binding invalidated")
        except (ValueError, RuntimeError):
            authority.invalidate_root(root_id)
            raise
        return source

    def completed_proposal(self, session_id: str, deadline: Deadline) -> Proposal:
        """Return validated completed tool proposal from real context; deny other data.

        Caller identity, role names or assistant text never replace actual tool state.
        This is an in-memory proposal, not a durably accepted Capture Job.
        """
        runtime = self.runtime
        assert runtime is not None
        root_id, location = self.verify_source(session_id, deadline)
        context = object_list(
            runtime.api(f"/api/session/{session_id}/context", deadline=deadline)
        )
        parts = [
            part
            for message in context
            for part in object_list(message.get("content", []))
            if part.get("type") == "tool" and part.get("name") == "memory_propose"
        ]
        if (
            not parts
            or object_value(parts[-1].get("state")).get("status") != "completed"
        ):
            raise CaptureDenied("No completed native proposal tool")
        state = object_value(parts[-1].get("state"))
        content = object_list(state.get("content"))
        if len(content) != 1 or content[0].get("type") != "text":
            raise CaptureDenied("Malformed proposal tool result")
        output = object_value(decode_json(text_field(content[0], "text")))
        if (
            set(output) != {"status", "sessionID", "parentID", "location", "proposal"}
            or output.get("status") != "proposed"
            or output.get("sessionID") != session_id
            or output.get("parentID") != root_id
            or output.get("location") != location
        ):
            raise CaptureDenied("Proposal result does not match actual source")
        proposal = object_value(output.get("proposal"))
        if set(proposal) != {"destination", "content"}:
            raise CaptureDenied("Administrative proposal fields denied")
        return Proposal(
            text_field(proposal, "destination"), text_field(proposal, "content")
        )

    @contextmanager
    def application(
        self, session_id: str, *, pause_final: bool = False
    ) -> Generator[None, None, None]:
        """Apply completed proposal separately in bounded Python controller thread.

        Returns after owned thread cleanup; expected denials are visible in results.
        Runtime/IO/timeouts propagate. Holds only synthetic analysis/application
        testing stages, not model tools, admin RPCs or durable job acceptance.
        """
        deadline = Deadline.after(15)
        failures: list[BaseException] = []
        self.prepared.clear()
        self.done.clear()
        self.final_observed.clear()

        def apply() -> None:
            """Consume actual completed proposal within deadline; report file effect."""
            status = "denied"
            try:
                authority = self.authority
                assert authority is not None
                proposal = self.completed_proposal(session_id, deadline)
                binding = self.bindings.get(session_id)
                if binding is None:
                    raise CaptureDenied("No explicit capture grant")
                prepared = authority.prepare(binding, proposal)
                self.prepared.set()
                deadline.wait(self.release_apply)
                self.verify_source(session_id, deadline)
                self.final_observed.set()
                if pause_final:
                    deadline.wait(self.release_final)
                authority.commit(prepared)
                status = "applied"
            except (ValueError, RuntimeError):
                pass
            except BaseException as error:
                failures.append(error)
            finally:
                with self.lock:
                    self.results.append({"sessionID": session_id, "status": status})
                self.done.set()

        thread = Thread(
            target=apply, name="synthetic-proposal-application", daemon=True
        )
        thread.start()
        try:
            yield
        finally:
            self.release_apply.set()
            self.release_final.set()
            thread.join(timeout=2)
            if thread.is_alive():
                raise TimeoutError("Proposal application failed bounded cleanup")
            if failures:
                raise failures[0]

    def respond(self, request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Handle only authenticated apply; return status JSON within deadline.

        Checks actual runtime identity plus trusted registration. Denials return
        403 without exposing credential or internal errors. Waits honor deadlines.
        """
        if request.path != "/apply" or not secrets.compare_digest(
            request.authorization or "", "Bearer " + self.credential
        ):
            return ProviderReply(status=403, body={"status": "denied"})
        runtime, authority = self.runtime, self.authority
        assert runtime is not None and authority is not None
        body = request.body
        session_id = text_field(body, "sessionID")
        try:
            if set(body) != {"sessionID", "parentID", "location", "proposal"}:
                raise CaptureDenied("Unknown envelope fields")
            child = object_value(
                runtime.api(f"/api/session/{session_id}", deadline=deadline)
            )
            root_id = text_field(child, "parentID")
            root = object_value(
                runtime.api(f"/api/session/{root_id}", deadline=deadline)
            )
            location = text_field(object_value(child.get("location")), "directory")
            if (
                child.get("agent") != "writer"
                or child.get("permissions") != DENY_RULES
                or body["parentID"] != root_id
                or body["location"] != location
                or root.get("parentID")
                or root.get("location") != child.get("location")
            ):
                raise CaptureDenied("Runtime binding mismatch")
            binding = self.bindings.get(session_id)
            if binding is None:
                raise CaptureDenied("No trusted grant registration")
            proposal = object_value(body.get("proposal"))
            if set(proposal) != {"destination", "content"}:
                raise CaptureDenied("Unknown proposal fields")
            prepared = authority.prepare(
                binding,
                Proposal(
                    text_field(proposal, "destination"), text_field(proposal, "content")
                ),
            )
            self.prepared.set()
            deadline.wait(self.release_apply)
            authority.commit(prepared)
            status = "applied"
        except (CaptureDenied, ValueError, RuntimeError):
            status = "denied"
        with self.lock:
            self.results.append({"sessionID": session_id, "status": status})
        self.done.set()
        return ProviderReply(
            status=200 if status == "applied" else 403, body={"status": status}
        )


@pytest.fixture
def controlled_runtime() -> Generator[
    tuple[WorkerRuntime, RuntimeController], None, None
]:
    """Yield isolated runtime/broker; shared helpers own all IO and deadlines."""
    controller = RuntimeController()
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with synthetic_provider(controller.respond) as broker:
        with start_runtime(
            plugin_source=source,
            plugin_options={
                "operation": "memory_capture",
                "brokerURL": broker.url,
                "brokerCredential": controller.credential,
            },
        ) as runtime:
            controller.install(runtime)
            yield runtime, controller


@pytest.fixture
def proposal_runtime() -> Generator[
    tuple[WorkerRuntime, RuntimeController], None, None
]:
    """Yield real proposal-only plugin with no application RPC or fixture secret."""
    controller = RuntimeController(proposal_only=True)
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=source, plugin_options={"operation": "memory_propose"}
    ) as runtime:
        controller.install(runtime)
        yield runtime, controller


@dataclass(frozen=True)
class _ObservedProposal:
    """Trusted in-memory observation before seal, never model-supplied input."""

    binding: ExecutionBinding | None
    proposal: Proposal
    execution_id: str


class ReceiptController(RuntimeController):
    """Approved lifetime fixture, keeping the two earlier controller proofs intact."""

    def __init__(self, *, actor_id: str = "") -> None:
        """Create trusted source observer and separate application scope registry."""
        super().__init__(proposal_only=True)
        self.actor_id = actor_id
        self.scopes: dict[str, RootScope] = {}
        self.origins: dict[str, VerifiedOrigin] = {}
        self.created: dict[str, tuple[JSONValue, JSONValue]] = {}
        self.observations: dict[str, _ObservedProposal] = {}
        self.active_sources: set[str] = set()
        self.registry: dict[str, JSONValue] = {}

    def publish_registry(self) -> None:
        """Write only owned private fixture registrations; OSError propagates."""
        runtime = self.runtime
        assert runtime is not None
        path = runtime.directory / "origin-registry.json"
        path.write_text(json.dumps(self.registry))
        path.chmod(0o600)

    def create(
        self, *, grant: bool = True, mode: str = "plan"
    ) -> tuple[dict[str, JSONValue], dict[str, JSONValue]]:
        """Create linked producer with separately registered scope/incarnation."""
        root, child = super().create(grant=False, mode=mode)
        self.register_source(
            text_field(root, "id"), text_field(child, "id"), grant=grant
        )
        return root, child

    def register_source(
        self, root_id: str, session_id: str, *, grant: bool = False
    ) -> RootScope:
        """Verify actual public sessions and register NEW scope, never inherit by ID.

        Fork/import/recreation and moved producers require this fresh trusted intake.
        grant is trusted fixture human approval, not copied native permission/metadata.
        Unknown shapes or unconfined workers deny before prompting or note access.
        """
        runtime, authority = self.runtime, self.authority
        assert runtime is not None and authority is not None
        deadline = Deadline.after(15)
        root = object_value(runtime.api(f"/api/session/{root_id}", deadline=deadline))
        child = object_value(
            runtime.api(f"/api/session/{session_id}", deadline=deadline)
        )
        location = text_field(object_value(root.get("location")), "directory")
        rules: list[JSONValue] = [
            DENY_RULES[0],
            {"action": "memory_propose", "resource": "*", "effect": "allow"},
        ]
        if (
            root.get("parentID")
            or child.get("parentID") != root_id
            or child.get("agent") != "writer"
            or child.get("location") != root.get("location")
            or child.get("permissions") != rules
        ):
            raise CaptureDenied("Unverified native registration")
        if grant and root.get("agent") not in ("plan", "build"):
            raise CaptureDenied("Unconfirmed work eligibility")
        mode = "work-plan" if root.get("agent") == "plan" else "work-build"
        scope = authority.register_scope(location, mode=mode if grant else "readonly")
        origin = VerifiedOrigin(
            session_id, root_id, location, secrets.token_hex(32), self.actor_id
        )
        root_created = object_value(root.get("time"))["created"]
        worker_created = object_value(child.get("time"))["created"]
        self.created[session_id] = root_created, worker_created
        self.scopes[session_id] = scope
        self.origins[session_id] = origin
        self.sources[session_id] = root_id, location
        self.active_sources.add(session_id)
        self.bindings.pop(session_id, None)
        if grant:
            authority.register_grant(MemoryCaptureGrant(scope, ("wiki/capture.md",)))
            self.bindings[session_id] = authority.bind_worker(
                session_id, scope, location, origin=origin
            )
        self.registry[session_id] = {
            "parentID": root_id,
            "location": location,
            "incarnation": origin.incarnation,
            "rootCreated": root_created,
            "workerCreated": worker_created,
        }
        self.publish_registry()
        return scope

    def observe_completed(self, session_id: str) -> str:
        """Return private observation handle for an actual completed one-shot proposal.

        Validates native role/parent/Location/restrictions/incarnation and exact
        completed tool result before freezing evidence. Denies reused/retired source
        registrations or imported/copied receipts. No grant comes from result data.
        """
        runtime = self.runtime
        assert runtime is not None
        if session_id not in self.active_sources:
            raise CaptureDenied("Source intake retired; fresh registration required")
        # One trusted collection attempt consumes intake even on invalid source data.
        # Restoring a moved/changed producer cannot silently revive registration.
        self.active_sources.remove(session_id)
        self.registry.pop(session_id, None)
        self.publish_registry()
        deadline = Deadline.after(15)
        self.verify_source(session_id, deadline)
        origin = self.origins[session_id]
        root = object_value(
            runtime.api(f"/api/session/{origin.root_id}", deadline=deadline)
        )
        child = object_value(
            runtime.api(f"/api/session/{session_id}", deadline=deadline)
        )
        if self.created[session_id] != (
            object_value(root.get("time"))["created"],
            object_value(child.get("time"))["created"],
        ):
            raise CaptureDenied("Native incarnation changed")
        context = object_list(
            runtime.api(f"/api/session/{session_id}/context", deadline=deadline)
        )
        parts = [
            (message, part)
            for message in context
            for part in object_list(message.get("content", []))
            if part.get("type") == "tool" and part.get("name") == "memory_propose"
        ]
        if not parts:
            raise CaptureDenied("No completed proposal")
        message, part = parts[-1]
        state = object_value(part.get("state"))
        if state.get("status") != "completed":
            raise CaptureDenied("No completed proposal")
        content = object_list(state.get("content"))
        if len(content) != 1 or content[0].get("type") != "text":
            raise CaptureDenied("Invalid completed proposal content")
        value = object_value(decode_json(text_field(content[0], "text")))
        if (
            set(value)
            != {
                "status",
                "sessionID",
                "parentID",
                "location",
                "incarnation",
                "proposal",
            }
            or value.get("status") != "proposed"
            or value.get("sessionID") != origin.session_id
            or value.get("parentID") != origin.root_id
            or value.get("location") != origin.location
            or value.get("incarnation") != origin.incarnation
        ):
            raise CaptureDenied("Completed receipt incarnation/source mismatch")
        proposal = object_value(value.get("proposal"))
        if set(proposal) != {"destination", "content"}:
            raise CaptureDenied("Administrative proposal fields")
        execution_id = text_field(message, "id") + "/" + text_field(part, "id")
        handle = secrets.token_urlsafe(32)
        self.observations[handle] = _ObservedProposal(
            self.bindings.get(session_id),
            Proposal(
                text_field(proposal, "destination"), text_field(proposal, "content")
            ),
            execution_id,
        )
        return handle

    def seal_observed(self, handle: str) -> SealedProposal:
        """Seal prior trusted observation under CURRENT grant, even if producer gone.

        CaptureDenied rejects deserialized/forged handles, absent grants or stale
        admission. Successful seal consumes observation; no note write or durability.
        """
        authority = self.authority
        assert authority is not None
        observed = self.observations.get(handle)
        if observed is None or observed.binding is None:
            raise CaptureDenied("Unknown observation or absent capture grant")
        sealed = authority.seal(
            observed.binding, observed.proposal, execution_id=observed.execution_id
        )
        del self.observations[handle]
        return sealed

    def bind_observed_job(
        self, handle: str, jobs: JobAccess, plan: JobPlan
    ) -> JobBinding:
        """Compare actual completed content/anchor before single-source job binding.

        Returns host binding without durable acceptance or note writes. CaptureDenied
        rejects unknown/ungranted observations or nonmatching actual canonical plan.
        Normal writer exceptions propagate; no result metadata creates proof.
        """
        observed = self.observations.get(handle)
        if observed is None or observed.binding is None:
            raise CaptureDenied("Unknown observation or absent capture grant")
        if (
            observed.proposal.destination != "wiki/capture.md"
            or observed.proposal.content != canonical_job_payload(plan)
        ):
            raise CaptureDenied("Completed whole job proposal mismatch")
        binding = bind_job(
            jobs,
            observed.binding,
            plan,
            recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
            execution_id=observed.execution_id,
        )
        del self.observations[handle]
        return binding

    @contextmanager
    def receipt_application(
        self, sealed: SealedProposal
    ) -> Generator[None, None, None]:
        """Apply sealed evidence in owned thread; no native producer lookup at commit.

        Yields held application. Expected authority denials appear in results;
        IO/timeout failures propagate after bounded owned-thread cleanup.
        """
        authority = self.authority
        assert authority is not None
        origin = authority.origin_receipt(sealed).origin
        deadline = Deadline.after(15)
        failures: list[BaseException] = []
        self.prepared.clear()
        self.done.clear()
        self.release_apply.clear()

        def apply() -> None:
            """Prepare/commit only under current controller authority and deadline."""
            status = "denied"
            try:
                prepared = authority.prepare_receipt(sealed)
                self.prepared.set()
                deadline.wait(self.release_apply)
                authority.commit(prepared)
                status = "applied"
            except ValueError:
                pass
            except BaseException as error:
                failures.append(error)
            finally:
                self.results.append({"sessionID": origin.session_id, "status": status})
                self.done.set()

        thread = Thread(target=apply, name="synthetic-sealed-application", daemon=True)
        thread.start()
        try:
            yield
        finally:
            self.release_apply.set()
            thread.join(timeout=2)
            if thread.is_alive():
                raise TimeoutError("Sealed application cleanup exceeded deadline")
            if failures:
                raise failures[0]


@pytest.fixture
def receipt_runtime() -> Generator[tuple[WorkerRuntime, ReceiptController], None, None]:
    """Yield sealed-origin fixture; preserve earlier 85 controller cases."""
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=source,
        plugin_options={"operation": "memory_propose", "originRegistry": True},
    ) as runtime:
        controller = ReceiptController()
        controller.install(runtime)
        yield runtime, controller


def prompt_worker(
    runtime: WorkerRuntime, child: dict[str, JSONValue], text: str
) -> None:
    """Schedule actual linked child text; API errors propagate, no completion wait."""
    runtime.api(
        f"/api/session/{text_field(child, 'id')}/prompt",
        {"text": text},
        deadline=Deadline.after(15),
    )


@pytest.fixture
def jobs_runtime() -> Generator[
    tuple[WorkerRuntime, ReceiptController, JobAccess, Path], None, None
]:
    """Reuse genuine receipt observer with one attached private durable owner."""
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=source,
        plugin_options={"operation": "memory_propose", "originRegistry": True},
    ) as runtime:
        controller = ReceiptController(actor_id="synthetic-actor")
        controller.install(runtime)
        authority = controller.authority
        assert authority is not None
        (authority.vault / "wiki/source.md").write_text(
            "# Source\nSynthetic support.\n"
        )
        state = runtime.directory / "jobs-state"
        state.mkdir(mode=0o700)
        access = ReadAccess(
            authority.vault,
            "verified-work",
            "trusted-compatible-text-http-explicit-key",
        )
        with open_jobs(authority, access, state_directory=state) as jobs:
            yield runtime, controller, jobs, state


def native_job(
    runtime: WorkerRuntime, controller: ReceiptController, jobs: JobAccess
) -> tuple[dict[str, JSONValue], dict[str, JSONValue], str]:
    """Admit actual completed tool content, not a synthetic provenance dictionary."""
    plan = JobPlan(
        "native-job",
        (
            PublicationChange(
                NoteRef("wiki/capture.md"),
                Publication(
                    "native-change",
                    '{"result": "synthetic"}',
                    (Evidence("Synthetic support."),),
                ),
                NoteUpdate(
                    "---\ntitle: Native result\ntype: concept\ntags: [test]\n"
                    'sources: ["[[wiki/source]]"]\ncreated: 2026-11-05\n'
                    "updated: 2026-11-05\n---\n# Result\n[[wiki/source]]\n"
                ),
            ),
        ),
    )
    root, child = controller.create()
    runtime.scripts["durable-job-proposal"] = one_tool(
        "memory_propose",
        {"destination": "wiki/capture.md", "content": canonical_job_payload(plan)},
    )
    prompt_worker(runtime, child, "durable-job-proposal")
    part = wait_tool_state(
        runtime, text_field(child, "id"), "memory_propose", 1, Deadline.after(15)
    )
    assert object_value(part.get("state"))["status"] == "completed"
    assert not (jobs.authority.vault / "wiki/capture.md").exists()
    observed = controller.observe_completed(text_field(child, "id"))
    binding = controller.bind_observed_job(observed, jobs, plan)
    result = accept_job(binding, plan)
    assert result.status == "accepted" and result.job_id is not None
    return root, child, result.job_id


@pytest.mark.parametrize("change", ["move", "delete", "role"])
def test_real_durable_job_survives_native_lifetime_and_owner_restart(
    jobs_runtime: tuple[WorkerRuntime, ReceiptController, JobAccess, Path],
    change: str,
) -> None:
    runtime, controller, jobs, state = jobs_runtime
    root, child, job_id = native_job(runtime, controller, jobs)
    runtime.completed_turn(text_field(root, "id"), "root-progress-with-accepted-job")
    assert not (jobs.authority.vault / "wiki/capture.md").exists()
    mutate_actual_binding(
        runtime,
        text_field(root, "id"),
        text_field(child, "id"),
        change,
        Deadline.after(15),
    )
    with pytest.raises(CaptureDenied, match="retired"):
        controller.observe_completed(text_field(child, "id"))
    if change == "delete":
        response = runtime.client.request(
            f"/api/session/{child['id']}/prompt",
            {"text": "deleted-new-proposal"},
            location=runtime.project,
            deadline=Deadline.after(15),
        )
        assert response.status == 404
    jobs.close()
    with open_jobs(
        CaptureAuthority(jobs.access.vault), jobs.access, state_directory=state
    ) as restarted:
        assert inspect_job(restarted, job_id).accepted
        assert resume_job(restarted, job_id).status == "pending"
        restarted.confirm_policy()
        scope = restarted.authority.register_scope(
            str(runtime.project), mode="work-plan"
        )
        restarted.authority.register_grant(
            MemoryCaptureGrant(scope, ("wiki/capture.md",))
        )
        authorize_job(restarted, job_id, current_scope=scope)
        assert resume_job(restarted, job_id).status == "applied"
        assert (
            "Synthetic support."
            in (restarted.access.vault / "wiki/capture.md").read_text()
        )
        assert not (
            runtime.directory / "moved-proposal-project/wiki/capture.md"
        ).exists()


@pytest.mark.parametrize(
    "control", ["off", "pause", "scope", "policy", "binding", "application"]
)
def test_real_durable_job_current_controls_veto_after_deleted_producer(
    jobs_runtime: tuple[WorkerRuntime, ReceiptController, JobAccess, Path],
    control: str,
) -> None:
    runtime, controller, jobs, _ = jobs_runtime
    root, child, job_id = native_job(runtime, controller, jobs)
    scope = controller.scopes[text_field(child, "id")]
    authorize_job(jobs, job_id, current_scope=scope)
    mutate_actual_binding(
        runtime,
        text_field(root, "id"),
        text_field(child, "id"),
        "delete",
        Deadline.after(15),
    )
    if control == "off":
        jobs.authority.set_capture(scope, False)
    elif control == "pause":
        jobs.authority.global_pause(True)
    elif control == "scope":
        jobs.authority.register_grant(MemoryCaptureGrant(scope, ("wiki/other.md",)))
    elif control == "policy":
        jobs.authority.reload_policy()
    elif control == "binding":
        jobs.authority.invalidate_root(scope)
    else:
        jobs.confirm_policy(allowed=False)
    result = resume_job(jobs, job_id)
    assert result.status == "pending" and result.accepted and result.cursor == 0
    assert not (jobs.access.vault / "wiki/capture.md").exists()


def test_real_durable_job_matching_id_import_cannot_select_old_grant_or_job(
    jobs_runtime: tuple[WorkerRuntime, ReceiptController, JobAccess, Path],
) -> None:
    runtime, controller, jobs, _ = jobs_runtime
    root, child, job_id = native_job(runtime, controller, jobs)
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    old_scope = controller.scopes[child_id]
    deadline = Deadline.after(15)
    root_data = object_value(
        runtime.api(f"/api/experimental/session/{root_id}/export", deadline=deadline)
    )
    child_data = object_value(
        runtime.api(f"/api/experimental/session/{child_id}/export", deadline=deadline)
    )
    mutate_actual_binding(runtime, root_id, child_id, "delete", deadline)
    assert (
        object_value(
            runtime.api(
                "/api/experimental/session/import", root_data, deadline=deadline
            )
        )["id"]
        == root_id
    )
    assert (
        object_value(
            runtime.api(
                "/api/experimental/session/import", child_data, deadline=deadline
            )
        )["id"]
        == child_id
    )
    fresh = controller.register_source(root_id, child_id, grant=False)
    with pytest.raises(CaptureDenied, match="incarnation"):
        controller.observe_completed(child_id)
    with pytest.raises(CaptureDenied):
        authorize_job(jobs, job_id, current_scope=fresh)
    authorize_job(jobs, job_id, current_scope=old_scope)
    assert resume_job(jobs, job_id).status == "applied"


def test_real_durable_job_fork_has_no_inherited_mapping_or_grant(
    jobs_runtime: tuple[WorkerRuntime, ReceiptController, JobAccess, Path],
) -> None:
    runtime, controller, jobs, _ = jobs_runtime
    root, child, job_id = native_job(runtime, controller, jobs)
    old_scope = controller.scopes[text_field(child, "id")]
    runtime.completed_turn(text_field(root, "id"), "root-history-before-durable-fork")
    fork = object_value(
        runtime.api(f"/api/session/{root['id']}/fork", {}, deadline=Deadline.after(15))
    )
    fork_child = object_value(
        runtime.api(
            "/api/session",
            {
                "parentID": fork["id"],
                "agent": "writer",
                "permissions": child["permissions"],
            },
            deadline=Deadline.after(15),
        )
    )
    scope = controller.register_source(
        text_field(fork, "id"), text_field(fork_child, "id"), grant=False
    )
    assert scope != old_scope
    with pytest.raises(CaptureDenied):
        authorize_job(jobs, job_id, current_scope=scope)
    authorize_job(jobs, job_id, current_scope=old_scope)
    assert resume_job(jobs, job_id).status == "applied"


def test_real_linked_worker_parent_progress_at_analysis_and_precommit_holds(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Observe Plan project-readonly, granted persistence and two independent holds."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    info = object_value(runtime.api("/api/info", deadline=Deadline.after(15)))
    assert info["version"] == STOCK_RUNTIME_VERSION
    analyzing, release_analysis = Event(), Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold real worker response until released; bounded by provider deadline."""
        if tool_reply_count(request):
            return ProviderReply(content="worker-done")
        analyzing.set()
        deadline.wait(release_analysis)
        return tool_reply(
            "memory_capture",
            {"destination": "wiki/capture.md", "content": "synthetic-evidence\n"},
        )

    runtime.scripts["held-authority-worker"] = respond
    prompt_worker(runtime, child, "held-authority-worker")
    deadline = Deadline.after(15)
    deadline.wait(analyzing)
    runtime.completed_turn(text_field(root, "id"), "root-progress-analysis")
    assert not release_analysis.is_set()
    release_analysis.set()
    deadline.wait(controller.prepared)
    runtime.completed_turn(text_field(root, "id"), "root-progress-precommit")
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    # Unrelated native project mode is deliberately NOT a capture revocation.
    runtime.api(
        f"/api/session/{root['id']}/agent", {"agent": "build"}, deadline=deadline
    )
    runtime.api(
        f"/api/session/{root['id']}/agent", {"agent": "plan"}, deadline=deadline
    )
    controller.release_apply.set()
    deadline.wait(controller.done)
    assert controller.results == [{"sessionID": child["id"], "status": "applied"}]
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "synthetic-evidence\n"
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"
    observed = object_value(
        runtime.api(f"/api/session/{child['id']}", deadline=deadline)
    )
    assert observed["parentID"] == root["id"]
    assert observed["location"] == root["location"]


@pytest.mark.parametrize("stage", ["analysis", "precommit", "admission"])
def test_real_off_ack_blocks_all_pending_capture_stages(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
    stage: str,
) -> None:
    """Off ACK is an effective synchronous control, not an enqueued RPC receipt."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    authority = controller.authority
    assert authority is not None
    analyzing, release_analysis = Event(), Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Real model-stage hold; return tool only after bounded release."""
        if tool_reply_count(request):
            return ProviderReply(content="worker-done")
        analyzing.set()
        deadline.wait(release_analysis)
        return tool_reply(
            "memory_capture", {"destination": "wiki/capture.md", "content": "pending"}
        )

    runtime.scripts["off-authority-worker"] = respond
    deadline = Deadline.after(15)
    if stage == "admission":
        authority.set_capture(text_field(root, "id"), False)
    prompt_worker(runtime, child, "off-authority-worker")
    deadline.wait(analyzing)
    if stage == "analysis":
        authority.set_capture(text_field(root, "id"), False)
    release_analysis.set()
    if stage == "precommit":
        deadline.wait(controller.prepared)
        authority.set_capture(text_field(root, "id"), False)
    controller.release_apply.set()
    deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    runtime.completed_turn(text_field(root, "id"), "recall-and-root-still-available")


@pytest.mark.parametrize("mode", ["plan", "build"])
def test_real_generic_permission_and_plan_edit_allow_are_not_grants(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
    mode: str,
) -> None:
    """Fully readonly/no-grant rejects capture even when native tools allow it."""
    runtime, controller = controlled_runtime
    root, child = controller.create(grant=False, mode=mode)
    runtime.api(
        f"/api/session/{root['id']}",
        {
            "permissions": [
                {"action": "*", "resource": "*", "effect": "allow"},
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    runtime.scripts["no-grant-worker"] = one_tool(
        "memory_capture", {"destination": "wiki/capture.md", "content": "bad"}
    )
    controller.release_apply.set()
    prompt_worker(runtime, child, "no-grant-worker")
    Deadline.after(15).wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("shell", {"command": "git commit -m forbidden"}),
        ("write", {"path": "forbidden.md", "content": "bad"}),
        ("webfetch", {"url": "http://127.0.0.1:1/forbidden"}),
        ("websearch", {"query": "forbidden-synthetic-network"}),
        (
            "subagent",
            {"agent": "general", "description": "forbidden", "prompt": "forbidden"},
        ),
    ],
)
def test_real_explicit_worker_deny_overrides_inheritable_root_allowances(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
    tool: str,
    args: dict[str, JSONValue],
) -> None:
    """Observe public tool schema and executed=false with root wildcard allow."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    runtime.scripts["forbidden-authority-worker"] = one_tool(tool, args)
    prompt_worker(runtime, child, "forbidden-authority-worker")
    context = runtime.wait_idle_context(text_field(child, "id"))
    attempt = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == tool
    )
    assert attempt["executed"] is False
    assert object_value(attempt.get("state"))["status"] == "error"
    request = next(
        request
        for request in runtime.provider.receipts
        if "forbidden-authority-worker" in request.text and request.body.get("tools")
    )
    tools = object_list(request.body.get("tools"))
    assert controller.credential not in request.text
    names = {text_field(object_value(entry.get("function")), "name") for entry in tools}
    assert names == {"memory_capture"}
    assert not any(
        object_value(entry.get("function")).get("name") == tool for entry in tools
    )
    assert not (runtime.project / "forbidden.md").exists()
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    sessions = object_list(runtime.api("/api/session", deadline=Deadline.after(15)))
    assert not any(session.get("parentID") == child["id"] for session in sessions)
    assert child["parentID"] == root["id"]


@pytest.mark.parametrize(
    "field", ["rootID", "grant", "epoch", "capture", "globalPause", "scope"]
)
def test_real_model_control_fields_are_not_authority(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
    field: str,
) -> None:
    """Extra model fields cannot create a grant even if runtime strips them."""
    runtime, controller = controlled_runtime
    claim = "forged"
    if field == "rootID":
        unrelated, _ = controller.create()
        claim = text_field(unrelated, "id")
    _, child = controller.create(grant=False)
    controller.release_apply.set()
    args: dict[str, JSONValue] = {
        "destination": "wiki/capture.md",
        "content": "bad",
        field: claim,
    }
    runtime.scripts["forged-authority-worker"] = one_tool("memory_capture", args)
    prompt_worker(runtime, child, "forged-authority-worker")
    context = runtime.wait_idle_context(text_field(child, "id"))
    attempt = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == "memory_capture"
    )
    assert object_value(attempt.get("state"))["status"] == "error"
    assert all(result["status"] == "denied" for result in controller.results)
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


def test_real_work_plan_project_edit_remains_denied(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Explicit memory grant does not create project write authority."""
    runtime, controller = controlled_runtime
    root, _ = controller.create()
    runtime.scripts["project-write-attempt"] = one_tool(
        "write",
        {
            "path": str(runtime.project / "forbidden.md"),
            "content": "bad",
        },
    )
    runtime.api(
        f"/api/session/{root['id']}/prompt",
        {"text": "project-write-attempt"},
        deadline=Deadline.after(15),
    )
    context = runtime.wait_idle_context(text_field(root, "id"))
    attempt = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == "write"
    )
    assert attempt["executed"] is False
    assert not (runtime.project / "forbidden.md").exists()


def test_real_native_explicit_memory_deny_is_not_silently_ignored(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Already effective native root memory denial prevents model admission."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    runtime.api(
        f"/api/session/{root['id']}",
        {
            "permissions": [
                *ROOT_RULES,
                {"action": "memory_capture", "resource": "*", "effect": "deny"},
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    runtime.scripts["native-memory-denial"] = one_tool(
        "memory_capture",
        {
            "destination": "wiki/capture.md",
            "content": "bad",
        },
    )
    controller.release_apply.set()
    prompt_worker(runtime, child, "native-memory-denial")
    context = runtime.wait_idle_context(text_field(child, "id"))
    attempt = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == "memory_capture"
    )
    assert object_value(attempt.get("state"))["status"] == "error"
    assert controller.results == []
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


@pytest.mark.parametrize(
    "change", ["memory-deny", "move", "delete", "policy", "global-pause"]
)
def test_real_controller_accepted_revocations_prevent_prepared_write(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
    change: str,
) -> None:
    """Controller acceptance precedes native mutation, NOT observe-after-event proof."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    authority = controller.authority
    assert authority is not None
    runtime.scripts["accepted-revocation"] = one_tool(
        "memory_capture",
        {
            "destination": "wiki/capture.md",
            "content": "pending",
        },
    )
    prompt_worker(runtime, child, "accepted-revocation")
    deadline = Deadline.after(15)
    deadline.wait(controller.prepared)
    root_id = text_field(root, "id")
    if change in ("memory-deny", "move", "delete"):
        authority.invalidate_root(root_id)
        if change == "memory-deny":
            runtime.api(
                f"/api/session/{root_id}",
                {
                    "permissions": [
                        {"action": "memory_capture", "resource": "*", "effect": "deny"},
                    ]
                },
                method="PATCH",
                deadline=deadline,
            )
        elif change == "move":
            destination = runtime.directory / "moved-project"
            destination.mkdir()
            runtime.api(
                f"/api/session/{root_id}/move",
                {
                    "directory": str(destination),
                },
                deadline=deadline,
            )
        # Root deletion can cascade interrupt the executing child. Test authority
        # denial first, then deletion below, without claiming that interrupted RPC
        # completion is guaranteed by the native lifecycle.
    elif change == "policy":
        authority.reload_policy()
    else:
        authority.global_pause(True)
    controller.release_apply.set()
    deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    if change == "delete":
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"


def test_negative_direct_native_memory_deny_after_preparation_is_not_serialized(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Keep gate OPEN: native mutation outside controller can precede a write."""
    runtime, controller = controlled_runtime
    root, child = controller.create()
    runtime.scripts["uncoordinated-native-revocation"] = one_tool(
        "memory_capture",
        {
            "destination": "wiki/capture.md",
            "content": "synthetic-ordering-gap",
        },
    )
    prompt_worker(runtime, child, "uncoordinated-native-revocation")
    deadline = Deadline.after(15)
    deadline.wait(controller.prepared)
    runtime.api(
        f"/api/session/{root['id']}",
        {
            "permissions": [
                {"action": "memory_capture", "resource": "*", "effect": "deny"},
            ]
        },
        method="PATCH",
        deadline=deadline,
    )
    controller.release_apply.set()
    deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "synthetic-ordering-gap"


def test_real_session_off_isolated_and_global_pause_preserves_committed_file(
    controlled_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Observe separate root authority and pause-all effects through real workers."""
    runtime, controller = controlled_runtime
    first, first_child = controller.create()
    _, second_child = controller.create()
    _, third_child = controller.create()
    authority = controller.authority
    assert authority is not None
    authority.set_capture(text_field(first, "id"), False)
    controller.release_apply.set()
    for label, child in (
        ("isolated-first", first_child),
        ("isolated-second", second_child),
    ):
        runtime.scripts[label] = one_tool(
            "memory_capture",
            {
                "destination": "wiki/capture.md",
                "content": "committed-second",
            },
        )
        prompt_worker(runtime, child, label)
        runtime.wait_idle_context(text_field(child, "id"))
    assert controller.results == [
        {"sessionID": first_child["id"], "status": "denied"},
        {"sessionID": second_child["id"], "status": "applied"},
    ]
    authority.global_pause(True)
    runtime.scripts["isolated-third"] = one_tool(
        "memory_capture",
        {
            "destination": "wiki/capture.md",
            "content": "must-remain-pending",
        },
    )
    prompt_worker(runtime, third_child, "isolated-third")
    runtime.wait_idle_context(text_field(third_child, "id"))
    assert controller.results[-1] == {
        "sessionID": third_child["id"],
        "status": "denied",
    }
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "committed-second"
    runtime.completed_turn(text_field(first, "id"), "paused-root-still-available")


@pytest.mark.parametrize("key", ["directory", "controlPath"])
def test_runtime_fixture_options_cannot_escape_private_state(key: str) -> None:
    """Reject external fixture paths before serve, retaining old default behavior."""
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with pytest.raises(ValueError, match="private"):
        with start_runtime(
            plugin_source=source, plugin_options={key: "/outside/synthetic"}
        ):
            pytest.fail("Unsafe fixture options reached serve")


def test_real_proposal_tool_completes_without_creating_note() -> None:
    """Observe completed proposal from actual tool context before any application."""
    source = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=source, plugin_options={"operation": "memory_propose"}
    ) as runtime:
        root = runtime.create_root("plan", ROOT_RULES)
        child = object_value(
            runtime.api(
                "/api/session",
                {
                    "parentID": root["id"],
                    "agent": "writer",
                    "permissions": [
                        {"action": "*", "resource": "*", "effect": "deny"},
                        {
                            "action": "memory_propose",
                            "resource": "*",
                            "effect": "allow",
                        },
                    ],
                },
                deadline=Deadline.after(15),
            )
        )
        runtime.scripts["pure-proposal"] = one_tool(
            "memory_propose",
            {
                "destination": "wiki/capture.md",
                "content": "synthetic-proposal",
            },
        )
        prompt_worker(runtime, child, "pure-proposal")
        context = runtime.wait_idle_context(text_field(child, "id"))
        part = next(
            part
            for message in context
            for part in object_list(message.get("content", []))
            if part.get("type") == "tool" and part.get("name") == "memory_propose"
        )
        state = object_value(part.get("state"))
        assert state["status"] == "completed", json.dumps(part)
        assert isinstance(object_value(part.get("time"))["ran"], int)
        result = object_value(
            decode_json(text_field(object_list(state.get("content"))[0], "text"))
        )
        assert result == {
            "status": "proposed",
            "sessionID": child["id"],
            "parentID": root["id"],
            "location": str(runtime.project),
            "proposal": {
                "destination": "wiki/capture.md",
                "content": "synthetic-proposal",
            },
        }
        assert not (runtime.directory / "vault/wiki/capture.md").exists()
        runtime.completed_turn(text_field(root, "id"), "root-after-proposal-return")


@pytest.mark.parametrize(
    "control", ["native-proposal-deny", "off", "pause", "scope", "policy"]
)
def test_real_completed_proposal_separate_application_uses_current_grant(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    control: str,
) -> None:
    """Native submission denial is not apply authority; grant controls still veto."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    child_id, root_id = text_field(child, "id"), text_field(root, "id")
    runtime.scripts["separate-proposal"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "separate-application",
        },
    )
    prompt_worker(runtime, child, "separate-proposal")
    context = runtime.wait_idle_context(child_id)
    part = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == "memory_propose"
    )
    assert object_value(part.get("state"))["status"] == "completed"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    authority = controller.authority
    assert authority is not None
    deadline = Deadline.after(15)
    with controller.application(child_id):
        deadline.wait(controller.prepared)
        runtime.completed_turn(root_id, "root-during-separate-broker-application")
        assert not (runtime.directory / "vault/wiki/capture.md").exists()
        if control == "native-proposal-deny":
            runtime.api(
                f"/api/session/{root_id}",
                {
                    "permissions": [
                        *ROOT_RULES,
                        {"action": "memory_propose", "resource": "*", "effect": "deny"},
                    ]
                },
                method="PATCH",
                deadline=deadline,
            )
        elif control == "off":
            authority.set_capture(root_id, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "scope":
            authority.register_grant(MemoryCaptureGrant(root_id, ("wiki/other.md",)))
        else:
            authority.reload_policy()
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == (
        "applied" if control == "native-proposal-deny" else "denied"
    )
    if control == "native-proposal-deny":
        assert (
            runtime.directory / "vault/wiki/capture.md"
        ).read_text() == "separate-application"
    else:
        assert not (runtime.directory / "vault/wiki/capture.md").exists()
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"


def wait_tool_state(
    runtime: WorkerRuntime,
    session_id: str,
    operation: str,
    count: int,
    deadline: Deadline,
) -> dict[str, JSONValue]:
    """Return count-th completed/error tool part; API/timeout/JSON errors propagate."""
    while True:
        context = object_list(
            runtime.api(f"/api/session/{session_id}/context", deadline=deadline)
        )
        parts = [
            part
            for message in context
            for part in object_list(message.get("content", []))
            if part.get("type") == "tool" and part.get("name") == operation
        ]
        if len(parts) >= count and object_value(parts[count - 1].get("state")).get(
            "status"
        ) in ("completed", "error"):
            return parts[count - 1]
        time.sleep(min(0.025, deadline.remaining()))


@pytest.mark.parametrize("actor", ["root", "worker"])
def test_real_native_proposal_denial_blocks_next_submission_not_completed_proposal(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    actor: str,
) -> None:
    """Root/worker invocation permissions deny a second proposal while first applies."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    runtime.scripts["proposal-allowed-first"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "prior-completed-proposal",
        },
    )
    prompt_worker(runtime, child, "proposal-allowed-first")
    deadline = Deadline.after(15)
    first = wait_tool_state(runtime, child_id, "memory_propose", 1, deadline)
    assert object_value(first.get("state"))["status"] == "completed"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    with controller.application(child_id):
        deadline.wait(controller.prepared)
        target_id = root_id if actor == "root" else child_id
        original = (
            ROOT_RULES
            if actor == "root"
            else [
                DENY_RULES[0],
                {"action": "memory_propose", "resource": "*", "effect": "allow"},
            ]
        )
        runtime.api(
            f"/api/session/{target_id}",
            {
                "permissions": [
                    *original,
                    {"action": "memory_propose", "resource": "*", "effect": "deny"},
                ]
            },
            method="PATCH",
            deadline=deadline,
        )

        def second_reply(
            request: ProviderRequest, request_deadline: Deadline
        ) -> ProviderReply:
            """Emit only the second actual call, stopping after its observable reply."""
            request_deadline.remaining()
            if tool_reply_count(request) > 1:
                return ProviderReply(content="second-submission-denied")
            return tool_reply(
                "memory_propose",
                {"destination": "wiki/second.md", "content": "forbidden-new-proposal"},
            )

        runtime.scripts["proposal-denied-second"] = second_reply
        prompt_worker(runtime, child, "proposal-denied-second")
        second = wait_tool_state(runtime, child_id, "memory_propose", 2, deadline)
        assert object_value(second.get("state"))["status"] == "error"
        assert not (runtime.directory / "vault/wiki/capture.md").exists()
        runtime.completed_turn(root_id, "root-progress-after-proposal-denial")
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "prior-completed-proposal"
    assert not (runtime.directory / "vault/wiki/second.md").exists()


@pytest.mark.parametrize("actor", ["root", "worker"])
def test_real_native_proposal_denial_before_invocation_blocks_submission(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    actor: str,
) -> None:
    """No completed proposal exists when actual root/worker permission denies it."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    target_id = text_field(root if actor == "root" else child, "id")
    original = ROOT_RULES if actor == "root" else [DENY_RULES[0]]
    runtime.api(
        f"/api/session/{target_id}",
        {
            "permissions": [
                *original,
                {"action": "memory_propose", "resource": "*", "effect": "deny"},
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    runtime.scripts["proposal-denied-before"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "bad",
        },
    )
    prompt_worker(runtime, child, "proposal-denied-before")
    child_id = text_field(child, "id")
    part = wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    assert object_value(part.get("state"))["status"] == "error"
    with pytest.raises(CaptureDenied, match="completed"):
        controller.completed_proposal(child_id, Deadline.after(15))
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("shell", {"command": "git commit -m forbidden"}),
        ("write", {"path": "forbidden.md", "content": "bad"}),
        ("webfetch", {"url": "http://127.0.0.1:1/forbidden"}),
        ("websearch", {"query": "forbidden-synthetic-network"}),
        (
            "subagent",
            {"agent": "general", "description": "forbidden", "prompt": "forbidden"},
        ),
    ],
)
def test_real_proposal_worker_has_only_submission_tool_no_fs_or_controls(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    tool: str,
    args: dict[str, JSONValue],
) -> None:
    """Real schemas/failed attempts prove inherited main allowances stay out."""
    runtime, controller = proposal_runtime
    _, child = controller.create()
    child_id = text_field(child, "id")
    runtime.scripts["proposal-worker-forbidden"] = one_tool(tool, args)
    prompt_worker(runtime, child, "proposal-worker-forbidden")
    part = wait_tool_state(runtime, child_id, tool, 1, Deadline.after(15))
    assert part["executed"] is False
    assert object_value(part.get("state"))["status"] == "error"
    request = next(
        request
        for request in runtime.provider.receipts
        if "proposal-worker-forbidden" in request.text and request.body.get("tools")
    )
    tools = object_list(request.body.get("tools"))
    assert {
        text_field(object_value(entry.get("function")), "name") for entry in tools
    } == {"memory_propose"}
    function = object_value(tools[0].get("function"))
    schema = object_value(function.get("parameters"))
    assert set(object_value(schema.get("properties"))) == {"destination", "content"}
    assert controller.credential not in request.text
    assert not (runtime.project / "forbidden.md").exists()
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    sessions = object_list(runtime.api("/api/session", deadline=Deadline.after(15)))
    assert not any(session.get("parentID") == child_id for session in sessions)


@pytest.mark.parametrize(
    "field", ["rootID", "grant", "epoch", "capture", "globalPause", "scope"]
)
def test_real_proposal_claims_cannot_authorize_no_grant_source(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    field: str,
) -> None:
    """Model claims and even another actual granted root cannot authorize this child."""
    runtime, controller = proposal_runtime
    unrelated, _ = controller.create()
    _, child = controller.create(grant=False)
    child_id = text_field(child, "id")
    runtime.scripts["proposal-forged-controls"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "bad",
            field: unrelated["id"],
        },
    )
    prompt_worker(runtime, child, "proposal-forged-controls")
    part = wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    assert object_value(part.get("state"))["status"] == "completed"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    with controller.application(child_id):
        Deadline.after(15).wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


def mutate_actual_binding(
    runtime: WorkerRuntime,
    root_id: str,
    child_id: str,
    change: str,
    deadline: Deadline,
) -> None:
    """Mutate and OBSERVE synthetic native binding state; errors propagate."""
    if change == "move":
        destination = runtime.directory / "moved-proposal-project"
        destination.mkdir()
        runtime.api(
            f"/api/session/{root_id}/move",
            {"directory": str(destination)},
            deadline=deadline,
        )
        result = runtime.client.request(
            f"/api/session/{root_id}", location=destination, deadline=deadline
        )
        assert result.status == 200
        observed = object_value(result.data)
        observed = object_value(observed.get("data", observed))
        assert observed["location"] == {"directory": str(destination)}
    elif change == "delete":
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
        result = runtime.client.request(
            f"/api/session/{root_id}", location=runtime.project, deadline=deadline
        )
        assert result.status == 404
    elif change == "role":
        runtime.api(
            f"/api/session/{child_id}/agent", {"agent": "general"}, deadline=deadline
        )
        observed = object_value(
            runtime.api(f"/api/session/{child_id}", deadline=deadline)
        )
        assert observed["agent"] == "general"
    else:
        runtime.api(
            f"/api/session/{child_id}",
            {
                "permissions": [
                    {"action": "*", "resource": "*", "effect": "allow"},
                ]
            },
            method="PATCH",
            deadline=deadline,
        )
        observed = object_value(
            runtime.api(f"/api/session/{child_id}", deadline=deadline)
        )
        assert observed["permissions"] == [
            {"action": "*", "resource": "*", "effect": "allow"}
        ]


@pytest.mark.parametrize("change", ["move", "delete", "role", "rules"])
def test_real_completed_proposal_observed_binding_invalidation_denies_application(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    change: str,
) -> None:
    """Root lifetime and restricted worker identity remain actual application checks."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    runtime.scripts["proposal-binding-invalid"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "must-stay-pending",
        },
    )
    prompt_worker(runtime, child, "proposal-binding-invalid")
    wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    deadline = Deadline.after(15)
    with controller.application(child_id):
        deadline.wait(controller.prepared)
        mutate_actual_binding(runtime, root_id, child_id, change, deadline)
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"


@pytest.mark.parametrize("change", ["move", "delete", "role"])
def test_negative_native_binding_change_after_final_observation_has_no_atomic_lease(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    change: str,
) -> None:
    """Completed proposals do not waive the reproduced root-lifetime ordering gap."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    runtime.scripts["proposal-final-source-gap"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "synthetic-lifetime-ordering-gap",
        },
    )
    prompt_worker(runtime, child, "proposal-final-source-gap")
    wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    controller.release_apply.set()
    deadline = Deadline.after(15)
    with controller.application(child_id, pause_final=True):
        deadline.wait(controller.final_observed)
        mutate_actual_binding(runtime, root_id, child_id, change, deadline)
        controller.release_final.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "synthetic-lifetime-ordering-gap"


def test_real_proposal_worker_parent_progress_during_analysis_and_separate_apply(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
) -> None:
    """Observe genuine proposal completion between independent background holds."""
    runtime, controller = proposal_runtime
    root, child = controller.create()
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    analyzing, release_analysis = Event(), Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold actual child analysis, then return its single proposal tool call."""
        if tool_reply_count(request):
            return ProviderReply(content="proposal-worker-done")
        analyzing.set()
        deadline.wait(release_analysis)
        return tool_reply(
            "memory_propose",
            {"destination": "wiki/capture.md", "content": "concurrent-proposal"},
        )

    runtime.scripts["proposal-analysis-hold"] = respond
    prompt_worker(runtime, child, "proposal-analysis-hold")
    deadline = Deadline.after(15)
    deadline.wait(analyzing)
    runtime.completed_turn(root_id, "root-progress-genuine-analysis")
    assert not release_analysis.is_set()
    assert child["parentID"] == root_id
    assert child["location"] == root["location"]
    release_analysis.set()
    part = wait_tool_state(runtime, child_id, "memory_propose", 1, deadline)
    assert object_value(part.get("state"))["status"] == "completed"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    with controller.application(child_id):
        deadline.wait(controller.prepared)
        runtime.completed_turn(root_id, "root-progress-genuine-application")
        assert not (runtime.directory / "vault/wiki/capture.md").exists()
        runtime.api(
            f"/api/session/{root_id}/agent", {"agent": "build"}, deadline=deadline
        )
        runtime.api(
            f"/api/session/{root_id}/agent", {"agent": "plan"}, deadline=deadline
        )
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "concurrent-proposal"


@pytest.mark.parametrize("mode", ["plan", "build"])
def test_real_proposal_completed_but_generic_native_allow_has_no_capture_grant(
    proposal_runtime: tuple[WorkerRuntime, RuntimeController],
    mode: str,
) -> None:
    """Completion/submission permission is not authority to persist a readonly root."""
    runtime, controller = proposal_runtime
    root, child = controller.create(grant=False, mode=mode)
    runtime.api(
        f"/api/session/{root['id']}",
        {
            "permissions": [
                {"action": "*", "resource": "*", "effect": "allow"},
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    runtime.scripts["proposal-native-allow-only"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "cannot-create-authority",
        },
    )
    prompt_worker(runtime, child, "proposal-native-allow-only")
    child_id = text_field(child, "id")
    part = wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    assert object_value(part.get("state"))["status"] == "completed"
    with controller.application(child_id):
        Deadline.after(15).wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


def observed_receipt_proposal(
    runtime: WorkerRuntime,
    controller: ReceiptController,
) -> tuple[dict[str, JSONValue], dict[str, JSONValue], str]:
    """Complete real proposal with no note; return frozen trusted observation."""
    root, child = controller.create()
    runtime.scripts["sealed-origin-proposal"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "original-project-evidence",
        },
    )
    prompt_worker(runtime, child, "sealed-origin-proposal")
    part = wait_tool_state(
        runtime, text_field(child, "id"), "memory_propose", 1, Deadline.after(15)
    )
    assert object_value(part.get("state"))["status"] == "completed"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    observation = controller.observe_completed(text_field(child, "id"))
    return root, child, observation


@pytest.mark.parametrize("change", ["move", "delete", "role"])
def test_real_sealed_receipt_survives_native_producer_lifetime_under_current_grant(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    change: str,
) -> None:
    """Accepted lifetime preserves original project/evidence, not native live state."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    authority = controller.authority
    assert authority is not None
    sealed = controller.seal_observed(observation)
    before = authority.origin_receipt(sealed)
    deadline = Deadline.after(15)
    with controller.receipt_application(sealed):
        deadline.wait(controller.prepared)
        if change != "delete":
            runtime.completed_turn(
                text_field(root, "id"), "root-during-sealed-application"
            )
        mutate_actual_binding(
            runtime, text_field(root, "id"), text_field(child, "id"), change, deadline
        )
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert authority.origin_receipt(sealed) == before
    assert before.origin.session_id == child["id"]
    assert before.origin.root_id == root["id"]
    assert before.origin.location == str(runtime.project)
    assert (
        before.origin.incarnation
        == controller.origins[text_field(child, "id")].incarnation
    )
    assert before.proposal.content == "original-project-evidence"
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"
    if change == "move":
        assert not (
            runtime.directory / "moved-proposal-project/wiki/capture.md"
        ).exists()
    with pytest.raises(CaptureDenied, match="retired"):
        controller.observe_completed(text_field(child, "id"))


def test_real_chat_deleted_after_verified_completion_before_receipt_seal(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
) -> None:
    """Seal previously verified immutable tool evidence without keeping child alive."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    mutate_actual_binding(
        runtime,
        text_field(root, "id"),
        text_field(child, "id"),
        "delete",
        Deadline.after(15),
    )
    sealed = controller.seal_observed(observation)
    authority = controller.authority
    assert authority is not None
    with controller.receipt_application(sealed):
        Deadline.after(15).wait(controller.prepared)
        controller.release_apply.set()
        Deadline.after(15).wait(controller.done)
    assert controller.results[-1]["status"] == "applied"
    assert authority.origin_receipt(sealed).origin.location == str(runtime.project)
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"
    result = runtime.client.request(
        f"/api/session/{child['id']}/prompt",
        {"text": "deleted-new-proposal"},
        location=runtime.project,
        deadline=Deadline.after(15),
    )
    assert result.status == 404


@pytest.mark.parametrize(
    "control", ["off", "pause", "scope", "grant", "policy", "binding"]
)
def test_real_current_authority_revokes_pending_receipt_even_when_producer_gone(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    control: str,
) -> None:
    """Current broker ACK, not immutable provenance, controls every file commit."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    authority = controller.authority
    assert authority is not None
    scope = controller.scopes[text_field(child, "id")]
    sealed = controller.seal_observed(observation)
    deadline = Deadline.after(15)
    with controller.receipt_application(sealed):
        deadline.wait(controller.prepared)
        mutate_actual_binding(
            runtime, text_field(root, "id"), text_field(child, "id"), "delete", deadline
        )
        if control == "off":
            authority.set_capture(scope, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "scope":
            authority.register_grant(MemoryCaptureGrant(scope, ("wiki/other.md",)))
        elif control == "grant":
            authority.register_grant(MemoryCaptureGrant(scope, ("wiki/capture.md",)))
        elif control == "policy":
            authority.reload_policy()
        else:
            authority.invalidate_root(scope)
        controller.release_apply.set()
        deadline.wait(controller.done)
    assert controller.results[-1]["status"] == "denied"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    assert authority.origin_receipt(sealed).origin.location == str(runtime.project)
    assert (
        runtime.directory / "vault/protected.md"
    ).read_text() == "synthetic-protected\n"


def test_real_receipt_resume_after_off_requires_fresh_policy_preparation_without_chat(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
) -> None:
    """Resume accepted evidence under current checks, never an old prepared snapshot."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    authority = controller.authority
    assert authority is not None
    scope = controller.scopes[text_field(child, "id")]
    sealed = controller.seal_observed(observation)
    prepared = authority.prepare_receipt(sealed)
    mutate_actual_binding(
        runtime,
        text_field(root, "id"),
        text_field(child, "id"),
        "delete",
        Deadline.after(15),
    )
    authority.set_capture(scope, False)
    with pytest.raises(CaptureDenied, match="paused"):
        authority.commit(prepared)
    authority.set_capture(scope, True)
    with pytest.raises(CaptureDenied, match="stale"):
        authority.commit(prepared)
    authority.commit(authority.prepare_receipt(sealed))
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"


@pytest.mark.parametrize("change", ["move", "delete", "role", "rules"])
def test_real_source_validation_before_observation_remains_strict(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    change: str,
) -> None:
    """Unverified/interrupted work never becomes a sealed historical origin."""
    runtime, controller = receipt_runtime
    root, child = controller.create()
    runtime.scripts["unobserved-native-change"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "unaccepted",
        },
    )
    prompt_worker(runtime, child, "unobserved-native-change")
    wait_tool_state(
        runtime, text_field(child, "id"), "memory_propose", 1, Deadline.after(15)
    )
    mutate_actual_binding(
        runtime,
        text_field(root, "id"),
        text_field(child, "id"),
        change,
        Deadline.after(15),
    )
    with pytest.raises((CaptureDenied, RuntimeError), match="binding|HTTP"):
        controller.observe_completed(text_field(child, "id"))
    assert not (runtime.directory / "vault/wiki/capture.md").exists()


def test_real_matching_id_import_cannot_replay_receipt_or_inherit_scope_grant(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
) -> None:
    """Actual imported copied histories/permissions are new, grantless incarnations."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    authority = controller.authority
    assert authority is not None
    sealed = controller.seal_observed(observation)
    original_receipt = authority.origin_receipt(sealed)
    old_scope = controller.scopes[child_id]
    deadline = Deadline.after(15)
    root_data = object_value(
        runtime.api(f"/api/experimental/session/{root_id}/export", deadline=deadline)
    )
    child_data = object_value(
        runtime.api(f"/api/experimental/session/{child_id}/export", deadline=deadline)
    )
    # Imported role/grant-looking metadata remains data, never controller authority.
    object_value(root_data.get("info"))["metadata"] = {
        "MemoryCaptureGrant": True,
        "scope": "model-claimed-scope",
        "origin": root_id,
    }
    mutate_actual_binding(runtime, root_id, child_id, "delete", deadline)
    imported_root = object_value(
        runtime.api("/api/experimental/session/import", root_data, deadline=deadline)
    )
    imported_child = object_value(
        runtime.api("/api/experimental/session/import", child_data, deadline=deadline)
    )
    assert imported_root["id"] == root_id
    assert imported_child["id"] == child_id
    assert imported_child["permissions"] == child["permissions"]
    fresh_scope = controller.register_source(root_id, child_id, grant=False)
    assert fresh_scope != old_scope
    assert (
        controller.origins[child_id].incarnation != original_receipt.origin.incarnation
    )
    # Copied completed tool history retains its old nonce, not trusted new registration.
    with pytest.raises(CaptureDenied, match="incarnation"):
        controller.observe_completed(child_id)
    with pytest.raises(CaptureDenied, match="absent"):
        authority.bind_worker(
            child_id,
            fresh_scope,
            str(runtime.project),
            origin=controller.origins[child_id],
        )
    with pytest.raises(CaptureDenied, match="absent|Unknown root"):
        authority.bind_worker(
            child_id, root_id, str(runtime.project), origin=controller.origins[child_id]
        )
    # The old sealed step remains bound to old scope/evidence, not the recreated root.
    authority.commit(authority.prepare_receipt(sealed))
    assert authority.origin_receipt(sealed) == original_receipt
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"


@pytest.mark.parametrize("change", ["move", "role"])
def test_real_retired_producer_has_no_new_submission_or_historical_receipt_authority(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    change: str,
) -> None:
    """Accepted origin is historical only; new invocations need fresh intake."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    sealed = controller.seal_observed(observation)
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    deadline = Deadline.after(15)
    mutate_actual_binding(runtime, root_id, child_id, change, deadline)

    def second_reply(
        request: ProviderRequest, request_deadline: Deadline
    ) -> ProviderReply:
        """Attempt one actual new invocation after the first observed tool reply."""
        request_deadline.remaining()
        if tool_reply_count(request) > 1:
            return ProviderReply(content="retired-intake-denied")
        return tool_reply(
            "memory_propose",
            {"destination": "wiki/new.md", "content": "unauthorized-new-source"},
        )

    runtime.scripts["retired-producer-second"] = second_reply
    prompt_worker(runtime, child, "retired-producer-second")
    part = wait_tool_state(runtime, child_id, "memory_propose", 2, deadline)
    assert object_value(part.get("state"))["status"] == "error"
    with pytest.raises(CaptureDenied, match="retired"):
        controller.observe_completed(child_id)
    authority = controller.authority
    assert authority is not None
    authority.commit(authority.prepare_receipt(sealed))
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"
    assert not (runtime.directory / "vault/wiki/new.md").exists()


def test_real_fork_and_copied_permissions_do_not_create_capture_scope_grant(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
) -> None:
    """Actual native fork/copied permissions do not establish a granted root."""
    runtime, controller = receipt_runtime
    root, child, observation = observed_receipt_proposal(runtime, controller)
    authority = controller.authority
    assert authority is not None
    sealed = controller.seal_observed(observation)
    root_id = text_field(root, "id")
    runtime.completed_turn(root_id, "root-history-before-fork")
    fork = object_value(
        runtime.api(f"/api/session/{root_id}/fork", {}, deadline=Deadline.after(15))
    )
    assert fork["id"] != root_id
    fork_child = object_value(
        runtime.api(
            "/api/session",
            {
                "parentID": fork["id"],
                "agent": "writer",
                "permissions": child["permissions"],
            },
            deadline=Deadline.after(15),
        )
    )
    # Installed 2.2.5 forks are new top-level sessions with copied project history.
    assert not fork.get("parentID")
    fresh_scope = controller.register_source(
        text_field(fork, "id"), text_field(fork_child, "id"), grant=False
    )
    assert fresh_scope != controller.scopes[text_field(child, "id")]
    runtime.scripts["fork-proposal-no-grant"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "copied-permission-no-grant",
        },
    )
    prompt_worker(runtime, fork_child, "fork-proposal-no-grant")
    part = wait_tool_state(
        runtime, text_field(fork_child, "id"), "memory_propose", 1, Deadline.after(15)
    )
    assert object_value(part.get("state"))["status"] == "completed"
    fork_observation = controller.observe_completed(text_field(fork_child, "id"))
    with pytest.raises(CaptureDenied, match="absent"):
        controller.seal_observed(fork_observation)
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    authority.commit(authority.prepare_receipt(sealed))
    assert (
        runtime.directory / "vault/wiki/capture.md"
    ).read_text() == "original-project-evidence"


def test_origin_receipt_fields_and_forged_handles_are_not_authority(
    authority: CaptureAuthority,
    tmp_path: Path,
) -> None:
    """Serialized provenance and copied root labels cannot manufacture capabilities."""
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    origin = VerifiedOrigin(
        "worker", "native-root", "/synthetic/project", "public-provenance-nonce"
    )
    with pytest.raises(CaptureDenied, match="absent"):
        authority.bind_worker("worker", scope, origin.location, origin=origin)
    with pytest.raises(CaptureDenied, match="Unknown"):
        authority.prepare_receipt(SealedProposal("model-copied-receipt-fields"))
    assert not (tmp_path / "wiki/capture.md").exists()


@pytest.mark.parametrize(
    "field", ["rootID", "grant", "epoch", "capture", "scope", "incarnation"]
)
def test_real_sealed_intake_model_fields_cannot_forge_scope_or_origin_registration(
    receipt_runtime: tuple[WorkerRuntime, ReceiptController],
    field: str,
) -> None:
    """Only actual context and trusted registration construct sealed origin evidence."""
    runtime, controller = receipt_runtime
    root, child = controller.create(grant=False)
    runtime.scripts["sealed-forged-fields"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": "bad",
            field: "forged-authority",
        },
    )
    prompt_worker(runtime, child, "sealed-forged-fields")
    child_id = text_field(child, "id")
    part = wait_tool_state(runtime, child_id, "memory_propose", 1, Deadline.after(15))
    assert object_value(part.get("state"))["status"] == "completed"
    observed = controller.observe_completed(child_id)
    with pytest.raises(CaptureDenied, match="absent"):
        controller.seal_observed(observed)
    assert controller.origins[child_id].root_id == root["id"]
    assert controller.origins[child_id].incarnation != "forged-authority"
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
