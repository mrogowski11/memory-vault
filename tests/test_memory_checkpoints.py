"""Public durable input seam, separate from accepted application jobs."""

import json
import multiprocessing
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_memory_jobs import TARGET, setup

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    RootScope,
)
from work_memory_runtime.memory.checkpoints import open_checkpoints
from work_memory_runtime.memory.jobs import OwnerUnavailable, open_jobs
from work_memory_runtime.native_capture import (
    DeltaCursor,
    NativeMessage,
    NativeOrigin,
    NativeSpan,
    RootDelta,
)
from work_memory_runtime.native_history import Coverage

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)


def span_for(scope: RootScope) -> NativeSpan:
    """Synthetic trusted-host span for storage consistency, not native origin proof."""
    origin = NativeOrigin(
        "root",
        "/synthetic/project",
        NOW,
        "lifecycle",
        "nonce",
        "actor",
        "observed-birth",
    )
    return NativeSpan(
        origin,
        scope,
        "msg-1",
        ("msg-1", "idle-1", "compact-1"),
        ("1" * 64, "2" * 64, "3" * 64),
        "idle-1",
        "compact-1",
        (NativeMessage("msg-1", "user", NOW, '{"text":"Original evidence"}'),),
        "a" * 64,
    )


def rewrite_input(path: Path, data: object) -> None:
    """Rewrite same inode with valid checksum; no authority fields are manufactured."""
    from hashlib import sha256

    wrapper = {
        "data": data,
        "sha256": sha256(
            json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest(),
    }
    path.write_text(json.dumps(wrapper))


@pytest.mark.parametrize("mutation", ["remove", "evidence", "boundary"])
def test_durable_span_issuer_rejects_same_inode_retained_evidence_changes(
    tmp_path: Path,
    mutation: str,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        span = span_for(scope)
        ack, receipt = inputs.admit_span(
            authority.checkpoint_authority(scope), span, recorded_at=NOW
        )
        inputs.verify_span_coverage(receipt, span)
        path = state / "inputs.json"
        inode = path.stat().st_ino
        data = json.loads(path.read_text())["data"]
        record = data["records"][ack.checkpoint_id]
        if mutation == "remove":
            del data["records"][ack.checkpoint_id]
        elif mutation == "evidence":
            record["messages"][0]["canonical"] = '{"text":"Altered evidence"}'
        else:
            record["seen_completed_boundary"] = None
        rewrite_input(path, data)
        assert path.stat().st_ino == inode
        if mutation == "remove":
            # Inspection itself must refresh, not depend on a verifier side effect.
            with pytest.raises(CaptureDenied, match="Unknown input"):
                inputs.inspect(ack.checkpoint_id)
        with pytest.raises(CaptureDenied, match="durable span"):
            inputs.verify_span_coverage(receipt, span)
        if mutation == "remove":
            with pytest.raises(CaptureDenied, match="Unknown input"):
                inputs.inspect(ack.checkpoint_id)
            assert inputs.list() == ()


def test_corrupt_partial_snapshot_is_never_exposed_and_valid_repair_replaces_all(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        lease = authority.checkpoint_authority(scope)
        span = span_for(scope)
        ack, receipt = inputs.admit_span(lease, span, recorded_at=NOW)
        origin, delta = delta_for(scope)
        ordinary = inputs.admit(lease, origin, delta, recorded_at=NOW)
        path = state / "inputs.json"
        data = json.loads(path.read_text())["data"]
        data["records"][ack.checkpoint_id]["messages"][0]["canonical"] = (
            '{"text":"Changed valid first row"}'
        )
        data["records"][ordinary.checkpoint_id]["unknown"] = True
        # Preserve explicit ordering: a valid changed row precedes corrupt row.
        data["records"] = {
            ack.checkpoint_id: data["records"][ack.checkpoint_id],
            ordinary.checkpoint_id: data["records"][ordinary.checkpoint_id],
        }
        rewrite_input(path, data)
        with pytest.raises(CaptureDenied):
            inputs.verify_span_coverage(receipt, span)
        with pytest.raises(CaptureDenied):
            inputs.evidence(ack.checkpoint_id)
        with pytest.raises(CaptureDenied):
            inputs.list()
        # Repair is a complete validated CURRENT disk snapshot, not cached history.
        repaired = {"version": 2, "kind": "root-delta-input-v2", "records": {}}
        rewrite_input(path, repaired)
        assert inputs.list() == ()
        with pytest.raises(CaptureDenied, match="Unknown input"):
            inputs.inspect(ordinary.checkpoint_id)
        with pytest.raises(CaptureDenied, match="durable span"):
            inputs.verify_span_coverage(receipt, span)


def test_span_analysis_dedup_is_admission_only_exact_origin_id_and_hash(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        span = span_for(scope)
        message = span.messages[0]
        ordinary = RootDelta(
            span.origin.root_id,
            span.origin.incarnation,
            span.origin.location,
            scope,
            None,
            "idle-1",
            (message,),
            DeltaCursor("observed"),
            "b" * 64,
        )
        prior = inputs.admit(lease, span.origin, ordinary, recorded_at=NOW)
        full, receipt = inputs.admit_span(lease, span, recorded_at=NOW)
        projection = inputs.analysis_input(lease, span.origin, full.checkpoint_id)
        assert projection.kind == "native-preloss-span" and projection.in_flight
        assert projection.messages == () and projection.prior_input_refs == (
            prior.checkpoint_id,
        )
        assert inputs.inspect(prior.checkpoint_id).status == "checkpointed"
        assert inputs.inspect(full.checkpoint_id).status == "checkpointed"
        assert inputs.evidence(full.checkpoint_id) == span.messages
        inputs.verify_span_coverage(receipt, span)
        new = NativeMessage("msg-new", "user", NOW, '{"text":"New evidence"}')
        partial_span = replace(span, messages=(message, new), identity="c" * 64)
        partial, _receipt = inputs.admit_span(lease, partial_span, recorded_at=NOW)
        projected = inputs.analysis_input(lease, span.origin, partial.checkpoint_id)
        assert projected.messages == (new,) and projected.prior_input_refs == (
            prior.checkpoint_id,
        )
        unrelated = replace(span.origin, incarnation="different-registration")
        with pytest.raises(CaptureDenied):
            inputs.analysis_input(lease, unrelated, full.checkpoint_id)
        changed_span = replace(
            span,
            messages=(replace(message, canonical='{"text":"Changed same native ID"}'),),
            identity="d" * 64,
        )
        changed, _coverage = inputs.admit_span(lease, changed_span, recorded_at=NOW)
        with pytest.raises(CaptureDenied, match="changed canonical"):
            inputs.analysis_input(lease, span.origin, changed.checkpoint_id)
        same_text_new_id = replace(
            span,
            messages=(replace(message, message_id="different-native-id"),),
            identity="e" * 64,
        )
        different, _coverage = inputs.admit_span(
            lease, same_text_new_id, recorded_at=NOW
        )
        assert (
            inputs.analysis_input(lease, span.origin, different.checkpoint_id).messages
            == same_text_new_id.messages
        )


def delta_for(
    scope: RootScope, *, text: str = "Useful fictional result"
) -> tuple[NativeOrigin, RootDelta]:
    """Create host-observed synthetic bounded input; no JSON authority is issued."""
    origin = NativeOrigin("root", "/synthetic/project", NOW, "birth", "nonce", "actor")
    return origin, RootDelta(
        "root",
        "nonce",
        origin.location,
        scope,
        None,
        "idle-1",
        (NativeMessage("msg-1", "user", NOW, '{"text":' + json.dumps(text) + "}"),),
        DeltaCursor("opaque"),
        "a" * 64,
    )


def test_capture_result_is_birth_scoped_and_ignores_empty_bookkeeping(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        origin = replace(origin, birth_id="observed-birth")
        assert inputs.session_status(origin, enabled=False)[3] == {"status": "off"}
        assert inputs.session_status(origin, enabled=True)[3] == {"status": "waiting"}
        first = inputs.admit(lease, origin, delta, recorded_at=NOW)
        before = (state / "inputs.json").read_bytes()
        inputs.mark_pending(first.checkpoint_id, "proposal-rejected")
        assert (state / "inputs.json").read_bytes() == before

        empty = inputs.admit(
            lease,
            origin,
            replace(delta, through="idle-2", identity="b" * 64, messages=()),
            recorded_at=NOW + timedelta(seconds=1),
        )
        inputs.checked_no_change(lease, empty.checkpoint_id)
        reader = replace(origin, incarnation="reader-nonce")
        assert inputs.session_status(reader, enabled=True) == (
            2,
            0,
            0,
            {"status": "pending", "reason": "proposal-rejected"},
        )
        reused_id = replace(reader, birth_id="different-observed-birth")
        assert inputs.session_status(reused_id, enabled=False) == (
            2,
            0,
            0,
            {"status": "off"},
        )


def test_partial_batches_persist_coverage_without_implying_full_capture(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        origin, ordinary = delta_for(scope)
        first = replace(ordinary, coverage=Coverage(1, 2, 6))
        second = replace(
            ordinary,
            identity="b" * 64,
            coverage=Coverage(2, 2, 6),
            messages=(
                NativeMessage("msg-2", "assistant", NOW, '{"text":"Visible result"}'),
            ),
        )
        with pytest.raises(CaptureDenied, match="Missing preceding"):
            inputs.admit(lease, origin, second, recorded_at=NOW)
        ack = inputs.admit(lease, origin, first, recorded_at=NOW)
        assert inputs.partial_status(origin) == (6, 2)
        assert (
            inputs.analysis_input(lease, origin, ack.checkpoint_id).coverage
            == first.coverage
        )
        inputs.checked_no_change(lease, ack.checkpoint_id)
        second_ack = inputs.admit(lease, origin, second, recorded_at=NOW)
        assert second_ack.checkpoint_id != ack.checkpoint_id
        assert inputs.partial_status(origin) == (6, 1)
        inputs.checked_no_change(lease, second_ack.checkpoint_id)
    with open_jobs(CaptureAuthority(read.vault), read, state_directory=state) as jobs:
        reopened = open_checkpoints(jobs)
        assert reopened.partial_status(origin) == (6, 0)
        with pytest.raises(CaptureDenied):
            reopened.analysis_input(lease, origin, second_ack.checkpoint_id)


def test_span_coverage_rejects_removed_acknowledged_ordinary_input(
    tmp_path: Path,
) -> None:
    """A current disk removal cannot silently make admitted originals NEW again."""
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        span = span_for(scope)
        ordinary = RootDelta(
            span.origin.root_id,
            span.origin.incarnation,
            span.origin.location,
            scope,
            None,
            "idle-1",
            span.messages,
            DeltaCursor("ordinary"),
            "b" * 64,
        )
        prior = inputs.admit(lease, span.origin, ordinary, recorded_at=NOW)
        current, receipt = inputs.admit_span(lease, span, recorded_at=NOW)
        path = state / "inputs.json"
        data = json.loads(path.read_text())["data"]
        del data["records"][prior.checkpoint_id]
        rewrite_input(path, data)
        with pytest.raises(CaptureDenied, match="acknowledged"):
            inputs.verify_span_coverage(receipt, span)
        with pytest.raises(CaptureDenied, match="acknowledged"):
            inputs.analysis_input(lease, span.origin, current.checkpoint_id)
        with pytest.raises(CaptureDenied, match="acknowledged"):
            inputs.admit_span(lease, replace(span, identity="c" * 64), recorded_at=NOW)


@pytest.mark.parametrize(
    "control", ["off", "pause", "grant", "epoch", "policy", "retire"]
)
def test_repeated_span_issuance_preserves_current_lease_vetoes(
    tmp_path: Path,
    control: str,
) -> None:
    """Stored structural summaries and old receipts cannot restore a current grant."""
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        first = span_for(scope)
        first_ack, first_receipt = inputs.admit_span(lease, first, recorded_at=NOW)
        second = replace(
            first,
            active_first_id="compact-1",
            compaction_id="compact-2",
            structural_ids=("compact-1", "msg-2", "compact-2"),
            structural_hashes=("4" * 64, "5" * 64, "6" * 64),
            messages=(NativeMessage("msg-2", "user", NOW, '{"text":"New evidence"}'),),
            identity="b" * 64,
        )
        second_ack, second_receipt = inputs.admit_span(lease, second, recorded_at=NOW)
        inputs.verify_span_coverage(first_receipt, first)
        inputs.verify_span_coverage(second_receipt, second)
        if control == "off":
            authority.set_capture(scope, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "grant":
            authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        elif control == "epoch":
            authority.invalidate_root(scope)
        elif control == "policy":
            authority.reload_policy()
        else:
            inputs.retire_coverage(lease)
        for span, receipt, ack in (
            (first, first_receipt, first_ack),
            (second, second_receipt, second_ack),
        ):
            with pytest.raises(CaptureDenied):
                inputs.verify_span_coverage(receipt, span)
            with pytest.raises(CaptureDenied):
                inputs.analysis_input(lease, span.origin, ack.checkpoint_id)
            assert inputs.inspect(ack.checkpoint_id).status == "checkpointed"
        assert not (read.vault / TARGET).exists()


def test_repeated_span_receipts_are_exact_objects_and_never_reissued_from_restart(
    tmp_path: Path,
) -> None:
    """A copied receipt/span or restarted ledger has no live issuance registration."""
    from copy import copy

    from work_memory_runtime.memory.checkpoints import RootSpanCoverage

    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        span = span_for(scope)
        ack, receipt = inputs.admit_span(lease, span, recorded_at=NOW)
        for fake in (copy(receipt), RootSpanCoverage(), {"captured": True}):
            with pytest.raises(CaptureDenied, match="Opaque"):
                inputs.verify_span_coverage(fake, span)
        with pytest.raises(CaptureDenied, match="Original current"):
            inputs.verify_span_coverage(receipt, replace(span))
    with open_jobs(type(authority)(read.vault), read, state_directory=state) as jobs:
        inputs = open_checkpoints(jobs)
        assert inputs.inspect(ack.checkpoint_id).status == "checkpointed"
        with pytest.raises(CaptureDenied, match="Opaque"):
            inputs.verify_span_coverage(receipt, span)
        assert inputs.evidence(ack.checkpoint_id) == span.messages


def test_span_128_row_bound_preserves_all_evidence_and_refuses_overflow(
    tmp_path: Path,
) -> None:
    """A full bounded window is retained, never limited to ordinary delta's 64 rows."""
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        messages = tuple(
            NativeMessage(f"msg-{n}", "user", NOW, '{"text":"Bounded original"}')
            for n in range(127)
        )
        span = replace(
            span_for(scope),
            active_first_id="msg-0",
            structural_ids=tuple(m.message_id for m in messages) + ("compact-1",),
            structural_hashes=("1" * 64,) * 128,
            messages=messages,
        )
        ack, receipt = inputs.admit_span(lease, span, recorded_at=NOW)
        inputs.verify_span_coverage(receipt, span)
        assert inputs.evidence(ack.checkpoint_id) == messages
        assert (
            inputs.analysis_input(lease, span.origin, ack.checkpoint_id).messages
            == messages
        )
        too_many = replace(
            span,
            structural_ids=span.structural_ids + ("overflow",),
            structural_hashes=span.structural_hashes + ("2" * 64,),
            identity="b" * 64,
        )
        with pytest.raises(CaptureDenied):
            inputs.admit_span(lease, too_many, recorded_at=NOW)
        too_large = replace(
            span,
            messages=(
                replace(messages[0], canonical='{"text":"' + "x" * 32768 + '"}'),
            ),
            identity="c" * 64,
        )
        with pytest.raises(CaptureDenied):
            inputs.admit_span(lease, too_large, recorded_at=NOW)
        assert len(inputs.list()) == 1
        assert inputs.evidence(ack.checkpoint_id) == messages


def test_durable_input_ack_deduplicates_without_claiming_application(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        origin = NativeOrigin(
            "root", "/synthetic/project", NOW, "birth", "nonce", "actor"
        )
        delta = RootDelta(
            "root",
            "nonce",
            origin.location,
            scope,
            None,
            "idle-1",
            (NativeMessage("msg-1", "user", NOW, '{"text":"Useful result"}'),),
            DeltaCursor("opaque"),
            "a" * 64,
        )
        inputs = open_checkpoints(jobs)
        lease = authority.checkpoint_authority(scope)
        ack = inputs.admit(lease, origin, delta, recorded_at=NOW)
        assert ack.status == "checkpointed" and ack.durable
        assert ack.job_id is None and ack.application_cursor == 0
        assert inputs.admit(lease, origin, delta, recorded_at=NOW) == ack
        assert len(inputs.list()) == 1
        assert inputs.evidence(ack.checkpoint_id) == delta.messages
        assert not (read.vault / TARGET).exists()
    with open_jobs(type(authority)(read.vault), read, state_directory=state) as jobs:
        inputs = open_checkpoints(jobs)
        assert inputs.inspect(ack.checkpoint_id).durable
        assert inputs.list()[0].job_id is None
        assert inputs.list()[0].application_cursor == 0


@pytest.mark.parametrize("control", ["off", "pause", "revoke", "policy", "grant"])
def test_current_veto_denies_before_input_file_access(
    tmp_path: Path, control: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        if control == "off":
            authority.set_capture(scope, False)
        elif control == "pause":
            authority.global_pause(True)
        elif control == "revoke":
            authority.invalidate_root(scope)
        elif control == "policy":
            authority.reload_policy()
        else:
            authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))

        def forbidden(_path: Path) -> bool:
            raise AssertionError("Input state accessed before authority denial")

        monkeypatch.setattr(Path, "exists", forbidden)
        with pytest.raises(CaptureDenied):
            inputs.admit(lease, origin, delta, recorded_at=NOW)


@pytest.mark.parametrize("mutation", ["bounds", "secret", "role", "origin", "time"])
def test_invalid_inputs_do_not_advance_or_write_state(
    tmp_path: Path, mutation: str
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        if mutation in ("bounds", "secret"):
            origin, delta = delta_for(
                scope,
                text="x" * 32769
                if mutation == "bounds"
                else "password=fictional-secret",
            )
        elif mutation == "role":
            delta = replace(
                delta, messages=(replace(delta.messages[0], role="claimed-human"),)
            )
        elif mutation == "origin":
            origin = replace(origin, incarnation="different")
        with pytest.raises((CaptureDenied, ValueError)):
            inputs.admit(
                lease,
                origin,
                delta,
                recorded_at=NOW.replace(tzinfo=None) if mutation == "time" else NOW,
            )
        assert inputs.list() == ()
        assert not (state / "inputs.json").exists()


def test_capacity_dedup_empty_and_checked_no_change_are_input_only(
    tmp_path: Path,
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs, max_inputs=1)
        origin, delta = delta_for(scope)
        result = inputs.admit(lease, origin, delta, recorded_at=NOW)
        assert inputs.admit(lease, origin, delta, recorded_at=NOW) == result
        with pytest.raises(CaptureDenied, match="capacity"):
            inputs.admit(
                lease,
                origin,
                replace(delta, through="idle-2", identity="b" * 64),
                recorded_at=NOW,
            )
        checked = inputs.checked_no_change(lease, result.checkpoint_id)
        assert checked.status == "checked-no-change"
        assert checked.job_id is None and checked.application_cursor == 0
        assert not (read.vault / TARGET).exists()


@pytest.mark.parametrize("failure", ["file", "parent"])
@pytest.mark.parametrize("kind", ["ordinary", "span"])
def test_fsync_failure_never_returns_ack_and_blocks_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, kind: str
) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        lease = authority.checkpoint_authority(scope)
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        calls = 0
        original = os.fsync

        def fail(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == (1 if failure == "file" else 2):
                raise OSError("synthetic storage failure")
            original(descriptor)

        monkeypatch.setattr(os, "fsync", fail)
        with pytest.raises(OSError):
            if kind == "ordinary":
                inputs.admit(lease, origin, delta, recorded_at=NOW)
            else:
                inputs.admit_span(lease, span_for(scope), recorded_at=NOW)
        with pytest.raises(OwnerUnavailable):
            inputs.list()


@pytest.mark.parametrize("attack", ["hardlink", "mode", "replace", "remove"])
def test_input_private_lifetime_changes_deny(tmp_path: Path, attack: str) -> None:
    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        inputs.admit(
            authority.checkpoint_authority(scope), origin, delta, recorded_at=NOW
        )
        path = state / "inputs.json"
        if attack == "hardlink":
            os.link(path, state / "alternate")
        elif attack == "mode":
            path.chmod(0o644)
        elif attack == "replace":
            other = state / "replacement"
            other.write_bytes(path.read_bytes())
            other.chmod(0o600)
            os.replace(other, path)
        else:
            path.rename(state / "saved-input")
        with pytest.raises(OwnerUnavailable):
            inputs.list()


def crash_input(directory: str, stage: str) -> None:
    """Crash a genuine subprocess at an admission durability boundary."""
    from work_memory_runtime.capture_authority import CaptureAuthority
    from work_memory_runtime.memory import ReadAccess

    base = Path(directory)
    vault, state = base / "vault", base / "state"
    read = ReadAccess(
        vault, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    authority = CaptureAuthority(vault)
    with open_jobs(authority, read, state_directory=state) as jobs:
        jobs.confirm_policy()
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        lease = authority.checkpoint_authority(scope)
        origin, delta = delta_for(scope)
        original_fsync, original_replace = os.fsync, os.replace
        calls = 0

        def crash_fsync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if stage == "before-file" and calls == 1:
                os._exit(61)
            original_fsync(descriptor)
            if (stage == "after-file" and calls == 1) or (
                stage == "after-parent" and calls == 2
            ):
                os._exit(61)

        def crash_replace(source: Path, target: Path) -> None:
            original_replace(source, target)
            if stage == "after-rename":
                os._exit(61)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(os, "fsync", crash_fsync)
            patch.setattr(os, "replace", crash_replace)
            inputs.admit(lease, origin, delta, recorded_at=NOW)


@pytest.mark.parametrize(
    "stage", ["before-file", "after-file", "after-rename", "after-parent"]
)
def test_crash_preserves_only_durable_input_not_grants_or_application(
    tmp_path: Path, stage: str
) -> None:
    authority, read, state = setup(tmp_path)
    # Independent child owns the service state, never an inherited authority handle.
    process = multiprocessing.get_context("spawn").Process(
        target=crash_input, args=(str(tmp_path), stage)
    )
    process.start()
    process.join(timeout=20)
    assert process.exitcode == 61
    with open_jobs(authority, read, state_directory=state) as jobs:
        inputs = open_checkpoints(jobs)
        expected = 1 if stage in ("after-rename", "after-parent") else 0
        assert len(inputs.list()) == expected
        if expected:
            checkpoint = inputs.list()[0]
            assert checkpoint.status == "checkpointed"
            assert checkpoint.job_id is None and checkpoint.application_cursor == 0
            assert inputs.evidence(checkpoint.checkpoint_id)[0].recorded_at == NOW
        assert not (read.vault / TARGET).exists()


def test_scope_with_live_inputs_cannot_attach_unrelated_historical_control(
    tmp_path: Path,
) -> None:
    from test_memory_jobs import accepted

    from work_memory_runtime.memory import authorize_job

    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        _scope, job_id, _binding = accepted(jobs)
    with open_jobs(type(authority)(read.vault), read, state_directory=state) as jobs:
        jobs.confirm_policy()
        scope = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        inputs.admit(
            jobs.authority.checkpoint_authority(scope), origin, delta, recorded_at=NOW
        )
        with pytest.raises(CaptureDenied, match="separate recovery"):
            authorize_job(jobs, job_id, current_scope=scope)
        jobs.authority.set_capture(scope, False)
        assert inputs.list()[0].job_id is None


@pytest.mark.parametrize("attack", ["kind", "authority-field", "message-field"])
def test_rehashed_unknown_input_codec_never_rehydrates_authority(
    tmp_path: Path, attack: str
) -> None:
    from hashlib import sha256

    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        result = inputs.admit(
            authority.checkpoint_authority(scope), origin, delta, recorded_at=NOW
        )
    path = state / "inputs.json"
    value = json.loads(path.read_text())
    record = value["data"]["records"][result.checkpoint_id]
    if attack == "kind":
        value["data"]["kind"] = "accepted-capture-job"
    elif attack == "authority-field":
        record["origin"]["grant"] = "claimed-human"
    else:
        record["messages"][0]["verified"] = True
    value["sha256"] = sha256(
        json.dumps(value["data"], sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    path.write_text(json.dumps(value))
    with open_jobs(type(authority)(read.vault), read, state_directory=state) as jobs:
        with pytest.raises(CaptureDenied):
            open_checkpoints(jobs)
        assert not (read.vault / TARGET).exists()


def test_legacy_six_field_input_remains_historical_without_invented_birth(
    tmp_path: Path,
) -> None:
    from hashlib import sha256

    authority, read, state = setup(tmp_path)
    with open_jobs(authority, read, state_directory=state) as jobs:
        scope = authority.register_scope("/synthetic/project", mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
        inputs = open_checkpoints(jobs)
        origin, delta = delta_for(scope)
        ack = inputs.admit(
            authority.checkpoint_authority(scope), origin, delta, recorded_at=NOW
        )
    path = state / "inputs.json"
    value = json.loads(path.read_text())
    record = value["data"]["records"][ack.checkpoint_id]
    record["origin"].pop("birth_id")
    legacy_id = sha256(
        json.dumps(
            {"origin": record["origin"], "identity": record["identity"]},
            sort_keys=True,
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
    data = {"version": 1, "kind": "root-delta-input-v1", "records": {legacy_id: record}}
    wrapper = {
        "data": data,
        "sha256": sha256(
            json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest(),
    }
    path.write_text(json.dumps(wrapper))
    with open_jobs(type(authority)(read.vault), read, state_directory=state) as jobs:
        inputs = open_checkpoints(jobs)
        historical = inputs.inspect(legacy_id)
        assert historical.status == "checkpointed" and historical.job_id is None
        assert inputs.evidence(legacy_id)[0].recorded_at == NOW
        jobs.confirm_policy()
        fresh = jobs.authority.register_scope("/synthetic/project", mode="work-plan")
        jobs.authority.register_grant(MemoryCaptureGrant(fresh, (TARGET,)))
        with pytest.raises(CaptureDenied, match="Live original"):
            inputs.checked_no_change(
                jobs.authority.checkpoint_authority(fresh), legacy_id
            )
