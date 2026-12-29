"""Protected host inspection and explicit retry of durable Capture Jobs."""

from __future__ import annotations

import os
import secrets
import stat
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, Literal

from .capture_authority import CaptureDenied, MemoryCaptureGrant, RootMode, RootScope
from .memory.jobs import _Record, authorize_job, inspect_job, resume_job, select_job_ids
from .native_capture import native_chat_key
from .support import Deadline, JSONValue

if TYPE_CHECKING:
    from .capture_authority import CheckpointAuthority
    from .capture_service import (
        AnalysisHandle,
        AnalysisResult,
        CaptureService,
        HostControl,
        ServiceContext,
        _DeliveryClient,
    )
    from .host_proofs import HostAdmission
    from .memory.jobs import JobPlan
    from .native_capture import CompletedSource, NativeOrigin


RECOVERY_CLIENT = {
    "pending-captures": set(),
    "preview-capture-retry": {"job_id"},
    "approve-capture-retry": {"confirmation"},
    "dismiss-capture-retry": {"confirmation"},
}


class _RetryUnavailable(CaptureDenied):
    """A scoped denial with a fixed reason safe for the authenticated client."""

    def __init__(
        self,
        reason: Literal[
            "paused",
            "outside-grant",
            "original-control-off",
            "already-applied",
            "stale-confirmation",
        ],
        detail: str,
    ) -> None:
        super().__init__(detail)
        self.reason = reason


@dataclass(frozen=True)
class RetryPreview:
    """One live client confirmation; never grants a scope or survives rebinding."""

    confirmation: str
    job_id: str
    cursor: int
    intent: int | None
    generation: int
    revision: int
    expires: float


@dataclass(frozen=True)
class RetryDispatch:
    """A job already authorized under the lock, to run with per-file locking."""

    owner: CaptureService
    job_id: str
    cursor: dict[str, int] = field(default_factory=dict)

    def run(self) -> dict[str, JSONValue]:
        """Apply under current authority; return durable progress or raise."""
        jobs = self.owner.jobs
        resume_job(jobs, self.job_id)
        with jobs.authority._lock:
            record = jobs._read_record(self.job_id)
            status = (
                "applied" if record.cursor == len(record.envelope.files) else "pending"
            )
            return {"status": status, **_progress(self.job_id, record), **self.cursor}


def same_capture_birth(left: NativeOrigin, right: NativeOrigin) -> bool:
    """Match stable native birth and checkout, never authorize a producer lease."""
    return (
        left.root_id,
        left.birth_id,
        left.location,
        left.actor_id,
        left.native_created_at,
    ) == (
        right.root_id,
        right.birth_id,
        right.location,
        right.actor_id,
        right.native_created_at,
    )


def same_capture_origin(left: NativeOrigin, right: NativeOrigin) -> bool:
    """Compare controller-verified identity without observation-specific nonces."""
    return (
        left.root_id,
        left.birth_id,
        left.location,
        left.actor_id,
        left.native_created_at,
        left.lifecycle_id,
    ) == (
        right.root_id,
        right.birth_id,
        right.location,
        right.actor_id,
        right.native_created_at,
        right.lifecycle_id,
    )


@dataclass(frozen=True)
class CollectedAnalysis:
    """Short-lived verified proposal and original lease; no acceptance or grant."""

    source: CompletedSource
    plan: JobPlan
    admission: HostAdmission | None
    lease: CheckpointAuthority
    expires: float

    def current(self, lease: CheckpointAuthority | None) -> bool:
        """Report whether this exact in-memory handoff is still usable."""
        return lease == self.lease and monotonic() < self.expires


def settle_analysis_timeout(
    owner: CaptureService, context: ServiceContext, handle: AnalysisHandle
) -> AnalysisResult:
    """Retire exact host analysis without replay; preserve any durable acceptance.

    Caller holds the authority lock. No native prompt, grant, or vault write is
    issued. Advisory pending reasons share the existing owner-lifetime semantics.
    """
    from .capture_service import AnalysisResult

    owner._guard()
    analysis = owner._analyses.get(handle.token)
    if analysis is None or analysis.context != context:
        raise CaptureDenied("Exact analysis timeout association required")
    owner._context(context)
    checkpoint = owner.inputs.inspect(analysis.checkpoint_id)
    if checkpoint.job_id is not None:
        return AnalysisResult(
            "accepted",
            analysis.checkpoint_id,
            inspect_job(owner.jobs, checkpoint.job_id),
        )
    if checkpoint.status == "checked-no-change":
        return AnalysisResult("checked-no-change", analysis.checkpoint_id)
    owner._collected_analyses.pop(handle.token, None)
    owner._expired_analyses.add(handle.token)
    owner.inputs.mark_pending(analysis.checkpoint_id, "timed-out")
    return AnalysisResult("timed-out", analysis.checkpoint_id)


def collect_analysis(
    owner: CaptureService, handle: AnalysisHandle, deadline: Deadline
) -> AnalysisResult:
    """Verify actual completed input under the owner lock; do not accept a job."""
    from .capture_service import EMPTY_ANALYSIS_PAYLOAD, AnalysisResult
    from .native_capture import CompletedSource

    owner._guard()
    analysis = owner._analysis(handle)
    checkpoint = analysis.checkpoint_id
    item = owner._context(analysis.context)
    try:
        observed = owner.native.collect_completed(analysis.source, deadline)
    except TimeoutError:
        owner.inputs.mark_pending(checkpoint, "timed-out")
        raise
    if not isinstance(observed, CompletedSource):
        if observed == "failed":
            owner.inputs.mark_pending(checkpoint, "analysis-failed")
        return AnalysisResult(observed, checkpoint)
    if observed.proposal.destination != analysis.anchor:
        owner.inputs.mark_pending(checkpoint, "proposal-rejected")
        raise CaptureDenied("Actual proposal must match registered anchor")
    if item.lease is None:
        raise CaptureDenied("Current original analysis lease required")
    canonical = observed.canonical_payload
    if canonical == EMPTY_ANALYSIS_PAYLOAD:
        owner.inputs.checked_no_change(item.lease, checkpoint)
        return AnalysisResult("checked-no-change", checkpoint)
    try:
        plan = owner.plan_from_projection(handle, canonical, deadline=deadline)
    except TimeoutError:
        owner.inputs.mark_pending(checkpoint, "timed-out")
        raise
    except (CaptureDenied, ValueError):
        owner.inputs.mark_pending(checkpoint, "proposal-rejected")
        return AnalysisResult("pending", checkpoint)
    owner._collected_analyses[handle.token] = CollectedAnalysis(
        observed,
        plan,
        owner._proof_admissions.get(handle.token),
        item.lease,
        monotonic() + 5,
    )
    return AnalysisResult("collected", checkpoint)


def accept_collected_analysis(
    owner: CaptureService, handle: AnalysisHandle, deadline: Deadline
) -> AnalysisResult:
    """Accept a live staged proposal once under fresh current authority."""
    from .capture_service import AnalysisResult

    owner._guard()
    analysis = owner._analysis(handle)
    item = owner._context(analysis.context)
    staged = owner._collected_analyses.pop(handle.token, None)
    if staged is None or not staged.current(item.lease):
        raise CaptureDenied("Exact live collected analysis required")
    checkpoint = analysis.checkpoint_id
    admission = staged.admission
    decisions = () if admission is None else admission.decisions
    try:
        owner.authority.check_checkpoint(staged.lease)
        if owner.native.root_origin(item.observation, deadline) is not item.origin:
            raise CaptureDenied("Original collected analysis origin changed")
        job = owner._accept_completed(
            analysis,
            staged.source,
            staged.plan,
            claims=() if admission is None else admission.claims,
        )
    except TimeoutError:
        owner.inputs.mark_pending(checkpoint, "timed-out")
        raise
    except (CaptureDenied, ValueError):
        owner.inputs.mark_pending(checkpoint, "proposal-rejected")
        return AnalysisResult("pending", checkpoint, proof_decisions=decisions)
    if job.accepted and job.status == "accepted" and job.job_id is not None:
        owner._unstarted_analysis_jobs[job.job_id] = handle.token
    if not job.accepted:
        owner.inputs.mark_pending(checkpoint, "proposal-rejected")
    return AnalysisResult(
        "accepted" if job.accepted else "pending", checkpoint, job, decisions
    )


def configure_session_capture(
    owner: CaptureService,
    context: ServiceContext,
    deadline: Deadline,
    *,
    resume: bool = False,
    explicit_origin: NativeOrigin | None = None,
) -> None:
    """Register current host policy on a fresh boundary. Denial and I/O propagate.

    It must select the same birth and checkout already registered by the live
    registry scheduler. A human-selected explicit_origin additionally permits a
    new lifecycle, but only while that exact selection remains current. An active
    session is idempotent; an inactive one needs a fresh context so stale scheduler
    requests cannot act under the new registration.
    """
    policy = owner._automatic_policy
    if policy is None:
        raise CaptureDenied("Explicit operator automatic capture policy required")
    with owner.authority._lock:
        owner._guard()
        item = owner._context(context)
        session = owner._session(item)
        if resume:
            previous = session.producer
            if (
                owner._registry is None
                or session.revoked
                or owner.authority._paused
                or previous is None
                or not (
                    same_capture_origin(item.origin, owner._context(previous).origin)
                    if explicit_origin is None
                    else same_capture_origin(item.origin, explicit_origin)
                    and same_capture_birth(item.origin, owner._context(previous).origin)
                )
            ):
                raise CaptureDenied("Current same-session capture approval required")
            owner._application_guard()
            lease = owner._context(previous).lease
            if lease is not None and owner._current_capture(item, deadline) == lease:
                return
            if item.configured:
                raise CaptureDenied("Fresh operator context required")
        elif session.off or session.revoked:
            raise CaptureDenied("Session capture requires deliberate human resume")
        elif session.producer is not None:
            prev = owner._context(session.producer).origin
            same_move = (
                owner._ordinary_controls
                and not owner.authority._paused
                and (
                    item.origin.root_id,
                    item.origin.birth_id,
                    item.origin.actor_id,
                    item.origin.native_created_at,
                )
                == (
                    prev.root_id,
                    prev.birth_id,
                    prev.actor_id,
                    prev.native_created_at,
                )
                and item.origin.lifecycle_id != prev.lifecycle_id
                and owner.native.is_move_lifecycle(
                    item.origin.root_id, item.origin.lifecycle_id
                )
            )
            if not same_move:
                raise CaptureDenied("Session capture requires deliberate human resume")
            owner._application_guard()
        mode, targets = policy.selection(owner.authority.vault)
        daily = tuple(path for kind, path in targets if kind == "daily")
        current_day = datetime.now(UTC).astimezone(owner._timezone).date()
        if daily and daily != (owner.authority._daily_path(current_day),):
            raise CaptureDenied("Exact current host-day daily grant required")
        owner.enable(
            owner.control_capability,
            context,
            destinations=tuple(path for _, path in targets),
            mode=mode,
            deadline=deadline,
        )
        if owner._registry is not None:
            item.configured = True
            session.producer = context
            session.rearm = False
            session.resume_origin = None
            session.registration_failure = None
            if resume:
                owner.native.clear_unsupported_agent(item.origin.root_id)


def capture_context(
    owner: CaptureService, context: ServiceContext
) -> dict[str, JSONValue]:
    """Return an already selected scheduler registration or report off; never enable."""
    item = owner._context(context)
    session = owner._session(item)
    producer = session.producer
    if not item.configured or producer is None:
        raise CaptureDenied("Registered scheduler context required")
    current = owner._context(producer)
    if (
        session.off
        or session.revoked
        or owner.authority._paused
        or current.lease is None
        or not (
            same_capture_birth(item.origin, current.origin)
            if owner._ordinary_controls
            else same_capture_origin(item.origin, current.origin)
        )
    ):
        return {"status": "capture-off"}
    return {"status": "active", "context": producer.token}


def _canonical_scope_location(owner: CaptureService, location: str) -> str:
    """Return the canonical registered checkout root for ordinary worktree scopes."""
    if (
        owner._ordinary_controls
        and owner._registry is not None
        and owner._registry._allow_worktrees
    ):
        return str(owner._registry.canonical_location(Path(location)))
    return location


def _job_matches_location(
    owner: CaptureService, record: _Record, location: str, actor: str
) -> bool:
    """Return whether record belongs to location (or its recorded parent checkout)."""
    original = record.envelope.origin
    if original.actor_id != actor:
        return False
    if original.location == location:
        return True
    if not owner._ordinary_controls:
        return False
    canonical = _canonical_scope_location(owner, location)
    recorded = owner.jobs._control_roots().get(record.envelope.control_id)
    return recorded is not None and recorded == canonical


def _scoped_job_ids(
    owner: CaptureService, location: str, actor: str
) -> tuple[str, ...]:
    """Select job IDs for location, including linked worktree jobs of its checkout."""
    canonical = _canonical_scope_location(owner, location)
    ids = set(
        select_job_ids(
            owner.jobs,
            original_project=canonical,
            actor_id=actor,
            include_control_roots=owner._ordinary_controls,
        )
    )
    if canonical != location:
        ids.update(
            select_job_ids(
                owner.jobs,
                original_project=location,
                actor_id=actor,
                include_control_roots=owner._ordinary_controls,
            )
        )
    return tuple(sorted(ids))


def authorize_retry(
    owner: CaptureService, capability: HostControl, job_id: str, scope: RootScope
) -> None:
    """Map a host-selected current scope under the owner lock; denial propagates."""
    owner._human(capability)
    if owner._registry:
        root = owner.authority._root(scope)
        check_location = root.location
        if owner._ordinary_controls and not Path(check_location).is_dir():
            record = owner.jobs._read_record(job_id)
            recorded = owner.jobs._control_roots().get(record.envelope.control_id)
            if (
                recorded is not None
                and root.location == record.envelope.origin.location
            ):
                check_location = recorded
        owner._require_registry_scope(
            check_location, root.grant.destinations if root.grant else (), root.mode
        )
    owner._unstarted_analysis_jobs.pop(job_id, None)
    authorize_job(
        owner.jobs,
        job_id,
        current_scope=scope,
        pending_only=owner._registry is not None,
    )


def _progress(job_id: str, record: _Record) -> dict[str, JSONValue]:
    """Return paths from validated receipts and the remaining immutable manifest."""
    paths: list[JSONValue] = [file.destination for file in record.envelope.files]
    return {
        "job_id": job_id,
        "saved": paths[: record.cursor],
        "remaining": paths[record.cursor :],
    }


def pending_captures(
    owner: CaptureService, job_ids: tuple[str, ...]
) -> dict[str, JSONValue]:
    """Summarize validated, host-scoped jobs under the caller's owner lock.

    job_ids come from the current read selection, never a client request.
    Returns progress only; this does not select or create a recovery scope.
    """
    return {
        "status": "listed",
        "paused": owner.authority._paused,
        "jobs": [
            _progress(key, record)
            for key in job_ids
            if (record := owner.jobs._records[key]).cursor < len(record.envelope.files)
        ],
    }


def _capacity(
    records: int, limit: int, used_bytes: int, byte_limit: int
) -> dict[str, JSONValue]:
    """Report retained usage against the owner's count and encoded-byte limits."""
    return {
        "retained": records,
        "limit": limit,
        "bytes_used": used_bytes,
        "byte_limit": byte_limit,
        "at_limit": records >= limit or used_bytes >= byte_limit,
    }


def _capture_health(
    owner: CaptureService, location: str, actor: str
) -> dict[str, JSONValue]:
    """Read capacity and current policy under the owner lock; unsafe state raises."""
    jobs, inputs = owner.jobs, owner.inputs
    inputs._refresh()
    files = {path.stem: path.lstat() for path in jobs._jobs.glob("*.json")}
    if files.keys() != jobs._records.keys() or any(
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        for info in files.values()
    ):
        raise CaptureDenied("Current private job inventory required")
    try:
        owner._application_guard()
        if owner._routing_check is not None:
            owner._routing_check(location)
        policy = "ready"
    except CaptureDenied:
        policy = "blocked"
    pending_here = sum(
        _job_matches_location(owner, record, location, actor)
        and record.cursor < len(record.envelope.files)
        for record in jobs._records.values()
    )
    return {
        "status": "health",
        "paused": owner.authority._paused,
        "application_policy": policy,
        "jobs": {
            **_capacity(
                len(files),
                jobs._max_jobs,
                sum(info.st_size for info in files.values()),
                jobs._max_bytes,
            ),
            "pending_here": pending_here,
        },
        "checkpoints": _capacity(
            len(inputs._records),
            inputs._max_inputs,
            inputs._path.stat().st_size if inputs._path.exists() else 0,
            inputs._max_bytes,
        ),
    }


def _require_review_root(
    owner: CaptureService, session_id: str, location: str, deadline: Deadline
) -> None:
    """Reject a different checkout, fork, or child before serving chat status."""
    root = owner.native._session(session_id, deadline)
    if (
        root.get("location") != {"directory": location}
        or root.get("parentID") is not None
        or root.get("fork") is not None
    ):
        raise CaptureDenied("Current root at the selected review location required")


def _capture_status(
    owner: CaptureService, session_id: str, location: str, actor: str
) -> dict[str, JSONValue]:
    """Report current native capture mode without reading note bodies or job history."""
    deadline = Deadline.after(3)
    _require_review_root(owner, session_id, location, deadline)
    birth = ""
    if owner._ordinary_controls:
        birth = owner.native.ordinary_birth(session_id, deadline)
        live_session = owner._sessions.get((session_id, birth)) if birth else None
        canonical = _canonical_scope_location(owner, location)
        if birth and (
            (live_session is not None and live_session.off)
            or owner.jobs.chat_off(native_chat_key(session_id, birth, actor, canonical))
            or (
                canonical != location
                and owner.jobs.chat_off(
                    native_chat_key(session_id, birth, actor, location)
                )
            )
        ):
            return {"status": "off"}
    if owner.authority._paused:
        return {"status": "paused"}
    try:
        owner._application_guard()
        if owner._routing_check is not None:
            owner._routing_check(location)
    except CaptureDenied:
        return {"status": "blocked"}
    if owner._ordinary_controls and not birth:
        return {"status": "needs-on"}
    for item in reversed(owner._contexts.values()):
        origin = item.origin
        if (origin.root_id, origin.location, origin.actor_id) != (
            session_id,
            location,
            actor,
        ):
            continue
        try:
            owner._read_access(owner.native.root_origin(item.observation, deadline))
        except CaptureDenied:
            if not owner._ordinary_controls or origin.birth_id != birth:
                raise
            # Verify current read eligibility without allocating an observation
            # on every status poll or granting replacement producer authority.
            current = replace(
                origin, lifecycle_id=owner.native._event_id(session_id, deadline)
            )
            owner.native._verify_origin(current, deadline)
            owner._read_access(current)
            return {"status": "needs-on"}
        session = owner._session(item)
        if session.revoked:
            return {"status": "blocked"}
        if session.registration_failure is not None:
            return {"status": "unavailable"}
        if session.off:
            return {"status": "off"}
        if owner._reported_capture(item, deadline):
            return {"status": "on"}
        break
    return {"status": "inactive"}


def _capture_review(
    owner: CaptureService, session_id: str, location: str, actor: str
) -> dict[str, JSONValue]:
    """Read checkout jobs and current chat outcome without issuing capture authority."""
    from .capture_service import ServiceContext

    deadline = Deadline.after(3)
    _require_review_root(owner, session_id, location, deadline)
    health = _capture_health(owner, location, actor)
    ids = _scoped_job_ids(owner, location, actor)
    snapshot: dict[str, JSONValue] = {
        "status": "available",
        "paused": health["paused"],
        "policy": health["application_policy"],
        "jobs": pending_captures(owner, ids)["jobs"],
    }
    for token, item in reversed(owner._contexts.items()):
        origin = item.origin
        if (origin.root_id, origin.location, origin.actor_id) != (
            session_id,
            location,
            actor,
        ):
            continue
        try:
            state = owner.status(ServiceContext(token), deadline)
            snapshot["latest"] = state["capture_result"]
            if "coverage" in state:
                snapshot["coverage"] = state["coverage"]
        except CaptureDenied:
            session = owner._session(item)
            if (
                session.registration_failure is not None
                and owner._ordinary_controls
                and origin.birth_id == owner.native.ordinary_birth(session_id, deadline)
            ):
                snapshot["latest"] = {
                    "status": "pending",
                    "reason": session.registration_failure,
                }
        break
    return snapshot


def _recovery_targets(
    owner: CaptureService, record: _Record, location: str
) -> tuple[RootMode, tuple[str, ...]]:
    """Check current independent approval and original controller without writes."""
    policy = owner._automatic_policy
    if owner.authority._paused:
        raise _RetryUnavailable("paused", "Current unpaused capture approval required")
    if policy is None:
        raise CaptureDenied("Current unpaused capture approval required")
    owner._application_guard()
    mode, targets = policy.selection(owner.authority.vault)
    destinations = tuple(path for _, path in targets)
    original = record.envelope
    owner._require_registry_scope(location, destinations, mode)
    from .memory.publication import decode_article

    grant = MemoryCaptureGrant("recovery-check", destinations, owner._article_directory)
    for file in original.files[record.cursor :]:
        if file.destination in destinations:
            continue
        if grant.allows_article(file.destination) and file.kind == "publication":
            try:
                _, title = decode_article(file.payload)
            except ValueError:
                pass
            else:
                if file.destination == f"{grant.article_directory}/{title}.md":
                    continue
        raise _RetryUnavailable(
            "outside-grant", "Current capture approval does not cover this job"
        )
    control = owner.jobs._controls().get(original.control_id)
    if (
        not isinstance(control, dict)
        or control.get("capture") is not True
        or control.get("valid") is not True
        or owner.jobs._chat_veto(original.control_id)
    ):
        raise _RetryUnavailable(
            "original-control-off", "Original controller capture veto"
        )
    return mode, destinations


def _recovery_scope(owner: CaptureService, record: _Record, location: str) -> RootScope:
    """Select current protected destinations independently of the historical job."""
    mode, destinations = _recovery_targets(owner, record, location)
    original = record.envelope
    for token, control_id in owner.jobs._scope_controls.items():
        if control_id == original.control_id:
            scope = RootScope(token)
            # A Warsaw-day reload retires grants on this still-observed scope.
            # Explicit retry may select the new approved grant for this job.
            if owner._ordinary_controls and owner.authority._root(scope).grant is None:
                owner.authority.register_grant(
                    MemoryCaptureGrant(scope, destinations, owner._article_directory)
                )
            return scope
    scope = owner.authority.register_scope(original.origin.location, mode=mode)
    owner.authority.register_grant(
        MemoryCaptureGrant(scope, destinations, owner._article_directory)
    )
    return scope


def client_recovery(
    owner: CaptureService,
    client: _DeliveryClient,
    value: dict[str, object],
    job_ids: tuple[str, ...],
    cursor: dict[str, int],
) -> dict[str, JSONValue] | RetryDispatch:
    """Read, preview, or confirm exactly one job from the authenticated TUI.

    The caller holds the owner lock and has verified the client and current
    read context. An approval is consumed before checking current authority;
    stale or ineligible requests deny without applying.
    """
    if owner._registry is None or client.context is None:
        raise CaptureDenied("Approved registry recovery required")
    if value["command"] == "pending-captures":
        return {**pending_captures(owner, job_ids), **cursor}
    location = owner._context(client.context).origin.location
    try:
        return _client_retry(owner, client, value, job_ids, cursor, location)
    except _RetryUnavailable as error:
        return {"status": "retry-unavailable", "reason": error.reason, **cursor}
    except CaptureDenied:
        return {"status": "retry-unavailable", **cursor}


def _client_retry(
    owner: CaptureService,
    client: _DeliveryClient,
    value: dict[str, object],
    job_ids: tuple[str, ...],
    cursor: dict[str, int],
    location: str,
) -> dict[str, JSONValue] | RetryDispatch:
    """Validate one preview lifecycle after the caller verifies the TUI read scope."""
    command = value["command"]
    preview = client.retry_preview
    client.retry_preview = None
    if command == "preview-capture-retry":
        job_id = value["job_id"]
        if not isinstance(job_id, str) or job_id not in job_ids:
            raise CaptureDenied("Current checkout accepted job required")
        record = owner.jobs._read_record(job_id)
        if record.cursor == len(record.envelope.files):
            raise _RetryUnavailable("already-applied", "Job has no remaining files")
        _recovery_targets(owner, record, location)
        confirmation = secrets.token_urlsafe(32)
        client.retry_preview = RetryPreview(
            confirmation,
            job_id,
            record.cursor,
            record.intent,
            client.generation,
            owner.jobs._integer("revision"),
            monotonic() + 60,
        )
        return {
            "status": "retry-preview",
            "confirmation": confirmation,
            **_progress(job_id, record),
            **cursor,
        }
    if (
        preview is None
        or value["confirmation"] != preview.confirmation
        or preview.generation != client.generation
        or monotonic() >= preview.expires
        or preview.job_id not in job_ids
    ):
        raise _RetryUnavailable(
            "stale-confirmation", "Current retry confirmation required"
        )
    if command == "dismiss-capture-retry":
        return {"status": "dismissed", **cursor}
    record = owner.jobs._read_record(preview.job_id)
    if (record.cursor, record.intent, owner.jobs._integer("revision")) != (
        preview.cursor,
        preview.intent,
        preview.revision,
    ):
        raise _RetryUnavailable(
            "stale-confirmation", "Retry preview changed before confirmation"
        )
    scope = _recovery_scope(owner, record, location)
    authorize_retry(owner, owner.control_capability, preview.job_id, scope)
    return RetryDispatch(owner, preview.job_id, cursor)


def recovery_command(
    owner: CaptureService, value: object
) -> dict[str, JSONValue] | None:
    """Dispatch authenticated review and recovery, or decline an unrelated command.

    The caller authenticates the protected control channel first. Recovery uses
    an operator-selected location. Chat review also verifies the native root.
    Selection, policy, and receipt errors propagate.
    """
    if not isinstance(value, dict):
        return None
    command = value.get("command")
    if command not in (
        "capture-health",
        "capture-review",
        "capture-status",
        "pending-captures",
        "retry-capture",
    ):
        return None
    expected = {"command", "location"}
    if command == "retry-capture":
        expected.add("job_id")
    elif command in ("capture-review", "capture-status"):
        expected.add("session_id")
    location = value.get("location")
    if set(value) != expected or not isinstance(location, str):
        raise CaptureDenied("Exact operator recovery selector required")
    with owner.authority._lock:
        owner._human(owner.control_capability)
        registry = owner._registry
        if registry is None:
            raise CaptureDenied("Approved registry recovery required")
        grant = registry.require_capture()
        grant.require_scope(
            location=location,
            destinations=grant.destinations[:1],
            mode="work-plan",
            day=datetime.now(owner._timezone).date(),
            allow_worktrees=registry._allow_worktrees,
            excluded=registry._excluded_worktree_roots(),
        )
        jobs = owner.jobs
        actor = registry.selection.actor_id
        if command == "capture-health":
            return _capture_health(owner, location, actor)
        if command in ("capture-review", "capture-status"):
            session_id = value["session_id"]
            if not isinstance(session_id, str):
                raise CaptureDenied("Native review session ID required")
            read = _capture_review if command == "capture-review" else _capture_status
            return read(owner, session_id, location, actor)
        if command == "pending-captures":
            ids = _scoped_job_ids(owner, location, actor)
            return pending_captures(owner, ids)
        job_id = value["job_id"]
        if not isinstance(job_id, str):
            raise CaptureDenied("Accepted job ID required")
        record = jobs._read_record(job_id)
        if not _job_matches_location(owner, record, location, actor):
            raise CaptureDenied("Job belongs to a different recovery scope")
        if record.cursor == len(record.envelope.files):
            return {"status": "already-applied", **_progress(job_id, record)}
        scope = _recovery_scope(owner, record, location)
        authorize_retry(owner, owner.control_capability, job_id, scope)
    # The regular writer must own the lock separately for each file commit.
    return RetryDispatch(owner, job_id).run()
