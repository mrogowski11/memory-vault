"""Bounded durable ROOT DELTA INPUT, not completed proposals or accepted jobs.

The service supplies direct native observations, never worker JSON. Retained
evidence cannot restore grants/native registrations or manufacture a fresh source
after producer loss. Only genuine durable job receipts advance application counts.
"""

import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
from typing import Literal, cast

from ..capture_authority import CaptureDenied, CheckpointAuthority
from ..native_capture import NativeMessage, NativeOrigin, NativeSpan, RootDelta
from ..native_history import MAX_BATCHES, Coverage
from ..support import JSONValue
from .common import _SECRET
from .jobs import JobAccess, OwnerUnavailable, inspect_job, select_job_ids

_HASH = re.compile(r"[a-f0-9]{64}\Z")
_MAX_RECORD = 131072

type PendingReason = Literal["proposal-rejected", "timed-out", "analysis-failed"]


def _json(value: object) -> str:
    """Encode canonical primitives; invalid/nonfinite values raise ValueError."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _hash(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def _object(value: object, fields: set[str]) -> dict[str, object]:
    """Return exact closed object; malformed private state denies."""
    if not isinstance(value, dict) or set(value) != fields:
        raise OwnerUnavailable("Invalid input record")
    return cast(dict[str, object], value)


def _text(value: object, bound: int = 4096) -> str:
    """Return bounded nonempty text; invalid private state denies without echo."""
    if not isinstance(value, str) or not value or len(value.encode()) > bound:
        raise OwnerUnavailable("Invalid input text")
    return value


def _time(value: object) -> datetime:
    """Return aware ISO host/native time; malformed timestamps deny."""
    result = datetime.fromisoformat(_text(value, 64))
    if result.tzinfo is None or result.utcoffset() is None:
        raise OwnerUnavailable("Aware input time required")
    return result


def _safe_evidence(value: object, depth: int = 0) -> None:
    """Reject known credential-shaped JSON evidence, not a generic DLP guarantee."""
    if depth > 32:
        raise CaptureDenied("Input evidence nesting bound")
    if isinstance(value, str) and _SECRET.search(value):
        raise CaptureDenied("Unsafe input evidence")
    if isinstance(value, dict):
        for key, item in value.items():
            if _SECRET.search(f"{key}:"):
                raise CaptureDenied("Unsafe input evidence field")
            _safe_evidence(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _safe_evidence(item, depth + 1)


@dataclass(frozen=True)
class CheckpointResult:
    """Durable input status with independently inspected job application counts."""

    checkpoint_id: str
    status: Literal[
        "checkpointed",
        "checked-no-change",
        "accepted",
        "applied",
        "pending",
        "failed",
        "partial",
    ]
    durable: bool = True
    job_id: str | None = None
    application_cursor: int = 0
    coverage: Coverage | None = None


class RootSpanCoverage:
    """Opaque live issuer receipt, not serializable provenance/grant/JSON proof."""


@dataclass(frozen=True)
class AnalysisInput:
    """NEW evidence projection; prior refs mean admitted input, never applied work."""

    kind: Literal["root-delta", "native-preloss-span"]
    in_flight: bool
    messages: tuple[NativeMessage, ...]
    prior_input_refs: tuple[str, ...] = ()
    coverage: Coverage | None = None


@dataclass(frozen=True)
class _SpanState:
    """Exact acknowledged native projection, not an authentication claim from disk."""

    lease: CheckpointAuthority
    span: NativeSpan
    checkpoint_id: str
    recorded_at: datetime
    projection: str


class CheckpointStore:
    """Host input ledger sharing the exclusive JobAccess lock/lifetime and guards.

    Use open_checkpoints. No capture grant, scope token or native cursor is stored.
    Historical reads are host-only; the service independently scopes each reader.
    """

    def __init__(self, jobs: JobAccess, *, max_inputs: int, max_bytes: int) -> None:
        """Open fixed inputs.json under jobs; invalid/private/corrupt state denies.

        max_inputs is 1..512 retained records, max_bytes 128 KiB..16 MiB including
        encoded evidence. Returns None. OSError/ValueError propagate. No cleanup.
        """
        if (
            type(max_inputs) is not int
            or not 1 <= max_inputs <= 512
            or type(max_bytes) is not int
            or not _MAX_RECORD <= max_bytes <= 16 * 1024**2
        ):
            raise ValueError("Invalid input capacity")
        self.jobs = jobs
        self._max_inputs = max_inputs
        self._max_bytes = max_bytes
        self._path = jobs._state / "inputs.json"
        self._identity: tuple[int, int] | None = None
        self._records: dict[str, dict[str, object]] = {}
        self._pending_reasons: dict[str, PendingReason] = {}
        self._live_leases: dict[str, CheckpointAuthority] = {}
        self._ordinary_admissions: dict[str, tuple[CheckpointAuthority, str]] = {}
        self._coverage: dict[RootSpanCoverage, _SpanState] = {}
        with jobs.authority._lock:
            jobs._guard()
            if jobs.authority._checkpoint_store is not None:
                raise OwnerUnavailable("Input store already attached")
            if self._path.exists():
                self._guard()
                self._load()
                self._identity = jobs.authority._identity(self._path)
            # One in-process instance; the same JobAccess lifetime owns the file.
            jobs.authority._checkpoint_store = self

    def _load(self) -> None:
        """Load closed checksummed primitives, never authority; errors propagate."""
        value = self.jobs._read_json(self._path)
        wrapper = _object(value, {"data", "sha256"})
        data = _object(wrapper["data"], {"version", "kind", "records"})
        if (
            type(data["version"]) is not int
            or (data["version"], data["kind"])
            not in ((1, "root-delta-input-v1"), (2, "root-delta-input-v2"))
            or wrapper["sha256"] != _hash(_json(data))
            or not isinstance(data["records"], dict)
        ):
            raise OwnerUnavailable("Invalid input ledger")
        records = cast(dict[str, object], data["records"])
        if (
            len(records) > self._max_inputs
            or self._path.stat().st_size > self._max_bytes
        ):
            raise OwnerUnavailable("Input capacity exceeded")
        snapshot: dict[str, dict[str, object]] = {}
        for key, value in records.items():
            span_record = (
                isinstance(value, dict)
                and value.get("kind") == "native-preloss-span-v1"
            )
            if span_record:
                record = _object(
                    value,
                    {
                        "kind",
                        "origin",
                        "active_first_id",
                        "structural_ids",
                        "structural_hashes",
                        "seen_completed_boundary",
                        "compaction_id",
                        "messages",
                        "identity",
                        "recorded_at",
                        "in_flight",
                        "checked",
                        "job_id",
                    },
                )
                self._validate_span(key, record)
                snapshot[key] = record
                continue
            record = _object(
                value,
                {
                    "origin",
                    "after",
                    "through",
                    "identity",
                    "messages",
                    "recorded_at",
                    "checked",
                    "job_id",
                    *(
                        {"coverage"}
                        if isinstance(value, dict) and "coverage" in value
                        else set()
                    ),
                },
            )
            self._validate(key, record)
            snapshot[key] = record
        # A failed row rejects the WHOLE load without changing any cached entry.
        # A successful load replaces the snapshot, including removed records.
        self._records = snapshot
        self._pending_reasons = {
            key: reason
            for key, reason in self._pending_reasons.items()
            if key in snapshot
        }

    def _refresh(self) -> None:
        """Read current complete private snapshot; malformed/unsafe state denies."""
        self._guard()
        if self._path.exists():
            self._load()

    @staticmethod
    def _validate(
        key: str, record: dict[str, object], *, max_messages: int = 64
    ) -> None:
        """Check complete input closure/bounds; never create native/grant handles."""
        origin_fields = {
            "root_id",
            "location",
            "native_created_at",
            "lifecycle_id",
            "incarnation",
            "actor_id",
        }
        original = record["origin"]
        if isinstance(original, dict) and "birth_id" in original:
            origin_fields.add("birth_id")
            birth = original["birth_id"]
            if not isinstance(birth, str) or len(birth.encode()) > 256:
                raise OwnerUnavailable("Invalid historical birth provenance")
        # Exact legacy six-field input is historical evidence only. Never invent
        # a birth or restore a current native/grant binding from either version.
        origin = _object(original, origin_fields)
        for field in ("root_id", "location", "lifecycle_id", "incarnation"):
            _text(origin[field])
        actor = origin["actor_id"]
        if not isinstance(actor, str) or len(actor.encode()) > 64:
            raise OwnerUnavailable("Invalid original actor")
        _time(origin["native_created_at"])
        _time(record["recorded_at"])
        _text(record["through"], 256)
        if record["after"] is not None:
            _text(record["after"], 256)
        if not isinstance(record["identity"], str) or not _HASH.fullmatch(
            record["identity"]
        ):
            raise OwnerUnavailable("Invalid input identity")
        if key != _hash(_json({"origin": origin, "identity": record["identity"]})):
            raise OwnerUnavailable("Input identity mismatch")
        messages = record["messages"]
        CheckpointStore._coverage_fields(record)
        if not isinstance(messages, list) or len(messages) > max_messages:
            raise OwnerUnavailable("Invalid bounded input evidence")
        ids: set[str] = set()
        total = 0
        for item in messages:
            message = _object(item, {"message_id", "role", "recorded_at", "canonical"})
            identity = _text(message["message_id"], 256)
            if identity in ids or message["role"] not in ("user", "assistant"):
                raise OwnerUnavailable("Invalid original message")
            ids.add(identity)
            _time(message["recorded_at"])
            canonical = _text(message["canonical"], 32768)
            _safe_evidence(json.loads(canonical))
            total += len(canonical.encode())
        if (
            total > 32768
            or type(record["checked"]) is not bool
            or (
                record["job_id"] is not None
                and (
                    not isinstance(record["job_id"], str)
                    or not _HASH.fullmatch(record["job_id"])
                )
            )
            or (record["checked"] is True and record["job_id"] is not None)
            or len(_json(record).encode()) > _MAX_RECORD
        ):
            raise OwnerUnavailable("Invalid input bounds/state")

    @staticmethod
    def _coverage_fields(record: dict[str, object]) -> Coverage | None:
        """Decode optional partial history metadata; old records are unchanged."""
        if "coverage" not in record:
            return None
        coverage = _object(record["coverage"], {"batch", "total", "omitted"})
        batch, total, omitted = (coverage[k] for k in ("batch", "total", "omitted"))
        if not all(type(value) is int for value in (batch, total, omitted)):
            raise OwnerUnavailable("Invalid partial input coverage")
        first, count, missing = cast(tuple[int, int, int], (batch, total, omitted))
        if not 1 <= first <= count <= MAX_BATCHES or not 0 <= missing <= 65536:
            raise OwnerUnavailable("Invalid partial input coverage")
        return Coverage(first, count, missing)

    def _save(self, records: dict[str, dict[str, object]]) -> None:
        """Durably replace input state; failed/uncertain writes block owner."""
        data = {"version": 2, "kind": "root-delta-input-v2", "records": records}
        size = len(_json({"data": data, "sha256": _hash(_json(data))}).encode())
        if len(records) > self._max_inputs or size > self._max_bytes:
            raise CaptureDenied("Input capacity exceeded")
        try:
            self.jobs._atomic(self._path, data)
        except (OSError, ValueError):
            self.jobs._blocked = True
            raise
        self._records = records
        self._identity = self.jobs.authority._identity(self._path)

    @staticmethod
    def _validate_span(key: str, record: dict[str, object]) -> None:
        """Validate pre-loss history; loading never issues coverage."""
        origin = _object(
            record["origin"],
            {
                "root_id",
                "location",
                "native_created_at",
                "lifecycle_id",
                "incarnation",
                "actor_id",
                "birth_id",
            },
        )
        for name in ("root_id", "location", "lifecycle_id", "incarnation", "birth_id"):
            _text(origin[name])
        _time(origin["native_created_at"])
        _time(record["recorded_at"])
        ids, hashes = record["structural_ids"], record["structural_hashes"]
        if (
            not isinstance(ids, list)
            or not 1 <= len(ids) <= 128
            or not isinstance(hashes, list)
            or len(ids) != len(hashes)
            or len(set(ids)) != len(ids)
            or record["active_first_id"] != ids[0]
            or record["compaction_id"] not in ids
            or record["in_flight"] is not True
        ):
            raise OwnerUnavailable("Invalid full native span structure")
        for identity, digest in zip(ids, hashes, strict=True):
            _text(identity, 256)
            if not isinstance(digest, str) or not _HASH.fullmatch(digest):
                raise OwnerUnavailable("Invalid span structural hash")
        if len(_json(record).encode()) > _MAX_RECORD:
            raise OwnerUnavailable("Span record capacity exceeded")
        # Reuse evidence/time/origin/key closure without inventing an idle boundary.
        projected = {
            "origin": origin,
            "after": record["seen_completed_boundary"],
            "through": record["compaction_id"],
            "identity": record["identity"],
            "messages": record["messages"],
            "recorded_at": record["recorded_at"],
            "checked": record["checked"],
            "job_id": record["job_id"],
        }
        CheckpointStore._validate(key, projected, max_messages=128)

    def admit_span(
        self, lease: CheckpointAuthority, span: NativeSpan, *, recorded_at: datetime
    ) -> tuple[CheckpointResult, RootSpanCoverage]:
        """Durably admit actual full pre-loss span and THEN issue live opaque coverage.

        lease is current independent scope; span comes directly from native observer.
        Returns input ACK plus exact issuer object after file AND parent fsync.
        No successful idle/job/application meaning. Capacity/provenance/state/I/O
        errors deny without coverage; no grants/cursors/receipts restored on restart.
        """
        with self.jobs.authority._lock:
            scope = self.jobs.authority.check_checkpoint(lease)
            if (
                span.scope != scope
                or self.jobs.authority._root(scope).location != span.origin.location
                or not span.origin.birth_id
            ):
                raise CaptureDenied("Current original span scope required")
            self._refresh()
            self._check_acknowledged(lease)
            origin = asdict(span.origin)
            origin["native_created_at"] = span.origin.native_created_at.isoformat()
            key = _hash(_json({"origin": origin, "identity": span.identity}))
            record = self._span_record(span, recorded_at)
            self._validate_span(key, record)
            if key in self._records:
                old = self._records[key]
                if any(
                    old[field] != record[field]
                    for field in record
                    if field != "recorded_at"
                ):
                    raise CaptureDenied("Conflicting span coverage identity")
            else:
                self._save({**self._records, key: record})
            for receipt, registered in self._coverage.items():
                if (
                    registered.lease == lease
                    and registered.span is span
                    and registered.checkpoint_id == key
                ):
                    self.verify_span_coverage(receipt, span)
                    return self.inspect(key), receipt
            if len(self._coverage) >= self._max_inputs:
                raise CaptureDenied("Span issuer capacity exceeded")
            receipt = RootSpanCoverage()
            acknowledged = self._records[key]
            self._coverage[receipt] = _SpanState(
                lease,
                span,
                key,
                _time(acknowledged["recorded_at"]),
                self._span_projection(acknowledged),
            )
            self._live_leases[key] = lease
            self.jobs.authority.pin_checkpoint_scope(lease)
            return self.inspect(key), receipt

    @staticmethod
    def _span_record(span: NativeSpan, recorded_at: datetime) -> dict[str, object]:
        """Project full original native span, never scope/grant/cursor handles."""
        origin = asdict(span.origin)
        origin["native_created_at"] = span.origin.native_created_at.isoformat()
        return {
            "kind": "native-preloss-span-v1",
            "origin": origin,
            "active_first_id": span.active_first_id,
            "structural_ids": list(span.structural_ids),
            "structural_hashes": list(span.structural_hashes),
            "seen_completed_boundary": span.seen_completed_boundary,
            "compaction_id": span.compaction_id,
            "messages": [
                {**asdict(m), "recorded_at": m.recorded_at.isoformat()}
                for m in span.messages
            ],
            "identity": span.identity,
            "recorded_at": recorded_at.isoformat(),
            "in_flight": span.in_flight,
            "checked": False,
            "job_id": None,
        }

    @staticmethod
    def _span_projection(record: dict[str, object]) -> str:
        """Freeze original fields, excluding mutable analysis/job state."""
        return _json(
            {
                key: value
                for key, value in record.items()
                if key not in ("checked", "job_id")
            }
        )

    def verify_span_coverage(self, receipt: object, span: NativeSpan) -> None:
        """Verify exact opaque LIVE durable full span under SAME current owner lock.

        receipt must be this issuer's actual object and span its exact native object.
        All structural IDs/hashes/origin and current scope/epochs are rechecked.
        CaptureDenied/OwnerUnavailable/OSError reject fake/copy/off/stale/restart or
        missing/corrupt persisted records; no JSON shape restores authenticity.
        """
        with self.jobs.authority._lock:
            self._guard()
            if (
                not isinstance(receipt, RootSpanCoverage)
                or receipt not in self._coverage
            ):
                raise CaptureDenied("Opaque durable span coverage required")
            registered = self._coverage[receipt]
            if (
                registered.span is not span
                or self.jobs.authority.check_checkpoint(registered.lease) != span.scope
            ):
                raise CaptureDenied("Original current span coverage required")
            self._load()
            record = self._records.get(registered.checkpoint_id)
            if (
                record is None
                or record.get("kind") != "native-preloss-span-v1"
                or self._span_projection(record) != registered.projection
                or self._span_projection(
                    self._span_record(span, registered.recorded_at)
                )
                != registered.projection
            ):
                raise CaptureDenied("Exact full durable span coverage required")
            self._check_acknowledged(registered.lease)

    def _check_acknowledged(self, lease: CheckpointAuthority) -> None:
        """Check lease's complete acknowledged projection in the refreshed snapshot.

        Called under the shared owner lock, after current authority and disk checks.
        Missing/changed original rows raise CaptureDenied, not renewed coverage.
        Mutable analysis/job status remains independent of immutable input coverage.
        """
        for key, (prior_lease, projection) in self._ordinary_admissions.items():
            if prior_lease != lease:
                continue
            acknowledged = self._records.get(key)
            if (
                acknowledged is None
                or self._span_projection(acknowledged) != projection
            ):
                raise CaptureDenied("Exact acknowledged ordinary input required")
        for prior in self._coverage.values():
            if prior.lease != lease:
                continue
            acknowledged = self._records.get(prior.checkpoint_id)
            if (
                acknowledged is None
                or self._span_projection(acknowledged) != prior.projection
            ):
                raise CaptureDenied("Exact acknowledged durable span required")

    def retire_coverage(self, lease: CheckpointAuthority) -> None:
        """Expire live issuer capabilities on registration retirement; retain all input.

        lease is the host's original current/stale input lease. Returns None.
        No grants/files/records deleted or restored; owner/lifetime errors deny.
        """
        with self.jobs.authority._lock:
            self._guard()
            for receipt, registered in tuple(self._coverage.items()):
                if registered.lease == lease:
                    del self._coverage[receipt]

    def _guard(self) -> None:
        """Check shared owner plus private current input file; denial propagates."""
        self.jobs._guard()
        if self._path.is_symlink() or (
            self._identity is not None
            and (
                not self._path.exists()
                or self.jobs.authority._identity(self._path) != self._identity
            )
        ):
            self.jobs._blocked = True
            raise OwnerUnavailable("Input ledger lifetime changed")
        if self._path.exists():
            info = self._path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                self.jobs._blocked = True
                raise OwnerUnavailable("Unsafe input ledger")

    def admit(
        self,
        lease: CheckpointAuthority,
        origin: NativeOrigin,
        delta: RootDelta,
        *,
        recorded_at: datetime,
    ) -> CheckpointResult:
        """Durably admit actual bounded delta under CURRENT lease; return input ACK.

        Host-only origin/delta must come directly from the same service observer.
        CaptureDenied rejects absent/stale authority, provenance or capacity before
        admission. OSError/ValueError propagate without a successful ACK. No note
        writes, proposal acceptance, truncation, cleanup or application coverage.
        """
        with self.jobs.authority._lock:
            scope = self.jobs.authority.check_checkpoint(lease)
            if self.jobs.authority._root(scope).location != origin.location:
                raise CaptureDenied("Input outside original scope")
            if delta.scope != scope or (
                delta.root_id,
                delta.location,
                delta.incarnation,
            ) != (origin.root_id, origin.location, origin.incarnation):
                raise CaptureDenied("Input origin mismatch")
            self._refresh()
            provenance = asdict(origin)
            provenance["native_created_at"] = origin.native_created_at.isoformat()
            key = _hash(_json({"origin": provenance, "identity": delta.identity}))
            record: dict[str, object] = {
                "origin": provenance,
                "after": delta.after,
                "through": delta.through,
                "identity": delta.identity,
                "messages": [
                    {**asdict(m), "recorded_at": m.recorded_at.isoformat()}
                    for m in delta.messages
                ],
                "recorded_at": recorded_at.isoformat(),
                "checked": not delta.messages and delta.coverage is None,
                "job_id": None,
            }
            if delta.coverage:
                record["coverage"] = asdict(delta.coverage)
            self._validate(key, record)
            if key not in self._records:
                for existing in self._records.values():
                    if (
                        existing["origin"] == provenance
                        and existing.get("through") == delta.through
                    ):
                        prior = self._coverage_fields(existing)
                        if (
                            prior is None
                            or delta.coverage is None
                            or prior.batch == delta.coverage.batch
                            or (prior.total, prior.omitted)
                            != (delta.coverage.total, delta.coverage.omitted)
                            or existing.get("after") != delta.after
                        ):
                            raise CaptureDenied("Conflicting input boundary")
                if (
                    delta.coverage
                    and delta.coverage.batch > 1
                    and not any(
                        previous["origin"] == provenance
                        and previous.get("through") == delta.through
                        and (coverage := self._coverage_fields(previous)) is not None
                        and coverage.batch == delta.coverage.batch - 1
                        for previous in self._records.values()
                    )
                ):
                    raise CaptureDenied("Missing preceding partial input batch")
                self._save({**self._records, key: record})
            else:
                existing = self._records[key]
                if any(
                    existing.get(f) != record.get(f)
                    for f in (
                        "origin",
                        "after",
                        "through",
                        "identity",
                        "messages",
                        "coverage",
                    )
                ):
                    raise CaptureDenied("Conflicting repeated input")
            self.jobs.authority.pin_checkpoint_scope(lease)
            self._live_leases[key] = lease
            self._ordinary_admissions[key] = (
                lease,
                self._span_projection(self._records[key]),
            )
            return self.inspect(key)

    def inspect(self, checkpoint_id: str) -> CheckpointResult:
        """Return safe historical input/job status; unknown/closed state denies.

        Application counts derive only from genuine durable public job inspection.
        Capture off/pause does not disable this host-only read.
        """
        with self.jobs.authority._lock:
            self._refresh()
            return self._inspection(checkpoint_id)

    def _inspection(self, checkpoint_id: str) -> CheckpointResult:
        """Inspect refreshed snapshot under common lock; unknown input denies."""
        record = self._records.get(checkpoint_id)
        if record is None:
            raise CaptureDenied("Unknown input")
        coverage = self._coverage_fields(record)
        job_id = record["job_id"]
        if isinstance(job_id, str):
            job = inspect_job(self.jobs, job_id)
            return CheckpointResult(
                checkpoint_id,
                job.status,
                True,
                job_id,
                job.cursor if job.files else 0,
                coverage,
            )
        if coverage is not None and not record["messages"]:
            return CheckpointResult(checkpoint_id, "partial", coverage=coverage)
        return CheckpointResult(
            checkpoint_id,
            "checked-no-change" if record["checked"] else "checkpointed",
            coverage=coverage,
        )

    def list(self) -> tuple[CheckpointResult, ...]:
        """Return bounded sorted historical statuses; owner/private failures deny."""
        with self.jobs.authority._lock:
            self._refresh()
            return tuple(self._inspection(key) for key in sorted(self._records))

    def select(
        self, *, original_project: str, actor_id: str
    ) -> tuple[CheckpointResult, ...]:
        """Select exact historical project AND logical actor after HOST read approval.

        Parameters are independent host observations, never model relevance fields.
        Returns only safe statuses, not evidence/private IDs. Owner errors deny.
        This selector itself is not read authorization and restores no grant.
        """
        with self.jobs.authority._lock:
            self._refresh()
            return tuple(
                self._inspection(key)
                for key, record in sorted(self._records.items())
                if (
                    cast(dict[str, object], record["origin"])["location"],
                    cast(dict[str, object], record["origin"])["actor_id"],
                )
                == (original_project, actor_id)
            )

    def partial_status(self, origin: NativeOrigin) -> tuple[int, int]:
        """Report omitted parts and unapplied/unprocessed batches for this birth."""
        with self.jobs.authority._lock:
            self._refresh()
            return self._partial_status(self._birth_records(origin))

    def mark_pending(self, checkpoint_id: str, reason: PendingReason) -> None:
        """Remember a safe host outcome for a retained input; no disk or note writes."""
        with self.jobs.authority._lock:
            if checkpoint_id in self._records:
                self._pending_reasons[checkpoint_id] = reason

    def session_status(
        self, origin: NativeOrigin, *, enabled: bool
    ) -> tuple[int, int, int, dict[str, JSONValue]]:
        """Return project input count, birth coverage, and latest scoped capture.

        origin is the host-verified read context. Applied paths come only from
        durable job receipts. Pending reasons are advisory for this owner lifetime.
        Missing/corrupt state and I/O errors propagate.
        """
        with self.jobs.authority._lock:
            self._refresh()
            records = self._birth_records(origin)
            omitted, pending = self._partial_status(records)
            count = sum(
                (original["location"], original["actor_id"])
                == (origin.location, origin.actor_id)
                for record in self._records.values()
                if isinstance(original := record["origin"], dict)
            )
            latest = max(
                (
                    key
                    for key, record in records.items()
                    if record["messages"] or record["job_id"] or "coverage" in record
                ),
                key=lambda key: (_time(records[key]["recorded_at"]), key),
                default=None,
            )
            return (
                count,
                omitted,
                pending,
                self._capture_result(records, latest, enabled),
            )

    def _capture_result(
        self,
        records: dict[str, dict[str, object]],
        checkpoint_id: str | None,
        enabled: bool,
    ) -> dict[str, JSONValue]:
        """Summarize the latest boundary, including its other batches and receipts.

        Records already match the current native birth. Missing or unresolved
        batches stay pending even if another batch saved a file. Receipt read
        errors propagate rather than reporting an unverified save.
        """
        if checkpoint_id is None:
            return {"status": "waiting" if enabled else "off"}
        latest = records[checkpoint_id]
        turn = {checkpoint_id: latest}
        coverage = self._coverage_fields(latest)
        reason = None
        if coverage is not None:
            turn = {
                key: record
                for key, record in records.items()
                if "coverage" in record
                and record["origin"] == latest["origin"]
                and record["through"] == latest["through"]
            }
            if len(turn) < coverage.total:
                reason = "awaiting-acceptance"

        paths: dict[str, None] = {}
        for key, record in turn.items():
            job_id = record["job_id"]
            if isinstance(job_id, str):
                job = inspect_job(self.jobs, job_id)
                paths.update(dict.fromkeys(file.ref.path for file in job.files))
                if job.status != "applied":
                    reason = "not-applied"
            elif not record["checked"] and reason in (None, "awaiting-acceptance"):
                reason = self._pending_reasons.get(key) or "awaiting-acceptance"

        if reason is not None:
            pending: dict[str, JSONValue] = {"status": "pending", "reason": reason}
            if paths:
                pending["paths"] = list(paths)
            return pending
        if paths:
            return {"status": "applied", "paths": list(paths)}
        return {"status": "no-change"}

    def _birth_records(self, origin: NativeOrigin) -> dict[str, dict[str, object]]:
        """Match one observed birth independently of its current registration nonce."""
        expected = asdict(origin)
        expected["native_created_at"] = origin.native_created_at.isoformat()
        del expected["incarnation"]
        return {
            key: record
            for key, record in self._records.items()
            if all(
                cast(dict[str, object], record["origin"]).get(k) == v
                for k, v in expected.items()
            )
        }

    def _partial_status(self, records: dict[str, dict[str, object]]) -> tuple[int, int]:
        """Count partial bounds for one refreshed birth; conflicting coverage denies."""
        turns: dict[str, tuple[Coverage, int]] = {}
        for key, record in records.items():
            coverage = self._coverage_fields(record)
            if coverage is None:
                continue
            boundary = _text(record["through"], 256)
            prior = turns.get(boundary)
            if prior is not None and (prior[0].total, prior[0].omitted) != (
                coverage.total,
                coverage.omitted,
            ):
                raise OwnerUnavailable("Conflicting partial input coverage")
            finished = self._inspection(key).status in ("applied", "checked-no-change")
            turns[boundary] = coverage, (prior[1] if prior else 0) + int(finished)
        return (
            sum(coverage.omitted for coverage, _ in turns.values()),
            sum(coverage.total - finished for coverage, finished in turns.values()),
        )

    def evidence(self, checkpoint_id: str) -> tuple[NativeMessage, ...]:
        """Return exact bounded original evidence to HOST only; unknown input denies.

        This does not create a native CompletedSource or authorize any new work.
        """
        with self.jobs.authority._lock:
            self.inspect(checkpoint_id)
            messages = cast(
                list[dict[str, object]], self._records[checkpoint_id]["messages"]
            )
            return tuple(
                NativeMessage(
                    _text(m["message_id"]),
                    _text(m["role"]),
                    _time(m["recorded_at"]),
                    _text(m["canonical"], 32768),
                )
                for m in messages
            )

    def analysis_input(
        self, lease: CheckpointAuthority, origin: NativeOrigin, checkpoint_id: str
    ) -> AnalysisInput:
        """Return exact new live input, dedup only original ordinary admitted messages.

        lease/origin are independently selected CURRENT host registration, never
        caller relevance/JSON grant. Full span ledger/issuer evidence stays immutable.
        Compare actual message ID AND full immutable canonical/role/time digest,
        SAME complete origin/incarnation/project/actor and SAME admission lease.
        Prior pending inputs remain pending. No application/checked receipt is minted.
        Wrong/stale/source/durable-snapshot/corrupt/capacity state denies.
        """
        with self.jobs.authority._lock:
            self.jobs.authority.check_checkpoint(lease)
            self._refresh()
            record = self._records.get(checkpoint_id)
            expected_origin = asdict(origin)
            expected_origin["native_created_at"] = origin.native_created_at.isoformat()
            if (
                record is None
                or self._live_leases.get(checkpoint_id) != lease
                or record["origin"] != expected_origin
            ):
                raise CaptureDenied("Exact live original analysis input required")
            kind = record.get("kind")
            full = self.evidence(checkpoint_id)
            if kind != "native-preloss-span-v1":
                registered = self._ordinary_admissions.get(checkpoint_id)
                if registered is None or registered != (
                    lease,
                    self._span_projection(record),
                ):
                    raise CaptureDenied("Exact durable ordinary admission required")
                return AnalysisInput(
                    "root-delta", False, full, coverage=self._coverage_fields(record)
                )
            issued = next(
                (
                    receipt
                    for receipt, state in self._coverage.items()
                    if state.lease == lease and state.checkpoint_id == checkpoint_id
                ),
                None,
            )
            if issued is None:
                raise CaptureDenied("Actual live span issuer required for analysis")
            state = self._coverage[issued]
            self.verify_span_coverage(issued, state.span)
            covered: dict[str, tuple[str, str]] = {}
            for prior_id, (
                prior_lease,
                projection,
            ) in self._ordinary_admissions.items():
                previous = self._records.get(prior_id)
                if (
                    prior_lease != lease
                    or previous is None
                    or previous["origin"] != expected_origin
                    or "coverage" in previous
                ):
                    continue
                if self._span_projection(previous) != projection:
                    raise CaptureDenied("Prior admitted immutable evidence changed")
                for message in cast(list[dict[str, object]], previous["messages"]):
                    message_id = _text(message["message_id"], 256)
                    digest = _hash(_json(message))
                    existing = covered.get(message_id)
                    if existing is not None and existing[0] != digest:
                        raise CaptureDenied(
                            "Conflicting admitted native message identity"
                        )
                    covered[message_id] = digest, prior_id
            messages: list[NativeMessage] = []
            refs: set[str] = set()
            for message in full:
                old = covered.get(message.message_id)
                current = _hash(
                    _json(
                        {
                            **asdict(message),
                            "recorded_at": message.recorded_at.isoformat(),
                        }
                    )
                )
                if old is None:
                    messages.append(message)
                elif old[0] != current:
                    raise CaptureDenied("Native ID with changed canonical evidence")
                else:
                    refs.add(old[1])
            return AnalysisInput(
                "native-preloss-span", True, tuple(messages), tuple(sorted(refs))
            )

    def checked_no_change(
        self, lease: CheckpointAuthority, checkpoint_id: str
    ) -> CheckpointResult:
        """Record bounded analysis with no useful change; never write a trivial note.

        Current lease required; unknown/already accepted input denies. I/O failures
        block the owner. No application coverage is created by this host ACK.
        """
        with self.jobs.authority._lock:
            self.jobs.authority.check_checkpoint(lease)
            self.inspect(checkpoint_id)
            if self._live_leases.get(checkpoint_id) != lease:
                raise CaptureDenied("Live original input lease required")
            record = self._records[checkpoint_id]
            if record["job_id"] is not None:
                raise CaptureDenied("Input already linked")
            self._save({**self._records, checkpoint_id: {**record, "checked": True}})
            return self.inspect(checkpoint_id)

    def link_job(self, checkpoint_id: str, job_id: str) -> CheckpointResult:
        """Link host-accepted exact original project/actor job; never accept by label.

        The service supplies its actual accept_job result, not worker IDs. Historical
        accepted jobs survive producer loss; unaccepted inputs retain no such right.
        Unknown/unaccepted/mismatched/relinked input denies; I/O errors propagate.
        """
        with self.jobs.authority._lock:
            self.inspect(checkpoint_id)
            record = self._records[checkpoint_id]
            origin = cast(dict[str, object], record["origin"])
            if (
                record["checked"]
                or record["job_id"] not in (None, job_id)
                or job_id
                not in select_job_ids(
                    self.jobs,
                    original_project=_text(origin["location"]),
                    actor_id=cast(str, origin["actor_id"]),
                )
                or not inspect_job(self.jobs, job_id).accepted
            ):
                raise CaptureDenied("Accepted input job binding required")
            self._save({**self._records, checkpoint_id: {**record, "job_id": job_id}})
            return self.inspect(checkpoint_id)


def open_checkpoints(
    jobs: JobAccess, *, max_inputs: int = 256, max_bytes: int = 8 * 1024**2
) -> CheckpointStore:
    """Open fixed private durable inputs under existing exclusive jobs owner.

    jobs is HOST-only, max_inputs 1..512, max_bytes 128 KiB..16 MiB. Returns a store
    sharing jobs' lifetime. ValueError/OSError/CaptureDenied reject configuration,
    corrupt/private/capacity/duplicate-owner state. No grants restored or files deleted.
    """
    return CheckpointStore(jobs, max_inputs=max_inputs, max_bytes=max_bytes)
