"""Read-only review and host-attested local delivery, never capture authority.

Administrative handles are normal-host-trust objects, not worker JSON schemas.
The native integration must verify current audience and actual client delivery.
This module has no resolution, retry, control, network or note-writing API.
"""

import fcntl
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from threading import RLock
from types import TracebackType
from typing import Literal
from zoneinfo import ZoneInfo

from ..capture_authority import CaptureDenied
from .adapters import _validate_observation_record
from .common import _reference, _text
from .jobs import JobAccess, list_jobs
from .preferences import _events
from .projects import _state
from .publication import FileReceipt
from .recall import (
    NoteRef,
    ReadAccess,
    _denial,
    _document,
    _Index,
    _observation_fields,
    _preference_record,
    _preference_status,
    _strings,
)

type CandidateStatus = Literal["pending", "provisional", "disputed"]
type Domain = Literal["preference", "observation", "project"]


@dataclass(frozen=True)
class ReviewAccess:
    """Host-selected read audience, not a relevance query or write grant.

    read.lexical_roots must be independently read-authorized for the current
    project/actor/context. audience_key is a stable host-verified reader/scope
    association, never an alleged native ID. job_ids are exact opaque accepted
    IDs independently selected by the host from original provenance, never
    native IDs or model claims. select_job_ids matches BOTH exact host-verified
    original_project and actor_id. Empty job_ids excludes jobs. Never deserialize
    this handle from a tool call.
    """

    read: ReadAccess
    audience_key: str
    jobs: JobAccess | None = None
    job_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReviewCandidate:
    """Unresolved domain reference/revision, not a certified claim or resolution."""

    domain: Domain
    status: CandidateStatus
    ref: NoteRef
    revision: str


@dataclass(frozen=True)
class ReviewJob:
    """Historical inspection, not current authority or certification of note bytes."""

    job_id: str
    status: Literal["accepted", "applied", "pending", "failed"]
    accepted: bool
    cursor: int
    file_states: tuple[str, ...]
    applied_refs: tuple[NoteRef, ...]
    historical_receipts: tuple[FileReceipt, ...] = ()


@dataclass(frozen=True)
class ReviewResult:
    """Bounded public items/summary plus fingerprint of the entire scoped backlog.

    omitted counts scoped items excluded by output limits. Invalid inspection
    returns no partial evidence or private exception details.
    """

    status: Literal["ok", "denied", "invalid"]
    candidates: tuple[ReviewCandidate, ...] = ()
    jobs: tuple[ReviewJob, ...] = ()
    summary: str = ""
    fingerprint: str = ""
    omitted: int = 0


def _eligible(access: ReviewAccess) -> bool:
    """Return current host read eligibility without I/O; no authority is inferred."""
    return (
        isinstance(access, ReviewAccess)
        and isinstance(access.read, ReadAccess)
        and _text(access.audience_key, 128)
        and not _denial(access.read)
    )


def _safe_ref(ref: NoteRef) -> bool:
    """Return whether a qualified local ref fits safe literal output; no I/O."""
    return (
        _text(ref.path, 256)
        and _reference(ref.path)
        and not any(c in ref.path + ref.selector for c in "`[]|<>\n\r\x00")
        and not any(ord(c) < 32 or ord(c) == 127 for c in ref.path + ref.selector)
        and (not ref.selector or _text(ref.selector, 128))
    )


def _link(ref: NoteRef) -> str:
    """Render a validated qualified local wikilink; no external lookup or raises."""
    return (
        "[["
        + ref.path.removesuffix(".md")
        + ("#" + ref.selector if ref.selector else "")
        + "]]"
    )


def _walk_error(error: OSError) -> None:
    """Propagate walk error so an unreadable scope never looks like an empty one."""
    raise error


def _candidates(access: ReviewAccess) -> tuple[ReviewCandidate, ...]:
    """Read bounded host-selected Markdown roots; ValueError/OSError fail closed."""
    vault = access.read.vault
    if not vault.is_absolute() or vault.resolve(strict=True) != vault:
        raise ValueError("Invalid vault")
    paths: set[Path] = set()
    directories = 0
    roots = access.read.lexical_roots
    if type(roots) is not tuple or not 1 <= len(roots) <= 16:
        raise ValueError("Invalid roots")
    if access.read.note_scope is not None:
        index = _Index(access.read, note_scope=access.read.note_scope)
        paths.update(
            vault / path for path in index.paths if path.startswith(("wiki/", "dev/"))
        )
        if len(paths) > 256:
            raise ValueError("Review capacity")
        roots = ()
    for root in roots:
        if (
            not isinstance(root, str)
            or not _reference(root + "/Probe.md")
            or root.split("/")[0] not in ("dev", "wiki")
        ):
            raise ValueError("Invalid root")
        target = vault / root
        if target.is_symlink() or target.resolve() != target:
            raise ValueError("Unsafe root")
        if not target.exists():
            continue
        if target.resolve(strict=True) != target or not target.is_dir():
            raise ValueError("Unsafe root")
        for parent, dirs, files in os.walk(
            target, followlinks=False, onerror=_walk_error
        ):
            directories += 1
            if directories > 512:
                raise ValueError("Review directory capacity")
            if any((Path(parent) / d).is_symlink() for d in dirs):
                raise ValueError("Unsafe directory")
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if name.endswith(".md"):
                    paths.add(Path(parent) / name)
                    if len(paths) > 256:
                        raise ValueError("Review capacity")
    result: list[ReviewCandidate] = []
    total = 0
    for path in sorted(paths):
        ref = NoteRef(path.relative_to(vault).as_posix())
        if not _safe_ref(ref) or path.resolve(strict=True) != path:
            raise ValueError("Unsafe note")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Unsafe note type")
            raw = stream.read(1048577)
        total += len(raw)
        if len(raw) > 1048576 or total > 8 * 1048576:
            raise ValueError("Review bytes")
        doc = _document(ref.path, raw)
        kind = doc.fields.get("memory-kind")
        statuses: set[CandidateStatus] = set()
        domain: Domain
        if kind == "preference":
            domain = "preference"
            record = _preference_record(doc)
            try:
                if record is not None:
                    _events(record)  # Decode historical support, never issue authority.
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                record = None
            status, _ = _preference_status(record)
            if status in ("provisional", "disputed"):
                statuses.add(status)
        elif kind == "current-project-state":
            domain = "project"
            for field in _state(doc.text)["fields"]:
                if field["confirmation"] == "proposed":
                    statuses.add("pending")
                elif field["confirmation"] == "disputed":
                    statuses.add("disputed")
            if (
                statuses
                and sum(
                    f.level > 0 and f.heading == "Pending and disputed"
                    for f in doc.fragments
                )
                == 1
            ):
                ref = NoteRef(ref.path, "Pending and disputed")
        elif "technical-observation" in _strings(doc.fields.get("tags")):
            domain = "observation"
            try:
                for fragment in doc.fragments:
                    if fragment.code and fragment.text.startswith("```json\n"):
                        _validate_observation_record(
                            json.loads(
                                fragment.text.removeprefix("```json\n").removesuffix(
                                    "\n```"
                                )
                            )
                        )
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                fields, provisional = {}, True
            else:
                fields, provisional = _observation_fields(doc, doc.fragments)
            if fields.get("confirmation") == "disputed":
                statuses.add("disputed")
            if doc.fields.get("confirmation") == "disputed":
                statuses.add("disputed")
            if provisional:
                statuses.add("provisional")
        else:
            continue
        for status in sorted(statuses):
            result.append(ReviewCandidate(domain, status, ref, doc.revision))
    return tuple(result)


def inspect_review(
    access: ReviewAccess,
    *,
    max_items: int = 20,
    max_bytes: int = 8192,
    unresolved_only: bool = False,
) -> ReviewResult:
    """Return bounded scoped candidates/job history without writes or claim echo.

    access is fresh trusted host read selection; limits are 1..40 items and
    512..8192 UTF-8 summary bytes. Denial precedes any vault/ledger access. Unsafe
    scope, malformed records or I/O failures return invalid without exception text.
    Pause/off do not prevent inspection; no capture grant is required or issued.
    unresolved_only excludes fully applied jobs for daily digest selection; it
    changes neither read eligibility nor original-provenance selection.
    """
    if not _eligible(access):
        return ReviewResult("denied")
    if (
        type(max_items) is not int
        or not 1 <= max_items <= 40
        or type(max_bytes) is not int
        or not 512 <= max_bytes <= 8192
        or type(unresolved_only) is not bool
    ):
        return ReviewResult("invalid")
    try:
        if (
            type(access.job_ids) is not tuple
            or len(access.job_ids) > 4096
            or not all(
                isinstance(job_id, str) and re.fullmatch(r"[a-f0-9]{64}", job_id)
                for job_id in access.job_ids
            )
            or len(set(access.job_ids)) != len(access.job_ids)
        ):
            raise ValueError("Invalid job selection")
        candidates = _candidates(access)
        jobs: list[ReviewJob] = []
        if access.job_ids:
            if (
                access.jobs is None
                or access.jobs.access.vault != access.read.vault
                or _denial(access.jobs.access)
            ):
                raise ValueError("Invalid job owner")
            selected = set(access.job_ids)
            for job in list_jobs(access.jobs):
                if job.job_id not in selected:
                    continue
                if job.job_id is None or not all(_safe_ref(f.ref) for f in job.files):
                    raise ValueError("Unsafe job refs")
                selected.remove(job.job_id)
                if unresolved_only and job.status == "applied":
                    continue
                jobs.append(
                    ReviewJob(
                        job.job_id,
                        job.status,
                        job.accepted,
                        job.cursor,
                        job.file_states,
                        tuple(f.ref for f in job.files),
                        job.files,
                    )
                )
            if selected:
                raise ValueError("Unknown selected job")
        fingerprint = sha256(repr((candidates, jobs)).encode()).hexdigest()
        visible_candidates: list[ReviewCandidate] = []
        visible_jobs: list[ReviewJob] = []
        lines = [
            "Pending memory review. Uncertainty is not confirmation; "
            "job receipts are historical."
        ]
        count = 0
        for candidate in candidates:
            line = f"- {candidate.domain}: {candidate.status} {_link(candidate.ref)}"
            if (
                count < max_items
                and len(("\n".join(lines + [line])).encode()) <= max_bytes - 80
            ):
                lines.append(line)
                visible_candidates.append(candidate)
                count += 1
        for job in jobs:
            line = (
                f"- Job {job.job_id}: {job.status}; "
                f"accepted={job.accepted}; cursor={job.cursor}"
                + "".join(" " + _link(ref) for ref in job.applied_refs)
            )
            if (
                count < max_items
                and len(("\n".join(lines + [line])).encode()) <= max_bytes - 80
            ):
                lines.append(line)
                visible_jobs.append(job)
                count += 1
        omitted = len(candidates) + len(jobs) - count
        if omitted:
            lines.append(f"{omitted} additional scoped items omitted by output bounds.")
        return ReviewResult(
            "ok",
            tuple(visible_candidates),
            tuple(visible_jobs),
            "\n".join(lines),
            fingerprint,
            omitted,
        )
    except (OSError, ValueError, TypeError, RecursionError, CaptureDenied):
        return ReviewResult("invalid")


@dataclass(frozen=True)
class PreparedDigest:
    """Exact bounded preparation, not delivery. Only this owner-issued object binds.

    local_date is the host timezone date; fingerprint covers omitted backlog too.
    The summary can be inspected without creating a durable delivery marker.
    """

    status: Literal["ready", "unchanged", "empty", "denied", "invalid"]
    local_date: str = ""
    fingerprint: str = ""
    summary: str = ""


class LocalDeliveryReceipt:
    """Opaque one-shot normal-host attestation, not proof of native client rendering.

    Issued only by local_delivery_receipt after the trusted integration observes
    actual local delivery. A constructor, copied value or worker boolean is not
    registered and cannot advance cadence. No method sends anything externally.
    """


def _audience(access: ReviewAccess) -> str:
    """Hash fixed host read selection; no native identity inference or exceptions."""
    scope = access.read.note_scope
    key = (
        str(access.read.vault),
        access.audience_key,
        access.read.lexical_roots,
        *((scope,) if scope is not None else ()),
    )
    return sha256(repr(key).encode()).hexdigest()


def _aware(now: datetime) -> bool:
    """Check host instant; return false for naive/non-datetime values; no I/O."""
    return (
        isinstance(now, datetime)
        and now.tzinfo is not None
        and now.utcoffset() is not None
    )


class DigestStore:
    """Exclusive bounded private cadence store; construct via open_digest_store.

    Fixed existing host root only, never a model path. flock/RLock serialize
    cooperating processes/threads. Canonical ancestry, owner/modes, identities,
    O_NOFOLLOW, single links, bounded records and fsync/replace protect normal
    host use. This is not isolation from privileged host code or arbitrary editors.
    """

    def __init__(
        self, access: ReviewAccess, root: Path, timezone: ZoneInfo, surface: str
    ) -> None:
        if not _eligible(access):
            raise CaptureDenied("Verified work read access required")
        if (
            not access.read.vault.is_absolute()
            or access.read.vault.resolve(strict=True) != access.read.vault
            or not access.read.vault.is_dir()
        ):
            raise ValueError("Invalid host vault")
        if (
            not isinstance(timezone, ZoneInfo)
            or not _text(surface, 64)
            or not re.fullmatch(r"[a-z0-9-]+", surface)
        ):
            raise ValueError("Invalid host delivery setup")
        if (
            not root.is_absolute()
            or root.resolve(strict=True) != root
            or root.is_relative_to(access.read.vault)
            or not root.is_dir()
        ):
            raise ValueError("Invalid private digest root")
        if any(p.is_symlink() for p in (root, *root.parents)):
            raise ValueError("Unsafe digest ancestry")
        self._root = root
        self._vault = access.read.vault
        self._vault_identity = self._inode(self._vault.stat())
        self._identity = self._directory_identity()
        self._pid = os.getpid()
        self._closed = False
        self._blocked = False
        self._lock = RLock()
        self._timezone = timezone
        self._surface = surface
        self._prepared: dict[int, tuple[PreparedDigest, str, datetime]] = {}
        self._receipts: dict[
            LocalDeliveryReceipt, tuple[PreparedDigest, str, datetime]
        ] = {}
        self._fd = os.open(
            root / "review.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        try:
            self._file_check(os.fstat(self._fd))
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_identity = self._inode(os.fstat(self._fd))
            self._read()
        except BaseException:
            os.close(self._fd)
            self._closed = True
            raise

    @staticmethod
    def _inode(info: os.stat_result) -> tuple[int, int]:
        """Return device/inode from stat info; no I/O or exceptions."""
        return info.st_dev, info.st_ino

    @staticmethod
    def _file_check(info: os.stat_result) -> None:
        """Check private regular-file stat info; ValueError rejects unsafe bounds."""
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_size > 65536
        ):
            raise ValueError("Unsafe private digest record")

    def _directory_identity(self) -> tuple[int, int]:
        """Return fixed root identity; ValueError/OSError reject unsafe root state."""
        info = self._root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.getuid()
        ):
            raise ValueError("Unsafe private digest root")
        return self._inode(info)

    def _guard(self) -> None:
        """Check owner lifetime/paths/capacity; ValueError/OSError deny stale state."""
        if self._closed or self._blocked or self._pid != os.getpid():
            raise ValueError("Unavailable digest owner")
        if (
            self._vault.resolve(strict=True) != self._vault
            or self._inode(self._vault.stat()) != self._vault_identity
        ):
            raise ValueError("Changed host vault")
        if (
            self._root.resolve(strict=True) != self._root
            or self._directory_identity() != self._identity
        ):
            raise ValueError("Changed digest root")
        lock = (self._root / "review.lock").lstat()
        self._file_check(lock)
        if self._inode(lock) != self._lock_identity:
            raise ValueError("Changed digest lock")
        for count, _ in enumerate(self._root.iterdir(), 1):
            if count > 66:
                raise ValueError("Digest directory capacity")

    def _key(self, audience: str) -> str:
        """Return private audience/timezone/client hash; no I/O or exceptions."""
        return sha256(
            (audience + "\n" + self._timezone.key + "\n" + self._surface).encode()
        ).hexdigest()

    def _read(self) -> dict[str, object]:
        """Return canonical bounded records; ValueError/OSError reject unsafe state."""
        path = self._root / "review-delivery.json"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {}
        with os.fdopen(fd, "rb") as stream:
            self._file_check(os.fstat(stream.fileno()))
            raw = stream.read(65537)
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError, RecursionError):
            raise ValueError("Malformed private delivery state") from None
        if json.dumps(value, sort_keys=True).encode() != raw:
            raise ValueError("Noncanonical delivery state")
        if (
            not isinstance(value, dict)
            or set(value) != {"version", "deliveries"}
            or type(value["version"]) is not int
            or value["version"] != 1
        ):
            raise ValueError("Invalid delivery schema")
        records = value["deliveries"]
        if not isinstance(records, dict) or len(records) > 128:
            raise ValueError("Delivery capacity")
        for key, record in records.items():
            if (
                not isinstance(key, str)
                or not re.fullmatch(r"[a-f0-9]{64}", key)
                or not isinstance(record, dict)
                or set(record) != {"date", "fingerprint"}
            ):
                raise ValueError("Invalid delivery record")
            if (
                not isinstance(record["date"], str)
                or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", record["date"])
                or not isinstance(record["fingerprint"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", record["fingerprint"])
            ):
                raise ValueError("Invalid delivery values")
            datetime.strptime(record["date"], "%Y-%m-%d")
        return records

    def _write(self, records: dict[str, object]) -> None:
        """Atomically fsync bounded records; ValueError/OSError deny without ACK."""
        raw = json.dumps({"version": 1, "deliveries": records}, sort_keys=True).encode()
        if len(records) > 128 or len(raw) > 65536:
            raise ValueError("Delivery capacity")
        self._guard()
        # Validate existing state before replacement; never overwrite damaged state.
        self._read()
        fd, name = tempfile.mkstemp(prefix=".digest-", dir=self._root)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self._guard()
        os.replace(name, self._root / "review-delivery.json")
        parent = os.open(self._root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)

    def __enter__(self) -> "DigestStore":
        self._guard()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Release owner, invalidate ephemeral handles; return None, no deletion.

        Forked children raise ValueError and cannot release the parent's owner.
        """
        with self._lock:
            if self._pid != os.getpid():
                raise ValueError("Inherited digest owner")
            if not self._closed:
                self._closed = True
                self._prepared.clear()
                self._receipts.clear()
                os.close(self._fd)


def open_digest_store(
    access: ReviewAccess, *, state_directory: Path, timezone: ZoneInfo, surface: str
) -> DigestStore:
    """Open fixed host-only private root for exact local delivery cadence.

    access must be currently verified; timezone/surface are independently selected
    host deployment inputs. Returns exclusive context manager. CaptureDenied
    rejects ineligible access before state I/O. ValueError/OSError reject unsafe,
    corrupt, oversized, symlinked or already-owned state. No directories created.
    """
    return DigestStore(access, state_directory, timezone, surface)


def prepare_digest(
    store: DigestStore, access: ReviewAccess, *, now: datetime
) -> PreparedDigest:
    """Prepare bounded review for host instant now without recording delivery.

    Returns ready, same-day/unchanged, empty, denied or invalid. Identical content
    may be prepared again until actually delivered. At most 32 live preparations
    are admitted; no eviction/deletion. Invalid state/errors never echo details.
    """
    if not _eligible(access):
        return PreparedDigest("denied")
    if not _aware(now):
        return PreparedDigest("invalid")
    with store._lock:
        try:
            store._guard()
            if access.read.vault != store._vault:
                return PreparedDigest("invalid")
            review = inspect_review(access, unresolved_only=True)
            if review.status != "ok":
                return PreparedDigest("invalid")
            day = now.astimezone(store._timezone).date().isoformat()
            audience = _audience(access)
            last = store._read().get(store._key(audience))
            if last == {"date": day, "fingerprint": review.fingerprint}:
                return PreparedDigest("unchanged", day, review.fingerprint)
            if not review.candidates and not review.jobs and not review.omitted:
                return PreparedDigest("empty", day, review.fingerprint)
            for registered, reader, _ in store._prepared.values():
                if (
                    reader == audience
                    and registered.local_date == day
                    and registered.fingerprint == review.fingerprint
                ):
                    return registered
            if len(store._prepared) + len(store._receipts) >= 32:
                return PreparedDigest("invalid")
            prepared = PreparedDigest("ready", day, review.fingerprint, review.summary)
            store._prepared[id(prepared)] = prepared, audience, now
            return prepared
        except (OSError, ValueError, TypeError, OverflowError):
            return PreparedDigest("invalid")


def retire_prepared_digest(store: DigestStore, prepared: PreparedDigest) -> bool:
    """Retire an exact host preparation without receipt issuance or cadence writes.

    store/prepared must belong to the current host lifetime. Returns True only
    for the exact retained object, False for copies/unknown/already-retired objects.
    ValueError/OSError reject unavailable stores. This cancels a shared preparation
    conservatively; it cannot grant read, capture or delivery authority.
    """
    with store._lock:
        store._guard()
        registered = store._prepared.get(id(prepared))
        if registered is None or registered[0] is not prepared:
            return False
        del store._prepared[id(prepared)]
        return True


def local_delivery_receipt(
    store: DigestStore,
    prepared: PreparedDigest,
    *,
    delivered_text: str,
    delivered_at: datetime,
) -> LocalDeliveryReceipt:
    """Host-only receipt after observed ACTUAL local client delivery, never a send.

    prepared must be the exact registered object; delivered_text must exactly
    match, and delivered_at must be aware, no earlier than preparation and on its
    host-local date. Returns one-shot opaque receipt; ValueError/OSError reject.
    This trusts the host integration's observation, not a model's declaration,
    context injection or prompt success. The engine cannot observe native clients.
    """
    with store._lock:
        store._guard()
        registration = store._prepared.get(id(prepared))
        if (
            registration is None
            or registration[0] is not prepared
            or delivered_text != prepared.summary
            or not _aware(delivered_at)
            or delivered_at.astimezone(UTC) < registration[2].astimezone(UTC)
            or delivered_at.astimezone(store._timezone).date().isoformat()
            != prepared.local_date
        ):
            raise ValueError("Delivery receipt mismatch")
        del store._prepared[id(prepared)]
        receipt = LocalDeliveryReceipt()
        store._receipts[receipt] = prepared, registration[1], delivered_at
        return receipt


def acknowledge_delivery(
    store: DigestStore,
    access: ReviewAccess,
    receipt: LocalDeliveryReceipt,
    *,
    now: datetime,
) -> Literal["recorded", "denied", "rejected", "failed"]:
    """Persist cadence only for exact trusted delivery under fresh read eligibility.

    Returns recorded after atomic replace and parent fsync, denied before I/O for
    unapproved context, rejected for stale/foreign/changed receipts, or failed for
    storage faults. No capture grant/resolve/write authority is issued. On storage
    failure the owner blocks; a failed acknowledgement never claims delivery was
    durably recorded, even if an uncertain rename may have reached disk.
    """
    if not _eligible(access):
        return "denied"
    if not _aware(now) or not isinstance(receipt, LocalDeliveryReceipt):
        return "rejected"
    with store._lock:
        try:
            store._guard()
            if access.read.vault != store._vault:
                return "rejected"
            registration = store._receipts.pop(receipt, None)
            if registration is None:
                return "rejected"
            prepared, audience, delivered_at = registration
            if (
                audience != _audience(access)
                or now.astimezone(UTC) < delivered_at.astimezone(UTC)
                or now.astimezone(store._timezone).date().isoformat()
                != prepared.local_date
            ):
                return "rejected"
            review = inspect_review(access, unresolved_only=True)
            if review.status != "ok" or review.fingerprint != prepared.fingerprint:
                return "rejected"
            records = store._read()
            records[store._key(audience)] = {
                "date": prepared.local_date,
                "fingerprint": prepared.fingerprint,
            }
            store._write(records)
            return "recorded"
        except (OSError, ValueError, TypeError, OverflowError):
            store._blocked = True
            return "failed"
