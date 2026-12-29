"""Owner-only bounded durable capture. Host administration is not a worker tool.

One lifetime flock and the authority's synchronous lock serialize supported
controls and commits. Private checksums detect corruption under normal host trust,
not forgery by privileged host code. No deployment transport is installed here.
"""

import fcntl
import json
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, tzinfo
from hashlib import sha256
from pathlib import Path
from types import TracebackType
from typing import Literal, cast

from ..capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    OriginReceipt,
    Proposal,
    RootScope,
    SealedProposal,
    VerifiedOrigin,
)
from .adapters import (
    DOMAIN_KINDS,
    MAX_DOMAIN_PROOF,
    DomainOperation,
    ObservationOperation,
    PreferenceOperation,
    ProjectOperation,
    admit_domain,
    domain_kind,
    domain_publication,
    freeze_domain_proof,
    prepare_domain,
    recheck_domain,
    validate_domain_proof,
    worker_domain_payload,
)
from .capture import (
    CaptureBinding,
    ClaimReceipt,
    DailyOutcome,
    _freeze_daily,
    _payload,
    _proofs,
    _valid,
)
from .common import _ID, _materialize_evidence, _reference, _text
from .publication import (
    FileReceipt,
    NoteUpdate,
    Publication,
    PublicationBinding,
    _freeze_publication,
    publication_payload,
)
from .recall import Diagnostic, NoteRef, ReadAccess, _denial, _metadata
from .recall import _strings as _metadata_strings

_MAX_RECORD = 16 * 1024 * 1024
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")


class OwnerUnavailable(CaptureDenied):
    """No reachable verified exclusive owner; no effective control ACK is possible."""


@dataclass(frozen=True)
class DailyChange:
    """Host-selected daily operation; date derives only from original host time."""

    outcome: DailyOutcome


@dataclass(frozen=True)
class PublicationChange:
    """Host publication; a missing update selects deferred article rendering."""

    destination: NoteRef
    publication: Publication
    update: NoteUpdate | None = None


@dataclass(frozen=True)
class JobPlan:
    """One logical outcome, one to five ordered typed exact changes."""

    logical_id: str
    changes: tuple[DailyChange | PublicationChange | DomainOperation, ...]


@dataclass(frozen=True)
class JobResult:
    """Acceptance differs from application; files are durable historical receipts.

    Inspection needs no write grant. A vetoed retry retains accepted/cursor/files.
    control_id is opaque trusted controller association, never native identity.
    """

    status: Literal["accepted", "applied", "pending", "failed"]
    job_id: str | None = None
    accepted: bool = False
    cursor: int = 0
    file_states: tuple[str, ...] = ()
    files: tuple[FileReceipt, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()
    control_id: str | None = None


@dataclass(frozen=True)
class JobBinding:
    """Opaque registered host admission; not serialized or issued to workers."""

    token: str
    owner: "JobAccess"


@dataclass(frozen=True)
class _Frozen:
    destination: str
    kind: str
    change_id: str
    payload: str
    old: str | None
    new: str
    evidence: tuple[str, ...]
    proofs: tuple[str, ...]


@dataclass(frozen=True)
class _Envelope:
    version: int
    vault: str
    control_id: str
    origin: VerifiedOrigin
    execution_id: str
    logical_id: str
    canonical: str
    recorded_at: str
    local_time: str
    files: tuple[_Frozen, ...]


@dataclass
class _Record:
    envelope: _Envelope
    cursor: int = 0
    intent: int | None = None


@dataclass(frozen=True)
class _Admission:
    plan: JobPlan
    envelope: _Envelope
    seals: tuple[SealedProposal, ...]


@dataclass(frozen=True)
class _Mapping:
    scope: RootScope
    epoch: int
    generation: int
    revision: int
    policy_epoch: int
    first_file: int
    seals: tuple[SealedProposal, ...]


def _json(value: object) -> str:
    """Return canonical JSON; malformed/nonfinite/recursive values raise ValueError."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _hash(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def canonical_job_payload(plan: JobPlan) -> str:
    """Encode bounded proposal/evidence only, excluding host render/proof/authority.

    Returns exact text for actual completed-source observer comparison. ValueError
    rejects invalid shape, unknown operation or a whole proposal over 8 KiB.
    Host destinations are included; generated NoteUpdates are not worker inputs.
    """
    if not (
        isinstance(plan, JobPlan)
        and isinstance(plan.logical_id, str)
        and _ID.fullmatch(plan.logical_id)
        and type(plan.changes) is tuple
        and 1 <= len(plan.changes) <= 5
    ):
        raise ValueError("Invalid bounded job plan")
    changes: list[dict[str, object]] = []
    targets: set[str] = set()
    for change in plan.changes:
        if isinstance(change, DailyChange) and _valid(change.outcome):
            target = "daily"
            changes.append({"kind": "daily", "payload": _payload(change.outcome)})
        elif type(change) in (
            PreferenceOperation,
            ObservationOperation,
            ProjectOperation,
        ):
            domain = cast(DomainOperation, change)
            target = domain.destination.path
            changes.append(
                {
                    "kind": domain_kind(domain),
                    "destination": target,
                    "payload": publication_payload(
                        domain_publication(domain, worker=True)
                    ),
                }
            )
        elif isinstance(change, PublicationChange) and (
            isinstance(change.destination, NoteRef)
            and not change.destination.selector
            and (change.update is None or isinstance(change.update, NoteUpdate))
        ):
            target = change.destination.path
            changes.append(
                {
                    "kind": "publication",
                    "destination": change.destination.path,
                    "payload": publication_payload(change.publication),
                }
            )
        else:
            raise ValueError("Invalid job operation")
        if target in targets:
            raise ValueError("Duplicate job destination")
        targets.add(target)
    result = _json({"logical_id": plan.logical_id, "changes": changes})
    if len(result.encode()) > 8192:
        raise ValueError("Whole proposal exceeds 8 KiB")
    return result


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        raise OwnerUnavailable("Invalid private record schema")
    return cast(dict[str, object], value)


def _string(value: object, limit: int = 1048576) -> str:
    if not isinstance(value, str) or len(value.encode()) > limit:
        raise OwnerUnavailable("Invalid private record text")
    return value


def _strings(value: object, *, limit: int = 5) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > limit:
        raise OwnerUnavailable("Invalid private record list")
    return tuple(_string(v, 4096) for v in value)


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys in private records, without object construction."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise OwnerUnavailable("Duplicate private record field")
        result[key] = value
    return result


def _proof_list(value: object) -> list[object]:
    """Return one frozen domain proof, never receipts; malformed bounds deny."""
    if not isinstance(value, list) or len(value) != 1:
        raise OwnerUnavailable("Invalid frozen domain proof count")
    return value


def _requires_domain_adapter(text: str | None) -> bool:
    """Exclude known domains that need reviewed proof/conflict adapters.

    Returns whether generic jobs must refuse the managed format. This is not
    domain validation or host isolation. ValueError rejects malformed metadata;
    stored JSON never becomes a newly verified domain confirmation.
    """
    fields, _ = _metadata(text or "")
    return (
        fields.get("memory-kind") in ("preference", "current-project-state")
        or bool(
            set(_metadata_strings(fields.get("tags")))
            & {"preference", "technical-observation", "project-state"}
        )
        or any(
            marker in (text or "")
            for marker in ("```work-memory-preference", "```work-memory-project-state")
        )
    )


class JobAccess:
    """Fixed host owner/context manager; other processes must use trusted ingress.

    Construct through open_jobs. All controls use this authority and its shared
    lock. The host independently verifies policy and selects restart scopes. This
    object has no network, worker-launch, arbitrary edit or outward-action API.
    """

    def __init__(
        self,
        authority: CaptureAuthority,
        access: ReadAccess,
        state_directory: Path,
        *,
        max_jobs: int,
        max_bytes: int,
    ) -> None:
        if (
            not isinstance(authority, CaptureAuthority)
            or _denial(access)
            or access.vault != authority.vault
            or not state_directory.is_absolute()
            or state_directory.resolve(strict=True) != state_directory
            or not state_directory.is_dir()
            or state_directory.is_relative_to(authority.vault)
            or stat.S_IMODE(state_directory.stat().st_mode) != 0o700
            or type(max_jobs) is not int
            or not 1 <= max_jobs <= 4096
            or type(max_bytes) is not int
            or not _MAX_RECORD <= max_bytes <= 1024**3
        ):
            raise ValueError("Invalid private owner setup")
        for path in (state_directory, *state_directory.parents):
            if path.is_symlink():
                raise ValueError("Symlink owner directory")
        self.authority = authority
        self.access = access
        self._state = state_directory
        self._state_identity = authority._identity(state_directory)
        self._pid = os.getpid()
        self._closed = False
        self._blocked = False
        self._max_jobs = max_jobs
        self._max_bytes = max_bytes
        self._admissions: dict[str, _Admission] = {}
        self._scope_controls: dict[str, str] = {}
        self._scope_epochs: dict[str, int] = {}
        self._policy_epoch = 1
        self._mappings: dict[str, _Mapping] = {}
        self._check_application: Callable[[str], None] | None = None
        self._lock_path = state_directory / "owner.lock"
        self._fd = os.open(
            self._lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        self._lock_identity = authority._identity(self._lock_path)
        try:
            if stat.S_IMODE(os.fstat(self._fd).st_mode) != 0o600:
                raise OwnerUnavailable("Unsafe owner lock")
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise OwnerUnavailable("Exclusive owner unavailable") from exc
            with authority._lock:
                if (
                    authority._owner is not None
                    or authority._roots
                    or authority._bindings
                    or authority._prepared
                ):
                    raise CaptureDenied("Attach owner before registration")
                self._jobs = state_directory / "jobs"
                if not self._jobs.exists():
                    self._jobs.mkdir(mode=0o700)
                    authority._fsync_directory(state_directory)
                if (
                    self._jobs.is_symlink()
                    or stat.S_IMODE(self._jobs.stat().st_mode) != 0o700
                ):
                    raise OwnerUnavailable("Unsafe private jobs directory")
                self._jobs_identity = authority._identity(self._jobs)
                controller_path = state_directory / "controller.json"
                fresh = not controller_path.exists() and not any(self._jobs.iterdir())
                self._controller: dict[str, object] = (
                    {
                        "version": 1,
                        "vault": str(authority.vault),
                        "vault_identity": list(authority._vault_identity),
                        "generation": 0,
                        "revision": 0,
                        "paused": False,
                        "manual_pause": False,
                        "approval_revision": None,
                        "ready": fresh,
                        "allowed": True,
                        "controls": {},
                        "chats": {},
                        "control_roots": {},
                    }
                    if not controller_path.exists()
                    else self._read_controller()
                )
                self._validate_controller()
                self._controller["generation"] = self._integer("generation") + 1
                self._controller["revision"] = self._integer("revision") + 1
                self._controller["ready"] = fresh
                authority._generation = self._integer("generation")
                authority._paused = self._controller["paused"] is True
                self._atomic(controller_path, self._controller)
                # Rebuild dedup exclusively from fully validated acceptance records.
                self._records: dict[str, _Record] = {}
                for path in self._jobs.iterdir():
                    if path.name.startswith(".job-"):
                        continue  # An orphan temporary file is not acceptance.
                    if not _DIGEST.fullmatch(path.stem) or path.suffix != ".json":
                        raise OwnerUnavailable("Unknown private ledger entry")
                    self._records[path.stem] = self._read_record(path.stem)
                if len(self._records) > max_jobs:
                    raise OwnerUnavailable("Ledger exceeds configured capacity")
                if (
                    sum(
                        p.stat().st_size
                        for p in self._jobs.iterdir()
                        if p.suffix == ".json"
                    )
                    > max_bytes
                ):
                    raise OwnerUnavailable("Ledger exceeds configured byte capacity")
                self._validate_dedup()
                authority._fsync_directory(self._jobs)
                authority._owner = self
        except BaseException:
            os.close(self._fd)
            self._closed = True
            raise

    def __enter__(self) -> "JobAccess":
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
        """Revoke handles before releasing lifetime ownership; no records deleted.

        Returns None. A forked child cannot release its parent's ownership. Closed
        authorities remain blocked and cannot become independent direct writers.
        """
        with self.authority._lock:
            if self._pid != os.getpid():
                raise OwnerUnavailable("Inherited owner handle")
            if not self._closed:
                self._closed = True
                self._mappings.clear()
                os.close(self._fd)

    def _guard(self) -> None:
        if self._closed or self._blocked or self._pid != os.getpid():
            raise OwnerUnavailable("Owner unavailable or stale")
        if (
            self._state.is_symlink()
            or self._jobs.is_symlink()
            or self.authority._identity(self._state) != self._state_identity
            or self.authority._identity(self._jobs) != self._jobs_identity
            or self._lock_path.is_symlink()
            or self.authority._identity(self._lock_path) != self._lock_identity
            or stat.S_IMODE(self._state.stat().st_mode) != 0o700
            or stat.S_IMODE(self._jobs.stat().st_mode) != 0o700
        ):
            self._blocked = True
            raise OwnerUnavailable("Private owner lifetime changed")

    def _application_guard(self) -> None:
        self._guard()
        if (
            self._controller["ready"] is not True
            or self._controller["allowed"] is not True
        ):
            raise CaptureDenied("Current application policy unverified or denied")

    def _integer(self, key: str) -> int:
        value = self._controller[key]
        if type(value) is not int or value < 0:
            raise OwnerUnavailable("Invalid controller revision")
        return value

    def _controls(self) -> dict[str, object]:
        value = self._controller["controls"]
        if not isinstance(value, dict):
            raise OwnerUnavailable("Invalid controller controls")
        return cast(dict[str, object], value)

    def _validate_controller(self) -> None:
        c = _object(
            self._controller,
            {
                "version",
                "vault",
                "vault_identity",
                "generation",
                "revision",
                "paused",
                "manual_pause",
                "approval_revision",
                "ready",
                "allowed",
                "controls",
                "chats",
                "control_roots",
            },
        )
        if (
            type(c["version"]) is not int
            or c["version"] != 1
            or c["vault"] != str(self.authority.vault)
            or c["vault_identity"] != list(self.authority._vault_identity)
        ):
            raise OwnerUnavailable("Controller installation mismatch")
        self._integer("generation")
        self._integer("revision")
        if any(
            type(c[k]) is not bool
            for k in ("paused", "manual_pause", "ready", "allowed")
        ):
            raise OwnerUnavailable("Invalid controller state")
        approval = c["approval_revision"]
        if approval is not None and (
            not isinstance(approval, str) or not _DIGEST.fullmatch(approval)
        ):
            raise OwnerUnavailable("Invalid controller approval revision")
        for key, value in self._controls().items():
            if not _DIGEST.fullmatch(key):
                raise OwnerUnavailable("Invalid logical control identity")
            control = _object(value, {"capture", "valid", "granted", "revision"})
            if (
                any(
                    type(control[k]) is not bool
                    for k in ("capture", "valid", "granted")
                )
                or type(control["revision"]) is not int
                or control["revision"] < 0
            ):
                raise OwnerUnavailable("Invalid logical control state")
        chats = c["chats"]
        if not isinstance(chats, dict):
            raise OwnerUnavailable("Invalid chat controls")
        associated: set[str] = set()
        for key, value in chats.items():
            chat = _object(value, {"off", "controls"})
            controls = chat["controls"]
            if (
                not isinstance(key, str)
                or not _DIGEST.fullmatch(key)
                or type(chat["off"]) is not bool
                or not isinstance(controls, list)
            ):
                raise OwnerUnavailable("Invalid chat control")
            for control_id in controls:
                if (
                    not isinstance(control_id, str)
                    or control_id not in self._controls()
                    or control_id in associated
                ):
                    raise OwnerUnavailable("Invalid chat control association")
                associated.add(control_id)
        control_roots = c["control_roots"]
        if not isinstance(control_roots, dict):
            raise OwnerUnavailable("Invalid control roots")
        for control_id, root_path in control_roots.items():
            if (
                not isinstance(control_id, str)
                or control_id not in self._controls()
                or not isinstance(root_path, str)
                or not 1 <= len(root_path.encode()) <= 4096
                or not Path(root_path).is_absolute()
            ):
                raise OwnerUnavailable("Invalid control root association")

    def _read_json(self, path: Path) -> object:
        if (
            path.is_symlink()
            or not path.is_file()
            or stat.S_IMODE(path.stat().st_mode) != 0o600
        ):
            raise OwnerUnavailable("Unsafe private ledger file")
        with path.open("rb") as stream:
            raw = stream.read(_MAX_RECORD + 1)
        if len(raw) > _MAX_RECORD:
            raise OwnerUnavailable("Oversized private record")
        try:
            return json.loads(raw, object_pairs_hook=_pairs)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise OwnerUnavailable("Malformed private record") from exc

    def _read_controller(self) -> dict[str, object]:
        value = self._read_json(self._state / "controller.json")
        wrapper = _object(value, {"data", "sha256"})
        if wrapper["sha256"] != _hash(_json(wrapper["data"])):
            raise OwnerUnavailable("Controller integrity mismatch")
        data = wrapper["data"]
        controller = _object(
            data,
            {
                "version",
                "vault",
                "vault_identity",
                "generation",
                "revision",
                "paused",
                "ready",
                "allowed",
                "controls",
            }
            | (
                {"manual_pause", "chats", "approval_revision", "control_roots"}
                & data.keys()
                if isinstance(data, dict)
                else set()
            ),
        )
        # A legacy durable pause could be manual. Require an explicit resume.
        controller.setdefault("manual_pause", controller["paused"])
        controller.setdefault("approval_revision", None)
        controller.setdefault("chats", {})
        controller.setdefault("control_roots", {})
        return controller

    def _atomic(self, path: Path, data: object) -> None:
        raw = _json({"data": data, "sha256": _hash(_json(data))}).encode()
        if len(raw) > _MAX_RECORD:
            raise ValueError("Encoded private record exceeds bound")
        if path.is_symlink():
            raise OwnerUnavailable("Symlink private record")
        descriptor, name = tempfile.mkstemp(prefix=".job-", dir=path.parent)
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            self._guard()
            os.replace(temporary, path)
            self.authority._fsync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)

    def _control_changed(self, *, policy: bool = False) -> None:
        self._guard()
        for key, root in self.authority._roots.items():
            identity = self._scope_controls.setdefault(key, secrets.token_hex(32))
            previous = self._controls().get(identity)
            revision = (
                cast(int, previous["revision"]) if isinstance(previous, dict) else 0
            )
            control = {
                "capture": root.capture,
                "valid": root.valid,
                "granted": root.grant is not None,
            }
            if (
                previous != {**control, "revision": revision}
                or self._scope_epochs.get(key) != root.epoch
            ):
                revision += 1
            self._controls()[identity] = {**control, "revision": revision}
            self._scope_epochs[key] = root.epoch
        self._controller["paused"] = self.authority._paused
        self._controller["generation"] = self.authority._generation
        self._controller["revision"] = self._integer("revision") + 1
        if policy:
            self._controller["ready"] = False
            self._policy_epoch += 1
        try:
            self._atomic(self._state / "controller.json", self._controller)
        except (OSError, ValueError):
            self._blocked = True
            raise

    def confirm_policy(
        self, *, allowed: bool = True, approval_revision: str | None = None
    ) -> None:
        """Accept independently verified current policy/application denial durably.

        allowed is trusted administration, not a model assertion. Returns None;
        invalid booleans deny and persistence failures block the owner without ACK.
        Does not restore any grant, mapping or capture control.
        """
        with self.authority._lock:
            self._guard()
            if type(allowed) is not bool:
                raise ValueError("Application policy must be boolean")
            if approval_revision is not None:
                if not allowed or not _DIGEST.fullmatch(approval_revision):
                    raise ValueError("Exact independently approved revision required")
                self._controller["approval_revision"] = approval_revision
            self._controller["ready"] = True
            self._controller["allowed"] = allowed
            self._policy_epoch += 1
            self._control_changed()

    def pause_for_shutdown(self) -> None:
        """Durably pause the exclusive ledger during host teardown, or raise.

        Losing native attestation must not prevent this monotonic stop. It still
        requires the original live job owner and never enables or maps capture.
        """
        with self.authority._lock:
            self._guard()
            self.authority._set_pause(True)
            self._control_changed()

    def set_global_pause(self, paused: bool, *, manual: bool) -> None:
        """Persist effective pause and, for a human action, the restart preference."""
        with self.authority._lock:
            self._guard()
            if manual:
                self._controller["manual_pause"] = paused
            self.authority._set_pause(paused)
            self._control_changed()

    def _chats(self) -> dict[str, dict[str, object]]:
        """Return the validated private birth-to-control associations."""
        return cast(dict[str, dict[str, object]], self._controller["chats"])

    def chat_off(self, key: str) -> bool:
        """Report the durable opt-out for an independently verified native birth."""
        return self._chats().get(key, {}).get("off") is True

    def _chat_veto(self, control_id: str) -> bool:
        """Check whether the original accepted control's chat is opted out."""
        return any(
            chat["off"] is True and control_id in cast(list[str], chat["controls"])
            for chat in self._chats().values()
        )

    def set_chat_off(self, key: str, *, off: bool) -> None:
        """Persist opt-out and invalidate this birth's existing job authorizations."""
        self._guard()
        if key in self._chats() and self.chat_off(key) is off:
            return
        chat = self._chats().setdefault(key, {"off": False, "controls": []})
        chat["off"] = off
        controls = cast(list[str], chat["controls"])
        for control_id in controls:
            control = cast(dict[str, object], self._controls()[control_id])
            control["revision"] = cast(int, control["revision"]) + 1
        if off:
            self._admissions = {
                token: admission
                for token, admission in self._admissions.items()
                if admission.envelope.control_id not in controls
            }
        self._control_changed()

    def _control_roots(self) -> dict[str, str]:
        """Return validated durable control-to-registered-root associations."""
        return cast(dict[str, str], self._controller["control_roots"])

    def record_control_root(self, scope: RootScope, canonical_root: str) -> None:
        """Persist the canonical registered checkout root for a worktree scope."""
        self._guard()
        if (
            not 1 <= len(canonical_root.encode()) <= 4096
            or not Path(canonical_root).is_absolute()
        ):
            raise ValueError("Canonical absolute control root required")
        control_id = self._scope_controls[scope.token]
        if self._control_roots().get(control_id) != canonical_root:
            self._control_roots()[control_id] = canonical_root
            self._control_changed()

    def bind_chat_control(self, key: str, scope: RootScope) -> None:
        """Associate a current scope durably with its birth before admission."""
        self._guard()
        chat = self._chats().setdefault(key, {"off": False, "controls": []})
        control_id = self._scope_controls[scope.token]
        controls = cast(list[str], chat["controls"])
        if control_id not in controls:
            controls.append(control_id)
            self._control_changed()

    def restore_chat_associations(self, associations: dict[str, set[str]]) -> None:
        """Enroll verified historical births and their exact original controls."""
        self._guard()
        changed = False
        for key, controls in associations.items():
            chat = self._chats().get(key)
            previous = set() if chat is None else set(cast(list[str], chat["controls"]))
            if chat is None or not controls <= previous:
                self._chats()[key] = {
                    "off": self.chat_off(key),
                    "controls": sorted(previous | controls),
                }
                changed = True
        if changed:
            self._validate_controller()
            self._control_changed()

    def restore_control(self, control_id: str, *, enabled: bool) -> None:
        """Deliberate durable off/on for a historical logical controller association.

        Returns None. CaptureDenied rejects unknown/invalidated controls; ValueError
        rejects nonbool enabled. This never regrants, repairs invalidation or maps
        a native identity. Fresh independently granted scope/mapping is required.
        """
        with self.authority._lock:
            self._guard()
            if type(enabled) is not bool:
                raise ValueError("Capture state must be boolean")
            control = _object(
                self._controls().get(control_id),
                {"capture", "valid", "granted", "revision"},
            )
            if control["valid"] is not True:
                raise CaptureDenied("Historical control invalidated")
            for key, identity in self._scope_controls.items():
                if identity == control_id:
                    self.authority.set_capture(RootScope(key), enabled)
                    return
            control["capture"] = enabled
            control["revision"] = cast(int, control["revision"]) + 1
            # Grant remains independent. A trusted fresh mapping may establish it.
            self._controller["revision"] = self._integer("revision") + 1
            try:
                self._atomic(self._state / "controller.json", self._controller)
            except (OSError, ValueError):
                self._blocked = True
                raise

    def _write_record(self, job_id: str, record: _Record) -> None:
        data = self._record_data(record)
        self._atomic(self._jobs / f"{job_id}.json", data)

    @staticmethod
    def _record_data(record: _Record) -> dict[str, object]:
        receipts = [
            asdict(
                FileReceipt(
                    NoteRef(f.destination),
                    None if f.old is None else _hash(f.old),
                    _hash(f.new),
                    (f.change_id,),
                )
            )
            for f in record.envelope.files[: record.cursor]
        ]
        intent = (
            None
            if record.intent is None
            else {
                "index": record.intent,
                "old_revision": None
                if record.envelope.files[record.intent].old is None
                else _hash(record.envelope.files[record.intent].old or ""),
                "new_revision": _hash(record.envelope.files[record.intent].new),
                "change_id": record.envelope.files[record.intent].change_id,
            }
        )
        return {
            "envelope": asdict(record.envelope),
            "cursor": record.cursor,
            "intent": intent,
            "receipts": receipts,
            "envelope_sha256": _hash(_json(asdict(record.envelope))),
        }

    def _read_record(self, job_id: str) -> _Record:
        if not isinstance(job_id, str) or not _DIGEST.fullmatch(job_id):
            raise CaptureDenied("Invalid job identity")
        return self._decode_record(
            job_id, self._read_json(self._jobs / f"{job_id}.json")
        )

    def _decode_record(self, job_id: str, value: object) -> _Record:
        """Decode recovery-shaped value for job_id without I/O or issuing authority.

        Return validated frozen record; CaptureDenied/OwnerUnavailable reject
        identity/schema/integrity/bounds, and ValueError rejects malformed dates.
        Used both before durable acceptance and by historical ledger reads.
        """
        wrapper = _object(value, {"data", "sha256"})
        data = _object(
            wrapper["data"],
            {"envelope", "envelope_sha256", "cursor", "intent", "receipts"},
        )
        if wrapper["sha256"] != _hash(_json(data)):
            raise OwnerUnavailable("Job integrity mismatch")
        if data["envelope_sha256"] != _hash(_json(data["envelope"])):
            raise OwnerUnavailable("Acceptance integrity mismatch")
        e = _object(
            data["envelope"],
            {
                "version",
                "vault",
                "control_id",
                "origin",
                "execution_id",
                "logical_id",
                "canonical",
                "recorded_at",
                "local_time",
                "files",
            },
        )
        o = _object(
            e["origin"],
            {"session_id", "root_id", "location", "incarnation", "actor_id"},
        )
        origin = VerifiedOrigin(
            *(
                _string(o[k], 4096)
                for k in (
                    "session_id",
                    "root_id",
                    "location",
                    "incarnation",
                    "actor_id",
                )
            )
        )
        if (
            not origin.incarnation
            or not origin.root_id
            or not origin.session_id
            or not Path(origin.location).is_absolute()
        ):
            raise OwnerUnavailable("Invalid original provenance")
        if (
            e["version"] != 1
            or type(e["version"]) is not int
            or e["vault"] != str(self.authority.vault)
        ):
            raise OwnerUnavailable("Unsupported job installation/codec")
        control_id = _string(e["control_id"], 64)
        if not _DIGEST.fullmatch(control_id):
            raise OwnerUnavailable("Invalid job control association")
        logical_id = _string(e["logical_id"], 64)
        execution_id = _string(e["execution_id"], 256)
        canonical = _string(e["canonical"], 8192)
        recorded_at = _string(e["recorded_at"], 128)
        local_time = _string(e["local_time"], 128)
        if (
            not _ID.fullmatch(logical_id)
            or not _text(execution_id, 256)
            or datetime.fromisoformat(recorded_at).utcoffset() is None
        ):
            raise OwnerUnavailable("Invalid original job identity/time")
        if datetime.fromisoformat(local_time) != datetime.fromisoformat(recorded_at):
            raise OwnerUnavailable("Invalid original local time")
        raw_files = e["files"]
        if not isinstance(raw_files, list) or not 1 <= len(raw_files) <= 5:
            raise OwnerUnavailable("Invalid job manifest")
        files: list[_Frozen] = []
        for value in raw_files:
            f = _object(
                value,
                {
                    "destination",
                    "kind",
                    "change_id",
                    "payload",
                    "old",
                    "new",
                    "evidence",
                    "proofs",
                },
            )
            file = _Frozen(
                _string(f["destination"], 4096),
                _string(f["kind"], 32),
                _string(f["change_id"], 64),
                _string(f["payload"], 8192),
                None if f["old"] is None else _string(f["old"]),
                _string(f["new"]),
                _strings(f["evidence"]),
                (
                    _strings(f["proofs"])
                    if f["kind"] not in DOMAIN_KINDS
                    else tuple(
                        _string(p, MAX_DOMAIN_PROOF) for p in _proof_list(f["proofs"])
                    )
                ),
            )
            if (
                not _reference(file.destination)
                or Path(file.destination).parts[0] not in ("wiki", "dev")
                or self.authority._protected(file.destination)
            ):
                raise OwnerUnavailable("Unsafe historical manifest destination")
            if file.kind not in (
                "daily",
                "publication",
                *DOMAIN_KINDS,
            ) or not _ID.fullmatch(file.change_id):
                raise OwnerUnavailable("Invalid frozen operation")
            if file.kind == "daily":
                if (
                    Path(file.destination).parts[0] != "dev"
                    or Path(file.destination).stem
                    != datetime.fromisoformat(local_time).date().isoformat()
                    or not file.new.startswith(file.old or "")
                    or len(file.new[len(file.old or "") :].encode()) > 8192
                ):
                    raise OwnerUnavailable("Unsafe frozen daily append")
            elif len(file.new.encode()) > 8192:
                raise OwnerUnavailable("Unsafe frozen publication")
            if file.kind in DOMAIN_KINDS:
                try:
                    validate_domain_proof(
                        file.kind,
                        file.payload,
                        file.destination,
                        file.old,
                        file.new,
                        file.proofs,
                        recorded_at,
                        origin,
                    )
                except (ValueError, TypeError, KeyError, RecursionError) as exc:
                    raise OwnerUnavailable("Invalid frozen domain proof") from exc
            files.append(file)
        if len({f.destination for f in files}) != len(files):
            raise OwnerUnavailable("Duplicate frozen destination")
        try:
            whole = _object(
                json.loads(canonical, object_pairs_hook=_pairs),
                {"logical_id", "changes"},
            )
            if _json(whole) != canonical or whole["logical_id"] != logical_id:
                raise OwnerUnavailable("Canonical job identity mismatch")
            changes = whole["changes"]
            if not isinstance(changes, list) or len(changes) != len(files):
                raise OwnerUnavailable("Canonical manifest size mismatch")
            for change, file in zip(changes, files, strict=True):
                fields = (
                    {"kind", "payload"}
                    if file.kind == "daily"
                    else {"kind", "payload", "destination"}
                )
                projection = _object(change, fields)
                if (
                    projection["kind"] != file.kind
                    or projection["payload"]
                    != (
                        worker_domain_payload(file.kind, file.payload)
                        if file.kind in DOMAIN_KINDS
                        else file.payload
                    )
                    or (
                        file.kind != "daily"
                        and projection["destination"] != file.destination
                    )
                ):
                    raise OwnerUnavailable("Canonical file projection mismatch")
                payload = json.loads(file.payload, object_pairs_hook=_pairs)
                if (
                    not isinstance(payload, dict)
                    or _json(payload) != file.payload
                    or payload.get(
                        "activity_id" if file.kind == "daily" else "change_id"
                    )
                    != file.change_id
                ):
                    raise OwnerUnavailable("Canonical frozen change mismatch")
        except (ValueError, RecursionError) as exc:
            raise OwnerUnavailable("Invalid canonical accepted manifest") from exc
        envelope = _Envelope(
            1,
            str(self.authority.vault),
            control_id,
            origin,
            execution_id,
            logical_id,
            canonical,
            recorded_at,
            local_time,
            tuple(files),
        )
        if self._job_id(envelope) != job_id:
            raise OwnerUnavailable("Job identity mismatch")
        cursor = data["cursor"]
        raw_intent = data["intent"]
        intent = None
        if raw_intent is not None:
            item = _object(
                raw_intent, {"index", "old_revision", "new_revision", "change_id"}
            )
            intent = item["index"]
        if (
            type(cursor) is not int
            or not 0 <= cursor <= len(files)
            or (
                intent is not None
                and (
                    type(intent) is not int or intent != cursor or cursor == len(files)
                )
            )
        ):
            raise OwnerUnavailable("Invalid receipt/cursor order")
        record = _Record(envelope, cursor, intent)
        if _json(self._record_data(record)) != _json(data):
            raise OwnerUnavailable("Receipt/intent does not match frozen manifest")
        return record

    @staticmethod
    def _job_id(envelope: _Envelope) -> str:
        return _hash(
            _json(
                (
                    envelope.control_id,
                    envelope.origin.location,
                    envelope.origin.actor_id,
                    envelope.logical_id,
                )
            )
        )

    def _validate_dedup(self) -> None:
        seen: set[tuple[str, str, str, str]] = set()
        for record in self._records.values():
            e = record.envelope
            key = (
                e.origin.location,
                e.origin.incarnation,
                e.origin.session_id,
                e.execution_id,
            )
            if key in seen:
                raise OwnerUnavailable("Conflicting accepted execution identities")
            seen.add(key)


def open_jobs(
    authority: CaptureAuthority,
    access: ReadAccess,
    *,
    state_directory: Path,
    max_jobs: int = 128,
    max_bytes: int = 64 * 1024 * 1024,
) -> JobAccess:
    """Attach exclusive durable owner before any source/scope registration.

    Returns context-manager host handle. Invalid setup raises ValueError/CaptureDenied;
    contention/stale/corrupt state raises OwnerUnavailable; OSError propagates.
    authority is the trusted controller; access must be verified work ReadAccess
    for its same canonical vault. state_directory is a host-selected existing
    canonical nonsymlink directory outside the vault, with mode 700, never worker
    supplied. max_jobs is the retained acceptance-record count limit, an integer
    from 1 through 4096. max_bytes limits total encoded retained-record bytes, an
    integer from 16 MiB through 1 GiB. Limits reject excess without deletion/GC.
    """
    return JobAccess(
        authority, access, state_directory, max_jobs=max_jobs, max_bytes=max_bytes
    )


def bind_job(
    jobs: JobAccess,
    source: ExecutionBinding,
    plan: JobPlan,
    *,
    recorded_at: datetime,
    execution_id: str,
    timezone: tzinfo | None = None,
    claims: tuple[ClaimReceipt, ...] = (),
    issue_links: tuple[str, ...] = (),
) -> JobBinding:
    """Validate/render/materialize one actually completed whole source before sealing.

    Returns registered opaque binding, not accepted storage. Trusted observer must
    match canonical_job_payload and host anchor against actual completed runtime
    content before source issuance. Claims and issue links are host-supplied, not
    deserialized worker fields. Issue links reference observed user input.
    ValueError/CaptureDenied rejects unsafe admission; OSError propagates.
    """
    canonical = canonical_job_payload(plan)
    if (
        not isinstance(recorded_at, datetime)
        or recorded_at.utcoffset() is None
        or not _text(execution_id, 256)
        or type(claims) is not tuple
        or len(claims) > 5
    ):
        raise ValueError("Invalid job time/execution/proofs")
    if timezone is not None and not isinstance(timezone, tzinfo):
        raise ValueError("Invalid host timezone")
    # Freeze local offset/time once; no custom tzinfo or retry date is persisted.
    local = recorded_at.astimezone(timezone or recorded_at.astimezone().tzinfo)
    with jobs.authority._lock:
        jobs._application_guard()
        proposals: list[Proposal] = []
        for change in plan.changes:
            if isinstance(change, DailyChange):
                destination = jobs.authority._daily_path(local.date())
                payload = _payload(change.outcome)
                _proofs(change.outcome, claims)
            elif isinstance(change, PublicationChange):
                destination = change.destination.path
                payload = publication_payload(change.publication)
            else:
                destination = change.destination.path
                payload = publication_payload(domain_publication(change))
            expected = jobs.authority.snapshot(source, destination)
            if isinstance(
                change, (PreferenceOperation, ObservationOperation, ProjectOperation)
            ):
                admit_domain(jobs.authority, source, jobs.access, change, recorded_at)
            if isinstance(change, PublicationChange):
                if change.update is not None and (
                    not isinstance(change.update.content, str)
                    or len(change.update.content.encode()) > 8192
                ):
                    raise ValueError("Generated publication exceeds bound")
                if _requires_domain_adapter(expected) or (
                    change.update is not None
                    and _requires_domain_adapter(change.update.content)
                ):
                    raise ValueError("Reviewed domain job adapter required")
            proposals.append(Proposal(destination, payload, expected))
        key, seals = jobs.authority._seal_manifest(
            source,
            tuple(proposals),
            execution_id=execution_id,
            canonical_payload=canonical,
        )
        frozen: list[_Frozen] = []
        for change, proposal, seal in zip(plan.changes, proposals, seals, strict=True):
            if isinstance(change, DailyChange):
                evidence = _materialize_evidence(jobs.access, change.outcome.evidence)
                proofs = _proofs(change.outcome, claims)
                binding = CaptureBinding(
                    jobs.authority,
                    seal,
                    jobs.access,
                    recorded_at,
                    local.tzinfo,
                    claims,
                    issue_links=issue_links,
                )
                # Existing daily task/correction/ownership checks remain unchanged.
                new = _freeze_daily(binding, change.outcome)
                kind, change_id = "daily", change.outcome.activity_id
            elif isinstance(change, PublicationChange):
                new, evidence = _freeze_publication(
                    PublicationBinding(jobs.authority, seal, jobs.access, recorded_at),
                    change.publication,
                    change.update,
                )
                proofs = ()
                kind, change_id = "publication", change.publication.change_id
            else:
                context = PublicationBinding(
                    jobs.authority, seal, jobs.access, recorded_at
                )
                publication = domain_publication(change)
                update, diagnostics = prepare_domain(change, context)
                new, evidence = _freeze_publication(context, publication, update)
                proofs = freeze_domain_proof(change, context, new, diagnostics)
                kind, change_id = domain_kind(change), publication.change_id
            if len(new.encode()) > 1048576 or (
                proposal.expected is not None
                and len(proposal.expected.encode()) > 1048576
            ):
                raise ValueError("Frozen old/new note exceeds 1 MiB bound")
            frozen.append(
                _Frozen(
                    proposal.destination,
                    kind,
                    change_id,
                    proposal.content,
                    proposal.expected,
                    new,
                    evidence,
                    proofs,
                )
            )
        origin = jobs.authority.origin_receipt(seals[0]).origin
        envelope = _Envelope(
            1,
            str(jobs.authority.vault),
            jobs._scope_controls[key],
            origin,
            execution_id,
            plan.logical_id,
            canonical,
            recorded_at.isoformat(),
            local.isoformat(),
            tuple(frozen),
        )
        token = secrets.token_hex(32)
        jobs._admissions[token] = _Admission(plan, envelope, seals)
        return JobBinding(token, jobs)


# A binding is intentionally registered only in its owner. No global handle table.
def accept_job(binding: JobBinding, plan: JobPlan) -> JobResult:
    """Durably accept exact registered manifest, never apply notes or claim completion.

    binding fixes the host owner. Returns failed for mismatches/capacity/dedup,
    pending with no ID for authority veto. I/O failures propagate without ACK.
    """
    if not isinstance(binding, JobBinding):
        return _result(None, "failed", "unregistered-or-mismatched-job")
    jobs = binding.owner
    with jobs.authority._lock:
        jobs._guard()
        admission = jobs._admissions.get(binding.token)
        if admission is None or admission.plan != plan:
            return _result(None, "failed", "unregistered-or-mismatched-job")
        e = admission.envelope
        job_id = jobs._job_id(e)
        existing = jobs._records.get(job_id)
        if existing is not None:
            existing = jobs._read_record(job_id)
        try:
            jobs._application_guard()
            if jobs._check_application is not None:
                jobs._check_application(e.origin.location)
            if jobs._chat_veto(e.control_id):
                raise CaptureDenied("Original chat capture veto")
            for seal, file in zip(
                admission.seals, admission.envelope.files, strict=True
            ):
                actual = jobs.authority._read_job(seal)
                if existing is None and actual != file.old:
                    raise CaptureDenied("Admission snapshot changed")
                if existing is None and file.kind in DOMAIN_KINDS:
                    recheck_domain(
                        jobs.access, file.kind, file.payload, file.destination
                    )
        except CaptureDenied:
            if existing is not None and existing.envelope == e:
                return _result(
                    existing, "pending", "current-authority-or-conflict", job_id=job_id
                )
            return _result(None, "pending", "current-authority-or-conflict")
        if existing is not None:
            if existing.envelope != e:
                return _result(None, "failed", "conflicting-logical-identity")
            return _result(existing, job_id=job_id)
        for record in jobs._records.values():
            old = record.envelope
            if (
                old.origin.location,
                old.origin.session_id,
                old.origin.incarnation,
                old.execution_id,
            ) == (
                e.origin.location,
                e.origin.session_id,
                e.origin.incarnation,
                e.execution_id,
            ):
                if _json(asdict(old)) == _json(
                    {**asdict(e), "control_id": old.control_id}
                ):
                    return _result(record, job_id=jobs._job_id(old))
                return _result(None, "failed", "conflicting-execution-identity")
        record = _Record(e)
        data = jobs._record_data(record)
        try:
            # Round-trip tuples into the same closed JSON schema recovery reads.
            # A successful ACK must never introduce an unreadable ledger record.
            record = jobs._decode_record(
                job_id,
                json.loads(
                    _json({"data": data, "sha256": _hash(_json(data))}),
                    object_pairs_hook=_pairs,
                ),
            )
        except (CaptureDenied, ValueError, TypeError, UnicodeError, RecursionError):
            return _result(None, "failed", "invalid-frozen-record")
        encoded = len(_json({"data": data, "sha256": _hash(_json(data))}).encode())
        retained = sum(
            p.stat().st_size for p in jobs._jobs.iterdir() if p.suffix == ".json"
        )
        if (
            len(jobs._records) >= jobs._max_jobs
            or encoded + retained > jobs._max_bytes
            or encoded > _MAX_RECORD
        ):
            return _result(None, "failed", "ledger-capacity")
        jobs._write_record(job_id, record)
        jobs._records[job_id] = record
        return _result(record, job_id=job_id)


def _result(
    record: _Record | None,
    status: Literal["accepted", "applied", "pending", "failed"] | None = None,
    code: str | None = None,
    *,
    job_id: str | None = None,
) -> JobResult:
    if record is None:
        return JobResult(
            status or "failed",
            diagnostics=(() if code is None else (Diagnostic(code, "error", code),)),
        )
    e = record.envelope
    files = tuple(
        FileReceipt(
            NoteRef(f.destination),
            None if f.old is None else _hash(f.old),
            _hash(f.new),
            (f.change_id,),
        )
        for f in e.files[: record.cursor]
    )
    states = tuple(
        "applied"
        if i < record.cursor
        else "intent"
        if i == record.intent
        else "pending"
        for i in range(len(e.files))
    )
    actual = (
        "applied"
        if record.cursor == len(e.files)
        else "pending"
        if record.intent is not None or record.cursor
        else "accepted"
    )
    diagnostics = tuple(
        Diagnostic(
            "observation-conflict",
            "warning",
            "Resolution required for differing scoped results",
            NoteRef(file.destination),
        )
        for file in e.files
        if file.kind == "observation-v1" and json.loads(file.proofs[0])["diagnostics"]
    )
    return JobResult(
        status or actual,
        job_id,
        True,
        record.cursor,
        states,
        files,
        diagnostics
        if code is None
        else (Diagnostic(code, "warning", code), *diagnostics),
        e.control_id,
    )


def inspect_job(jobs: JobAccess, job_id: str) -> JobResult:
    """Read validated historical state even while revoked; no current certification.

    Returns safe result without echoing evidence/project text. Invalid identity or
    corruption denies; OSError propagates. No live producer or note read occurs.
    """
    with jobs.authority._lock:
        jobs._guard()
        record = jobs._read_record(job_id)
        jobs._records[job_id] = record
        return _result(record, job_id=job_id)


def list_jobs(jobs: JobAccess) -> tuple[JobResult, ...]:
    """Return bounded validated historical inspections, including uncertain ACKs.

    No write authority or producer existence is required. Corruption/stale owner
    raises OwnerUnavailable; I/O errors propagate. No evidence text is exposed.
    """
    with jobs.authority._lock:
        jobs._guard()
        for path in jobs._jobs.iterdir():
            if path.name.startswith(".job-"):
                continue
            if path.suffix != ".json" or not _DIGEST.fullmatch(path.stem):
                raise OwnerUnavailable("Unknown private ledger entry")
            jobs._records[path.stem] = jobs._read_record(path.stem)
        jobs._validate_dedup()
        jobs.authority._fsync_directory(jobs._jobs)
        return tuple(inspect_job(jobs, job_id) for job_id in sorted(jobs._records))


def select_job_ids(
    jobs: JobAccess,
    *,
    original_project: str,
    actor_id: str,
    include_control_roots: bool = False,
) -> tuple[str, ...]:
    """Return sorted historical IDs matching both exact trusted host selectors.

    jobs supplies verified work read access and exclusive ledger ownership.
    original_project and actor_id must be independently selected from actual native
    project/root state and the trusted logical actor, never worker claims or native
    ID equality. Selectors grant no read/write permission. No envelope, evidence,
    session identity or private project path is returned. Off/pause/restart preserve
    historical inspection, without restoring policy readiness, grants or mappings.

    ValueError rejects malformed selectors without echoing them. CaptureDenied or
    OwnerUnavailable rejects unavailable/corrupt/inherited ownership. OSError
    propagates. Selection writes no notes, jobs or controls and never authorizes
    application; authorize_job still requires independently selected current scope.
    """
    if not (
        _text(original_project, 4096)
        and Path(original_project).is_absolute()
        and _text(actor_id, 4096)
    ):
        raise ValueError("Invalid host job selection")
    with jobs.authority._lock:
        inspected = list_jobs(jobs)
        control_roots = jobs._control_roots() if include_control_roots else {}
        return tuple(
            result.job_id
            for result in inspected
            if result.job_id is not None
            and jobs._records[result.job_id].envelope.origin.actor_id == actor_id
            and (
                jobs._records[result.job_id].envelope.origin.location
                == original_project
                or (
                    include_control_roots
                    and control_roots.get(
                        jobs._records[result.job_id].envelope.control_id
                    )
                    == original_project
                )
            )
        )


def authorize_job(
    jobs: JobAccess,
    job_id: str,
    *,
    current_scope: RootScope,
    pending_only: bool = False,
) -> None:
    """Map validated original provenance to an independently selected CURRENT scope.

    Returns None. CaptureDenied rejects wrong project/grant, historical off/invalid,
    current policy/pause/binding controls. Never register/regrant from stored jobs,
    match native IDs or query a live producer. For a pending job, pending_only
    leaves durably saved files as historical receipts without projecting them
    into current scope. The mapping is revisioned and process-local.
    """
    with jobs.authority._lock:
        jobs._application_guard()
        record = jobs._read_record(job_id)
        e = record.envelope
        if jobs._check_application is not None:
            jobs._check_application(e.origin.location)
        control = _object(
            jobs._controls().get(e.control_id),
            {"capture", "valid", "granted", "revision"},
        )
        if (
            control["capture"] is not True
            or control["valid"] is not True
            or jobs._chat_veto(e.control_id)
        ):
            raise CaptureDenied("Original controller capture veto")
        if not isinstance(current_scope, RootScope):
            raise CaptureDenied("Explicit current scope required")
        associated = jobs._scope_controls.get(current_scope.token)
        if associated != e.control_id and (
            any(r.envelope.control_id == associated for r in jobs._records.values())
            or any(
                a.envelope.control_id == associated for a in jobs._admissions.values()
            )
        ):
            # An unused fresh registration may attach historical control once.
            # Never detach accepted or prepared jobs from their effective controls.
            raise CaptureDenied("Current scope already has an original association")
        if any(
            key != current_scope.token and identity == e.control_id
            for key, identity in jobs._scope_controls.items()
        ):
            raise CaptureDenied(
                "Original controller association already has a current scope"
            )
        root = jobs.authority._root(current_scope)
        if root.location != e.origin.location:
            raise CaptureDenied("Original project mapping mismatch")
        first_file = (
            record.cursor if pending_only and record.cursor < len(e.files) else 0
        )
        receipts = tuple(
            OriginReceipt(
                e.origin, Proposal(f.destination, f.payload, f.old), e.execution_id
            )
            for f in e.files[first_file:]
        )
        seals = jobs.authority._rehydrate_job(
            current_scope, receipts, canonical_payload=e.canonical
        )
        # Deliberate trusted mapping attaches original control association, not IDs.
        jobs._scope_controls[current_scope.token] = e.control_id
        jobs._control_changed()
        jobs._mappings[job_id] = _Mapping(
            current_scope,
            root.epoch,
            jobs.authority._generation,
            cast(
                int, cast(dict[str, object], jobs._controls()[e.control_id])["revision"]
            ),
            jobs._policy_epoch,
            first_file,
            seals,
        )


def resume_job(jobs: JobAccess, job_id: str) -> JobResult:
    """Apply bounded ordered frozen files with durable intent and receipt/cursor.

    Returns pending for missing/current veto or exact-byte human conflict, retaining
    historical receipts. Reconcile only exact new bytes with durable intent under
    CURRENT mapped authority. Sources/proofs are historical, never reissued. I/O
    exceptions propagate without claiming persistence. Lock releases between files.
    """
    while True:
        with jobs.authority._lock:
            jobs._guard()
            record = jobs._read_record(job_id)
            try:
                jobs._application_guard()
                if jobs._check_application is not None:
                    jobs._check_application(record.envelope.origin.location)
                mapping = jobs._mappings.get(job_id)
                if mapping is None:
                    raise CaptureDenied("Current mapping required")
                root = jobs.authority._root(mapping.scope)
                control = _object(
                    jobs._controls().get(record.envelope.control_id),
                    {"capture", "valid", "granted", "revision"},
                )
                if jobs._chat_veto(record.envelope.control_id):
                    raise CaptureDenied("Original chat capture veto")
                if (
                    mapping.epoch,
                    mapping.generation,
                    mapping.revision,
                    mapping.policy_epoch,
                ) != (
                    root.epoch,
                    jobs.authority._generation,
                    control["revision"],
                    jobs._policy_epoch,
                ):
                    raise CaptureDenied("Stale current mapping")
                if record.cursor < mapping.first_file:
                    raise CaptureDenied("Job progress predates current mapping")
                # All-applied retries still check CURRENT authority, never recertify.
                if record.cursor == len(record.envelope.files):
                    for seal in mapping.seals:
                        jobs.authority._read_job(seal)
                    return _result(record, job_id=job_id)
                file = record.envelope.files[record.cursor]
                if file.kind == "publication" and (
                    _requires_domain_adapter(file.new)
                    or _requires_domain_adapter(file.old)
                ):
                    raise CaptureDenied("Reviewed domain job adapter required")
                seal = mapping.seals[record.cursor - mapping.first_file]
                actual = jobs.authority._read_job(seal)
                if file.kind in DOMAIN_KINDS:
                    recheck_domain(
                        jobs.access, file.kind, file.payload, file.destination
                    )
                if actual == file.new and (
                    record.intent == record.cursor or file.old == file.new
                ):
                    jobs.authority._sync_job(seal, file.new)
                elif actual == file.old:
                    record.intent = record.cursor
                    jobs._write_record(job_id, record)  # WAL before any rename.
                    prepared = jobs.authority._prepare_job(seal, file.new)
                    jobs.authority.commit(prepared)
                    jobs.authority._sync_job(seal, file.new)
                else:
                    raise CaptureDenied("Frozen snapshot conflict")
                record.cursor += 1
                record.intent = None
                jobs._write_record(job_id, record)  # Receipt and cursor same record.
                jobs._records[job_id] = record
            except CaptureDenied:
                return _result(
                    record, "pending", "current-authority-or-conflict", job_id=job_id
                )
