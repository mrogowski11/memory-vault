"""In-process purpose authority, independent of native project edit mode.

Only a trusted controller may call administrative methods. Give workers only a
proposal adapter, never this object. This is not a sandbox against main-host code
and not a durable job queue. All accepted controls and per-file commits share one
lock. Fresh submissions require verified runtime registration. Sealed provenance
may outlive the producer under the explicitly approved accepted-job lifetime.
Under the 2026-11-05 decision, native memory_propose permissions govern submission
only. Consume a validated completed proposal separately under the current grant.
"""

import os
import secrets
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path, PurePosixPath
from threading import RLock
from typing import Literal, Protocol

RootMode = Literal["work-plan", "work-build", "readonly", "unknown"]


class CaptureDenied(ValueError):
    """Authority is absent, paused, stale, out of scope, or conflicted."""


@dataclass(frozen=True)
class RootScope:
    """Opaque controller-owned application scope, never a native session ID."""

    token: str


@dataclass(frozen=True)
class VerifiedOrigin:
    """Immutable verified native session_id/root_id/Location/incarnation provenance.

    The trusted observer verifies actual runtime state before constructing this.
    Deserialized fields or a copied origin value grant no application authority.
    actor_id is optional trusted HOST configuration identifying the logical agent,
    not a native worker/chat ID or model field. The observer binds it to the actual
    registered source. Empty means unknown ownership, never a shared task owner.
    """

    session_id: str
    root_id: str
    location: str
    incarnation: str
    actor_id: str = ""


@dataclass(frozen=True)
class MemoryCaptureGrant:
    """Trusted root and approved exact destinations or project article namespace."""

    root_id: str | RootScope
    destinations: tuple[str, ...]
    article_directory: str | None = None

    def allows_article(self, destination: str) -> bool:
        """Check a canonical direct Markdown child of the approved article folder."""
        path = PurePosixPath(destination)
        return (
            self.article_directory is not None
            and path.parent.as_posix() == self.article_directory
            and str(path) == destination
            and path.suffix == ".md"
        )

    def allows(self, destination: str) -> bool:
        """Return whether the grant includes the destination; no filesystem I/O."""
        return destination in self.destinations or self.allows_article(destination)


@dataclass(frozen=True)
class ExecutionBinding:
    """Opaque trusted-runtime registration, not caller-supplied authority fields."""

    token: str


@dataclass(frozen=True)
class CheckpointAuthority:
    """Opaque current input-admission lease, never a proposal or accepted job."""

    token: str


@dataclass(frozen=True)
class _Binding:
    """Controller-owned runtime identity and revisions."""

    session_id: str
    root_id: str
    location: str
    epoch: int
    generation: int
    origin: VerifiedOrigin | None = None


@dataclass(frozen=True)
class Proposal:
    """Model-supplied relative destination/content, with expected previous text.

    expected=None means create only. The narrow writer must separately validate
    evidence, ownership and note conventions before calling this authority seam.
    expected is encoded as exact UTF-8 bytes, preserving explicit CRLF or CR.
    """

    destination: str
    content: str
    expected: str | None = None


@dataclass(frozen=True)
class PreparedCapture:
    """Opaque token returned by prepare; callers cannot manufacture authority."""

    token: str


@dataclass(frozen=True)
class OriginReceipt:
    """Historical origin/proposal/execution_id evidence, not a grant or capability."""

    origin: VerifiedOrigin
    proposal: Proposal
    execution_id: str


@dataclass(frozen=True)
class SealedProposal:
    """Opaque in-memory receipt reference; no durable accepted-job guarantee."""

    token: str


@dataclass
class _Root:
    location: str
    mode: RootMode
    epoch: int = 1
    capture: bool = True
    valid: bool = True
    grant: MemoryCaptureGrant | None = None


class _Owner(Protocol):
    """Private durable owner integration, not a worker or network interface."""

    def _guard(self) -> None: ...

    def _application_guard(self) -> None:
        """Require current application policy and owner lifetime after callbacks."""
        ...

    def _control_changed(self, *, policy: bool = False) -> None: ...


class CaptureAuthority:
    """Trusted synchronous controller with no network/client/process API."""

    def __init__(
        self,
        vault: Path,
        *,
        daily_directory: str | None = None,
        publication_destinations: tuple[str, ...] = (),
    ) -> None:
        """Bind vault and optional trusted existing shared daily_directory.

        Returns None. OSError/ValueError reject invalid host configuration. Daily
        opt-in permits only dated immediate children under dev, never raw or ADRs.
        publication_destinations opts into exact collaborative dev notes only,
        separately from daily scope. It never permits policy, ADR or instructions.
        No directory is created. Existing wiki-only callers retain their scope.
        """
        if (
            not vault.is_absolute()
            or vault.is_symlink()
            or vault.resolve(strict=True) != vault
        ):
            raise CaptureDenied("Vault must be absolute and nonsymlink")
        self._vault = vault.resolve(strict=True)
        self._vault_identity = self._identity(self._vault)
        self._lock = RLock()
        self._roots: dict[str, _Root] = {}
        self._bindings: dict[str, _Binding] = {}
        self._prepared: dict[str, tuple[_Binding, Proposal]] = {}
        self._receipts: dict[str, tuple[_Binding, OriginReceipt]] = {}
        self._manifests: dict[str, tuple[str, tuple[SealedProposal, ...]]] = {}
        self._consumed_sources: set[str] = set()
        self._checkpoint_leases: dict[str, _Binding] = {}
        self._input_scopes: set[str] = set()
        self._checkpoint_store: object | None = None
        self._generation = 1
        self._paused = False
        self._owner: _Owner | None = None
        self._daily_directory = daily_directory
        self._publication_destinations = publication_destinations
        if (
            type(publication_destinations) is not tuple
            or any(not isinstance(p, str) for p in publication_destinations)
            or len(set(publication_destinations)) != len(publication_destinations)
        ):
            raise CaptureDenied("Invalid collaborative publication configuration")
        for destination in publication_destinations:
            relative = Path(destination)
            if (
                len(relative.parts) < 3
                or relative.parts[0] != "dev"
                or "adr" in relative.parts
                or self._protected(destination)
                or self._is_daily(destination)
            ):
                raise CaptureDenied("Unsafe collaborative publication destination")
            self._target(destination)
        if daily_directory is not None:
            relative = Path(daily_directory)
            if (
                str(relative) != daily_directory
                or relative.is_absolute()
                or len(relative.parts) < 2
                or relative.parts[0] != "dev"
                or any(p in ("..", "adr") for p in relative.parts)
            ):
                raise CaptureDenied("Unsafe shared daily directory")
            self.daily_destination(date(2000, 1, 1))

    def daily_destination(self, day: date) -> str:
        """Return host-configured canonical destination for day; deny unsafe scope.

        CaptureDenied rejects missing opt-in or invalid paths; OSError propagates.
        The writer derives day from the host's recorded timestamp/timezone.
        """
        destination = self._daily_path(day)
        self._target(destination)
        return destination

    def _daily_path(self, day: date) -> str:
        """Return configured lexical path for day without filesystem access.

        CaptureDenied rejects missing opt-in or a non-date day. This proves no
        path safety or source authority; admission must use checked snapshot next.
        """
        if self._daily_directory is None or type(day) is not date:
            raise CaptureDenied("Shared daily scope not configured")
        return f"{self._daily_directory}/{day.isoformat()}.md"

    @property
    def vault(self) -> Path:
        """Return fixed canonical vault, without mutable controls or authority."""
        return self._vault

    def snapshot(self, binding: ExecutionBinding, destination: str) -> str | None:
        """Read exact UTF-8 snapshot for trusted binding/destination, or None.

        CaptureDenied rejects absent/current authority, unsafe scope and oversized
        notes. OSError/UnicodeError propagate. No model-selected root is accepted.
        """
        with self._lock:
            current = self._bindings.get(binding.token)
            if current is None or binding.token in self._consumed_sources:
                raise CaptureDenied("Unregistered or consumed source")
            root = self._check_root(current)
            if root.grant is None or not root.grant.allows(destination):
                raise CaptureDenied("Destination outside explicit grant")
            raw = self._read(self._target(destination))
            return raw.decode("utf-8") if raw is not None else None

    @staticmethod
    def _read(target: Path) -> bytes | None:
        """Return bounded exact target bytes/None; deny >1 MiB; I/O propagates."""
        if not target.exists():
            return None
        with target.open("rb") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise CaptureDenied("Capture snapshot exceeds 1 MiB")
        return raw

    @staticmethod
    def _identity(path: Path) -> tuple[int, int]:
        """Return path device/inode; filesystem errors propagate."""
        stat = path.stat()
        return stat.st_dev, stat.st_ino

    def register_root(self, root_id: str, location: str, *, mode: RootMode) -> None:
        """Register legacy explicit scope key/location/mode; deny duplicate/invalid.

        New intake uses register_scope so a reused native ID cannot attach authority.
        This administrative compatibility entry is never a deserialization API.
        """
        with self._lock:
            if self._owner is not None:
                self._owner._guard()
            if not root_id or not location or not Path(location).is_absolute():
                raise CaptureDenied("Missing root or absolute location")
            if root_id in self._roots or mode not in (
                "work-plan",
                "work-build",
                "readonly",
                "unknown",
            ):
                raise CaptureDenied("Duplicate root or unknown mode")
            self._roots[root_id] = _Root(location, mode)
            self._changed()

    def register_scope(self, location: str, *, mode: RootMode) -> RootScope:
        """Return fresh grantless application scope at original location/mode.

        CaptureDenied rejects invalid registration. No native ID or copied history
        selects an existing scope; only the trusted controller holds this handle.
        """
        scope = RootScope(secrets.token_urlsafe(32))
        self.register_root(scope.token, location, mode=mode)
        return scope

    def register_grant(self, grant: MemoryCaptureGrant) -> None:
        """Accept trusted exact-scope grant; deny readonly/unknown or invalid scope.

        Returns None. OSError propagates; CaptureDenied rejects authority/scope.
        Replacing a grant invalidates outstanding bindings and preparations.
        """
        with self._lock:
            root = self._root(grant.root_id)
            if root.mode not in ("work-plan", "work-build") or not root.valid:
                raise CaptureDenied("Root not eligible for explicit capture grant")
            if not 1 <= len(grant.destinations) <= 5 or len(
                set(grant.destinations)
            ) != len(grant.destinations):
                raise CaptureDenied("Grant requires one to five distinct destinations")
            for destination in grant.destinations:
                self._target(destination)
            if grant.article_directory is not None:
                relative = PurePosixPath(grant.article_directory)
                directory = self._vault / relative
                if (
                    relative.parts[:2] != ("wiki", "concepts")
                    or len(relative.parts) != 3
                    or relative.name.startswith(".")
                    or str(relative) != grant.article_directory
                    or directory.resolve() != directory
                    or not directory.is_dir()
                ):
                    raise CaptureDenied("Canonical project article directory required")
            root.grant = grant
            root.epoch += 1
            self._changed()

    def checkpoint_authority(self, scope: RootScope) -> CheckpointAuthority:
        """Return current host input lease for independently selected scope.

        CaptureDenied rejects missing/off/paused/revoked authority before data-root
        I/O. No native provenance is certified by this lease. The service must
        obtain evidence directly from its actual native observer. No files written.
        """
        with self._lock:
            if not isinstance(scope, RootScope):
                raise CaptureDenied("Explicit input scope required")
            root = self._roots.get(scope.token)
            if (
                root is None
                or root.grant is None
                or not root.capture
                or not root.valid
                or self._paused
                or root.mode not in ("work-plan", "work-build")
            ):
                raise CaptureDenied("Current input authority required")
            binding = _Binding(
                "", scope.token, root.location, root.epoch, self._generation
            )
            self._check_root(binding)
            if len(self._checkpoint_leases) >= 4096:
                raise CaptureDenied("Input lease capacity exceeded")
            lease = CheckpointAuthority(secrets.token_urlsafe(32))
            self._checkpoint_leases[lease.token] = binding
            return lease

    def check_checkpoint(self, lease: CheckpointAuthority) -> RootScope:
        """Return lease's CURRENT scope without vault reads; stale/forged leases deny.

        The caller holds the common lock through admission/ACK. This check alone
        neither persists evidence nor advances checkpoint/application coverage.
        """
        with self._lock:
            binding = self._checkpoint_leases.get(lease.token)
            if binding is None:
                raise CaptureDenied("Unknown input lease")
            # Test authority before owner state access on grantless/off denial.
            root = self._roots.get(binding.root_id)
            if (
                root is None
                or root.grant is None
                or not root.capture
                or not root.valid
                or self._paused
                or root.epoch != binding.epoch
                or self._generation != binding.generation
            ):
                raise CaptureDenied("Input authority stale or absent")
            self._check_root(binding)
            return RootScope(binding.root_id)

    def pin_checkpoint_scope(self, lease: CheckpointAuthority) -> None:
        """Pin live input scope against historical reassociation; denial propagates.

        Returns None. A separate explicit recovery scope is required for old jobs.
        No grant/control is restored from checkpoint records.
        """
        with self._lock:
            self._input_scopes.add(self.check_checkpoint(lease).token)

    def bind_worker(
        self,
        session_id: str,
        root_id: str | RootScope,
        location: str,
        *,
        origin: VerifiedOrigin | None = None,
    ) -> ExecutionBinding:
        """Bind actual API child/parent/location; return revisioned binding.

        Controller must verify child parentID, agent and explicit session rules
        BEFORE calling. Denies absent/paused authority or mismatched location.
        origin is trusted verified provenance for one completed proposal seal.
        """
        with self._lock:
            root = self._root(root_id)
            binding = _Binding(
                session_id,
                self._key(root_id),
                location,
                root.epoch,
                self._generation,
                origin,
            )
            if not session_id or session_id == root_id or location != root.location:
                raise CaptureDenied("Invalid runtime child binding")
            if origin is not None and (
                origin.session_id != session_id
                or origin.location != location
                or not origin.incarnation
                or not origin.root_id
                or origin.root_id == session_id
                or not isinstance(origin.actor_id, str)
                or (
                    origin.actor_id
                    and (
                        len(origin.actor_id) > 64
                        or not origin.actor_id.isascii()
                        or not origin.actor_id[0].isalnum()
                        or not all(c.isalnum() or c in "_-" for c in origin.actor_id)
                    )
                )
            ):
                raise CaptureDenied("Invalid verified origin registration")
            self._check_root(binding)
            token = secrets.token_urlsafe(32)
            self._bindings[token] = binding
            return ExecutionBinding(token)

    def set_capture(self, root_id: str | RootScope, enabled: bool) -> None:
        """Accept session capture state; return only after it takes effect.

        Denies unknown roots or nonboolean enabled. Recall is not controlled here.
        Epoch changes invalidate old work even when subsequently re-enabled.
        """
        with self._lock:
            if type(enabled) is not bool:
                raise CaptureDenied("Capture state must be boolean")
            root = self._root(root_id)
            root.capture = enabled
            root.epoch += 1
            self._changed()

    def global_pause(self, paused: bool) -> None:
        """Accept global paused state; return effective ACK, deny nonboolean input.

        Generation changes invalidate previous bindings; resume needs fresh checks.
        """
        with self._lock:
            if self._owner is not None:
                self._owner._guard()
            self._set_pause(paused)
            self._changed()

    def _set_pause(self, paused: bool) -> None:
        """Update the pause and generation under the caller's owner lock."""
        if type(paused) is not bool:
            raise CaptureDenied("Pause state must be boolean")
        self._paused = paused
        self._generation += 1

    def invalidate_root(self, root_id: str | RootScope) -> None:
        """Accept application-policy/lifecycle/eligibility revocation; return None.

        Denies unknown scopes. This revokes CURRENT application eligibility/binding,
        not historical chat move/delete/producer-role state after receipt sealing.
        """
        with self._lock:
            root = self._root(root_id)
            root.valid = False
            root.epoch += 1
            self._changed()

    def reload_policy(self) -> None:
        """Invalidate all grants/bindings on accepted policy reload; return None."""
        with self._lock:
            if self._owner is not None:
                self._owner._guard()
            self._generation += 1
            for root in self._roots.values():
                root.grant = None
                root.epoch += 1
            self._changed(policy=True)

    def _changed(self, *, policy: bool = False) -> None:
        """Persist effective controls before ACK; owner failures block all writes."""
        if self._owner is not None:
            self._owner._control_changed(policy=policy)

    def _seal_manifest(
        self,
        source: ExecutionBinding,
        proposals: tuple[Proposal, ...],
        *,
        execution_id: str,
        canonical_payload: str,
    ) -> tuple[str, tuple[SealedProposal, ...]]:
        """Seal one verified source's bounded manifest; deny invalid/current vetoes.

        Returns private scope key and ordered projections, writing no files. The
        reviewed broker has compared the completed whole canonical source payload.
        Each projection is fixed before consuming the source exactly once.
        """
        with self._lock:
            current = self._bindings.get(source.token)
            if (
                current is None
                or current.origin is None
                or source.token in self._consumed_sources
                or not execution_id
                or not isinstance(canonical_payload, str)
                or not canonical_payload
                or len(canonical_payload.encode()) > 8192
                or not 1 <= len(proposals) <= 5
                or len({p.destination for p in proposals}) != len(proposals)
            ):
                raise CaptureDenied("Invalid or consumed manifest source")
            for proposal in proposals:
                self._check(current, proposal)
            seals: list[SealedProposal] = []
            for proposal in proposals:
                token = secrets.token_urlsafe(32)
                self._receipts[token] = (
                    current,
                    OriginReceipt(current.origin, proposal, execution_id),
                )
                seals.append(SealedProposal(token))
            self._consumed_sources.add(source.token)
            self._manifests[secrets.token_hex(32)] = canonical_payload, tuple(seals)
            return current.root_id, tuple(seals)

    def _rehydrate_job(
        self,
        scope: RootScope,
        receipts: tuple[OriginReceipt, ...],
        *,
        canonical_payload: str,
    ) -> tuple[SealedProposal, ...]:
        """Private owner-only rehydration from validated ledger and explicit scope.

        Returns fresh projections without restoring grants/epochs/native bindings.
        CaptureDenied rejects missing owner/current scope/project or target mapping.
        """
        with self._lock:
            if self._owner is None:
                raise CaptureDenied("Durable owner required")
            if scope.token in self._input_scopes and any(
                not any(
                    binding.root_id == scope.token and original == receipt
                    for binding, original in self._receipts.values()
                )
                for receipt in receipts
            ):
                raise CaptureDenied("Input-associated scope requires separate recovery")
            if (
                not 1 <= len(receipts) <= 5
                or len({r.proposal.destination for r in receipts}) != len(receipts)
                or len(canonical_payload.encode()) > 8192
                or not canonical_payload
            ):
                raise CaptureDenied("Invalid durable manifest")
            root = self._root(scope)
            seals: list[SealedProposal] = []
            for receipt in receipts:
                current = _Binding(
                    receipt.origin.session_id,
                    scope.token,
                    receipt.origin.location,
                    root.epoch,
                    self._generation,
                    receipt.origin,
                )
                self._check_root(current)
                if root.grant is None or not root.grant.allows(
                    receipt.proposal.destination
                ):
                    raise CaptureDenied("Job outside current grant")
                self._target(receipt.proposal.destination)
                token = secrets.token_urlsafe(32)
                self._receipts[token] = current, receipt
                seals.append(SealedProposal(token))
            self._manifests[secrets.token_hex(32)] = canonical_payload, tuple(seals)
            return tuple(seals)

    def _read_job(self, sealed: SealedProposal) -> str | None:
        """Read a registered job projection under current authority; I/O propagates."""
        with self._lock:
            current, receipt = self._job_receipt(sealed)
            root = self._check_root(current)
            if root.grant is None or not root.grant.allows(
                receipt.proposal.destination
            ):
                raise CaptureDenied("Job outside current grant")
            raw = self._read(self._target(receipt.proposal.destination))
            return raw.decode() if raw is not None else None

    def _prepare_job(self, sealed: SealedProposal, content: str) -> PreparedCapture:
        """Prepare exact frozen bytes; vetoes/conflicts deny, no writes."""
        with self._lock:
            current, receipt = self._job_receipt(sealed)
            proposal = Proposal(
                receipt.proposal.destination, content, receipt.proposal.expected
            )
            self._check(current, proposal)
            token = secrets.token_urlsafe(32)
            self._prepared[token] = current, proposal
            return PreparedCapture(token)

    def _job_receipt(self, sealed: SealedProposal) -> tuple[_Binding, OriginReceipt]:
        """Return only registered bounded-manifest projection; deny unknown seals."""
        item = self._receipts.get(sealed.token)
        if (
            self._owner is None
            or item is None
            or not any(
                sealed in projections for _, projections in self._manifests.values()
            )
        ):
            raise CaptureDenied("Unknown job projection")
        return item

    def _sync_job(self, sealed: SealedProposal, content: str) -> None:
        """Certify exact renamed bytes under current authority; fsync parent."""
        with self._lock:
            if self._read_job(sealed) != content:
                raise CaptureDenied("Concurrent edit conflict")
            _, receipt = self._receipts[sealed.token]
            self._fsync_directory(self._target(receipt.proposal.destination).parent)

    def prepare(self, binding: ExecutionBinding, proposal: Proposal) -> PreparedCapture:
        """Validate bound proposal; return opaque in-memory preparation.

        CaptureDenied covers authority, scope, size and conflict errors; OSError
        propagates. No file is written. Call commit separately for each file.
        A completed model proposal is not a durable accepted Capture Job; only a
        trusted controller may turn validated proposal data into this preparation.
        """
        with self._lock:
            if binding.token in self._consumed_sources:
                raise CaptureDenied("Source registration consumed")
            current = self._bindings.get(binding.token)
            if current is None:
                raise CaptureDenied("Unregistered execution binding")
            self._check(current, proposal)
            token = secrets.token_urlsafe(32)
            self._prepared[token] = current, proposal
            return PreparedCapture(token)

    def seal(
        self, binding: ExecutionBinding, proposal: Proposal, *, execution_id: str
    ) -> SealedProposal:
        """Seal controller-verified completed proposal; return in-memory receipt ref.

        The trusted observer must validate the actual completed tool state and its
        registered incarnation before calling. CaptureDenied rejects consumed or
        unverified sources, stale/absent grants, scope and conflict errors. No note
        is written. The binding is single-seal and cannot authorize another intake.
        """
        with self._lock:
            if binding.token in self._consumed_sources:
                raise CaptureDenied("Source registration consumed")
            current = self._bindings.get(binding.token)
            if current is None or current.origin is None or not execution_id:
                raise CaptureDenied("Unverified origin or execution")
            self._check(current, proposal)
            receipt = OriginReceipt(current.origin, proposal, execution_id)
            token = secrets.token_urlsafe(32)
            self._receipts[token] = current, receipt
            self._consumed_sources.add(binding.token)
            return SealedProposal(token)

    def origin_receipt(self, sealed: SealedProposal) -> OriginReceipt:
        """Return immutable historical evidence; deny unknown/forged receipt refs."""
        with self._lock:
            item = self._receipts.get(sealed.token)
            if item is None:
                raise CaptureDenied("Unknown sealed receipt")
            return item[1]

    def prepare_receipt(self, sealed: SealedProposal) -> PreparedCapture:
        """Prepare sealed proposal under CURRENT scope/grant; return pure preparation.

        No live producer lookup is required. CaptureDenied rejects unknown receipt,
        current pause/invalid eligibility/policy/scope/conflict. Fresh revisions
        permit deliberate resume after off, never reuse stale prepared approvals.
        OSError propagates. Durable recording/recovery remains ticket #10.
        """
        with self._lock:
            item = self._receipts.get(sealed.token)
            if item is None:
                raise CaptureDenied("Unknown sealed receipt")
            original, receipt = item
            root = self._root(original.root_id)
            current = _Binding(
                original.session_id,
                original.root_id,
                original.location,
                root.epoch,
                self._generation,
                original.origin,
            )
            self._check(current, receipt.proposal)
            token = secrets.token_urlsafe(32)
            self._prepared[token] = current, receipt.proposal
            return PreparedCapture(token)

    def prepare_daily_receipt(
        self, sealed: SealedProposal, appended: str
    ) -> PreparedCapture:
        """Prepare narrow daily append from sealed origin and exact old snapshot.

        sealed selects original scope/destination/expected bytes; appended is the
        writer-validated new section, at most 8 KiB. Returns a preparation under
        CURRENT authority. CaptureDenied rejects scope/size/conflict; OSError
        propagates. Never changes original evidence or consults a live producer.
        """
        with self._lock:
            item = self._receipts.get(sealed.token)
            if item is None:
                raise CaptureDenied("Unknown sealed receipt")
            original, receipt = item
            if (
                not self._is_daily(receipt.proposal.destination)
                or not isinstance(appended, str)
                or len(appended.encode()) > 8192
            ):
                raise CaptureDenied("Invalid daily append")
            proposal = Proposal(
                receipt.proposal.destination,
                (receipt.proposal.expected or "") + appended,
                receipt.proposal.expected,
            )
            root = self._root(original.root_id)
            current = _Binding(
                original.session_id,
                original.root_id,
                original.location,
                root.epoch,
                self._generation,
                original.origin,
            )
            self._check(current, proposal)
            token = secrets.token_urlsafe(32)
            self._prepared[token] = current, proposal
            return PreparedCapture(token)

    def read_daily_receipt(self, sealed: SealedProposal) -> str | None:
        """Read sealed daily target under serialized CURRENT application authority.

        sealed selects its original scope/target, never a worker-supplied path.
        Returns exact bounded UTF-8 text or None for an absent file. CaptureDenied
        rejects unknown seals, current vetoes, unsafe/out-of-grant targets and
        snapshots over 1 MiB. OSError/UnicodeError propagate. This read creates no
        preparation/job and does not rewrite notes or revoke historical receipts.
        Native producer lifetime is not consulted. Valid deliberate resume uses
        current epochs/generation, not the original preparation's saved approval.
        """
        with self._lock:
            item = self._receipts.get(sealed.token)
            if item is None:
                raise CaptureDenied("Unknown sealed receipt")
            original, receipt = item
            root = self._root(original.root_id)
            current = _Binding(
                original.session_id,
                original.root_id,
                original.location,
                root.epoch,
                self._generation,
                original.origin,
            )
            root = self._check_root(current)
            destination = receipt.proposal.destination
            if (
                not self._is_daily(destination)
                or root.grant is None
                or destination not in root.grant.destinations
            ):
                raise CaptureDenied("Daily destination outside current explicit grant")
            raw = self._read(self._target(destination))
            return raw.decode("utf-8") if raw is not None else None

    def prepare_publication_receipt(
        self, sealed: SealedProposal, content: str
    ) -> PreparedCapture:
        """Prepare host-checked content against sealed exact destination/old bytes.

        Returns preparation under CURRENT original scope. CaptureDenied rejects
        absent seals, scope, authority, conflicts or >8-KiB content. OSError and
        UnicodeError propagate. Canonical historical proposal remains unchanged;
        domain evidence/ownership/preservation checks belong to publication.
        """
        with self._lock:
            current, receipt = self._publication_receipt(sealed)
            proposal = Proposal(
                receipt.proposal.destination, content, receipt.proposal.expected
            )
            self._check(current, proposal)
            token = secrets.token_urlsafe(32)
            self._prepared[token] = current, proposal
            return PreparedCapture(token)

    def read_publication_receipt(self, sealed: SealedProposal) -> str | None:
        """Return exact bounded text/None from sealed target under CURRENT authority.

        CaptureDenied rejects absent seals, unsafe/out-of-grant scope, current
        vetoes or >1-MiB snapshots. OSError/UnicodeError propagate. Neither an
        intact marker nor an old result waives this read's current checks.
        """
        with self._lock:
            _, receipt = self._publication_receipt(sealed)
            raw = self._read(self._target(receipt.proposal.destination))
            return raw.decode("utf-8") if raw is not None else None

    def _publication_receipt(
        self, sealed: SealedProposal
    ) -> tuple[_Binding, OriginReceipt]:
        """Return current original binding/receipt under the caller-held lock.

        sealed selects original provenance, not permission. Registered-root lookup
        only snapshots revisions before the retained full application gate. Unknown
        roots use the original guarded lookup/error order. CaptureDenied rejects
        absent seals, stale/vetoed scope or target; owner/I/O errors propagate.
        """
        item = self._receipts.get(sealed.token)
        if item is None:
            raise CaptureDenied("Unknown sealed receipt")
        original, receipt = item
        root = self._roots.get(self._key(original.root_id))
        if root is None:
            root = self._root(original.root_id)
        current = _Binding(
            original.session_id,
            original.root_id,
            original.location,
            root.epoch,
            self._generation,
            original.origin,
        )
        root = self._check_root(current)
        destination = receipt.proposal.destination
        if (
            not self._is_publication(destination)
            or root.grant is None
            or not root.grant.allows(destination)
        ):
            raise CaptureDenied("Publication outside current explicit grant")
        self._target(destination)
        return current, receipt

    def commit(self, prepared: PreparedCapture) -> Path:
        """Recheck token/current authority/conflict and atomically replace one file.

        Returns canonical destination. CaptureDenied leaves pending preparation
        and existing files intact. OSError propagates. Final check and rename share
        the control lock with no await. This does not make receipts crash-durable.
        """
        with self._lock:
            item = self._prepared.get(prepared.token)
            if item is None:
                raise CaptureDenied("Unknown or already committed preparation")
            binding, proposal = item
            target = self._commit(binding, proposal)
            del self._prepared[prepared.token]
            return target

    def commit_reviewed(
        self, lease: CheckpointAuthority, grant: MemoryCaptureGrant, proposal: Proposal
    ) -> Path:
        """Apply exact reviewed bytes under a live lease and human one-note grant.

        The trusted caller authenticates approval and rechecks evidence. The extra
        grant is valid only for this invocation, never registered for workers. Return
        the path; CaptureDenied rejects authority or revision drift, and I/O raises.
        """
        with self._lock:
            if (
                self.check_checkpoint(lease) != grant.root_id
                or grant.destinations != (proposal.destination,)
                or Path(proposal.destination).parts[:-1] != ("wiki", "concepts")
            ):
                raise CaptureDenied("Current exact human topic grant required")
            binding = self._checkpoint_leases[lease.token]
            if proposal.expected == proposal.content:
                target = self._check(binding, proposal, reviewed=grant)
                self._fsync_directory(target.parent)
                return target
            return self._commit(binding, proposal, reviewed=grant)

    def _commit(
        self,
        binding: _Binding,
        proposal: Proposal,
        *,
        reviewed: MemoryCaptureGrant | None = None,
    ) -> Path:
        """Validate and replace one file under the lock; denial and I/O propagate."""
        target = self._check(binding, proposal, reviewed=reviewed)
        descriptor, name = tempfile.mkstemp(prefix=".capture-", dir=target.parent)
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(proposal.content.encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            # Same controller lock through the final check AND synchronous rename.
            self._check(binding, proposal, reviewed=reviewed)
            os.replace(temporary, target)
            self._fsync_directory(target.parent)
            return target
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _key(root_id: str | RootScope) -> str:
        """Return controller scope key, not a native identity lookup."""
        return root_id.token if isinstance(root_id, RootScope) else root_id

    def _root(self, root_id: str | RootScope) -> _Root:
        """Return registered root_id; deny absent identities."""
        if self._owner is not None:
            self._owner._guard()
        return self._lookup_root(root_id)

    def _lookup_root(self, root_id: str | RootScope) -> _Root:
        """Return the current controller row after its caller's owner guard."""
        root = self._roots.get(self._key(root_id))
        if root is None:
            raise CaptureDenied("Unknown root")
        return root

    def _check_root(self, binding: _Binding) -> _Root:
        """Return currently authorized root for binding; deny stale/paused state."""
        if self._owner is not None:
            self._owner._application_guard()
        root = self._lookup_root(binding.root_id)
        if (
            self._paused
            or not root.capture
            or not root.valid
            or root.grant is None
            or root.mode not in ("work-plan", "work-build")
            or binding.epoch != root.epoch
            or binding.generation != self._generation
            or binding.location != root.location
        ):
            raise CaptureDenied("Capture paused, absent, invalid or stale")
        return root

    def _check(
        self,
        binding: _Binding,
        proposal: Proposal,
        *,
        reviewed: MemoryCaptureGrant | None = None,
    ) -> Path:
        """Return validated proposal target; deny forged binding/scope/conflict."""
        root = self._check_root(binding)
        grant = root.grant if reviewed is None else reviewed
        if grant is None or not grant.allows(proposal.destination):
            raise CaptureDenied("Destination outside explicit grant")
        if not isinstance(proposal.content, str):
            raise CaptureDenied("Invalid or oversized proposal")
        if len(proposal.content.encode()) > 8192 and not (
            self._is_daily(proposal.destination)
            and isinstance(proposal.expected, str)
            and proposal.content.startswith(proposal.expected)
            and len(proposal.content[len(proposal.expected) :].encode()) <= 8192
            and len(proposal.content.encode()) <= 1048576
        ):
            raise CaptureDenied("Invalid or oversized proposal")
        target = self._target(proposal.destination)
        actual = self._read(target)
        expected = (
            proposal.expected.encode("utf-8") if proposal.expected is not None else None
        )
        if actual != expected:
            raise CaptureDenied("Concurrent edit conflict")
        return target

    def _target(self, destination: str) -> Path:
        """Return canonical scoped Markdown target; reject unsafe paths/symlinks.

        Wiki, configured dated daily children or exact collaborative opt-ins only.
        No directory creation, raw, policy, ADR or folder-wide dev writes.
        """
        if self._owner is not None:
            self._owner._guard()
        relative = Path(destination)
        if (
            not destination
            or not relative.parts
            or "\\" in destination
            or "\x00" in destination
            or relative.is_absolute()
            or ".." in relative.parts
            or str(relative) != destination
            or (
                relative.parts[0] != "wiki"
                and not self._is_daily(destination)
                and destination not in self._publication_destinations
            )
            or relative.suffix != ".md"
            or self._protected(destination)
        ):
            raise CaptureDenied("Unsafe memory destination")
        if (
            self._vault.is_symlink()
            or self._identity(self._vault) != self._vault_identity
        ):
            raise CaptureDenied("Vault lifetime binding changed")
        target = self._vault
        for part in relative.parts:
            target = target / part
            if target.is_symlink():
                raise CaptureDenied("Symlink destination or ancestor")
        if not target.parent.is_dir() or not target.resolve().is_relative_to(
            self._vault
        ):
            raise CaptureDenied("Missing or escaping destination parent")
        if target.exists() and not target.is_file():
            raise CaptureDenied("Destination not a regular file")
        return target

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        """Durably flush path directory; OSError propagates, never a false ACK."""
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _protected(destination: str) -> bool:
        """Return whether destination names protected policy/instructions; no I/O."""
        relative = Path(destination)
        return "adr" in relative.parts or relative.name in (
            "AGENTS.md",
            "CLAUDE.md",
            "Vault-Conventions.md",
            "V1-Contract.md",
            "Work-Memory.md",
            "GLOSSARY.md",
        )

    def _is_publication(self, destination: str) -> bool:
        """Return whether destination has wiki or exact collaborative opt-in."""
        return (
            (
                Path(destination).parts[0:1] == ("wiki",)
                or destination in self._publication_destinations
            )
            and not self._protected(destination)
            and not self._is_daily(destination)
        )

    def _is_daily(self, destination: str) -> bool:
        """Return whether destination is an exact dated configured child; no I/O."""
        relative = Path(destination)
        if (
            self._daily_directory is None
            or str(relative.parent) != self._daily_directory
        ):
            return False
        try:
            return date.fromisoformat(relative.stem).isoformat() == relative.stem
        except ValueError:
            return False
