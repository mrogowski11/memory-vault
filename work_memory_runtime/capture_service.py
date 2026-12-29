"""Exclusive fixed host owner and bounded loopback ingress. Not an installed daemon.

Controls require protected host capabilities. Workers receive proposal-only glue,
not this service, scopes, callbacks or admin credentials. Normal host trust applies;
this is not isolation from processes already privileged as the operator.
Native after-events never acknowledge application controls. Uncoordinated native
application-authoritative mutation paths remain excluded before activation.
"""

import fcntl
import hmac
import io
import json
import os
import secrets
import socket
import stat
import struct
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import TCPServer
from threading import Lock, Thread, Timer, local
from time import monotonic
from typing import Literal, Self, cast
from zoneinfo import ZoneInfo

from .capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    CheckpointAuthority,
    MemoryCaptureGrant,
    RootMode,
    RootScope,
)
from .capture_policy import AutomaticCapturePolicy as AutomaticCapturePolicy
from .capture_recovery import (
    RECOVERY_CLIENT,
    CollectedAnalysis,
    RetryDispatch,
    RetryPreview,
    accept_collected_analysis,
    authorize_retry,
    capture_context,
    client_recovery,
    collect_analysis,
    configure_session_capture,
    recovery_command,
    same_capture_origin,
    settle_analysis_timeout,
)
from .deployment_config import private_bytes
from .host_proofs import HostAdmission, ProofDecision, candidate_identity
from .jira_lookup import JiraLookup
from .memory.adapters import (
    DomainOperation,
    ObservationOperation,
    PreferenceOperation,
    ProjectOperation,
)
from .memory.capture import (
    ActionStage,
    ClaimReceipt,
    CommunicationStage,
    DailyOutcome,
    FollowUp,
    SourceRole,
    _issue_links_in,
)
from .memory.checkpoints import (
    AnalysisInput,
    CheckpointResult,
    CheckpointStore,
    RootSpanCoverage,
    open_checkpoints,
)
from .memory.common import Evidence
from .memory.jobs import (
    DailyChange,
    JobAccess,
    JobPlan,
    JobResult,
    OwnerUnavailable,
    PublicationChange,
    accept_job,
    authorize_job,
    bind_job,
    canonical_job_payload,
    inspect_job,
    open_jobs,
    resume_job,
    select_job_ids,
)
from .memory.observations import decode_observation
from .memory.preferences import decode_preference_change
from .memory.projects import decode_project_update
from .memory.publication import (
    _apply_topic_preview,
    _prepare_topic_preview,
    _TopicPreview,
    _TopicRequest,
    decode_article,
)
from .memory.recall import (
    Citation,
    NoteRef,
    ReadAccess,
    RecallRequest,
    RecallResult,
    _denial,
    recall,
    search_work_vault,
)
from .memory.review import (
    DigestStore,
    PreparedDigest,
    ReviewAccess,
    ReviewResult,
    acknowledge_delivery,
    inspect_review,
    local_delivery_receipt,
    open_digest_store,
    prepare_digest,
    retire_prepared_digest,
)
from .native_capture import (
    EMPTY_ANALYSIS_PAYLOAD,
    CompletedSource,
    DeltaCursor,
    NativeAccess,
    NativeCapture,
    NativeMessage,
    NativeOrigin,
    NativeProofCollection,
    NativeRoot,
    NativeRootObservation,
    NativeRuntimeProfile,
    NativeSpan,
    NativeWorker,
    _text,
    _timestamp,
    native_chat_key,
)
from .native_history import HistoryLimit
from .project_registry import ProjectRegistryAccess, RegisteredProject
from .support import Deadline, JSONValue


class HostControl:
    """Protected host capability, not a claimed human boolean."""


@dataclass(frozen=True)
class ClientDeliveryPolicy:
    """Operator-approved client instance bootstrap, never repository plugin options.

    config/revision identify the independently approved closed policy. directory
    is an existing private descriptor directory outside project/vault roots.
    The operator attests that the selected PID runs the reviewed fixed entrypoint
    and verifier. File hashes and process metadata do not prove loaded code or
    physical UI behavior. Normal-host compromise is an accepted V1 risk.
    """

    config: Path
    revision: str
    directory: Path
    runtime_profile: NativeRuntimeProfile | None = None

    def snapshot(
        self, vault: Path, projects: tuple[Path, ...], deadline: Deadline | None = None
    ) -> tuple[object, ...]:
        """Return current protected source/process identities; unsafe inputs raise.

        vault/projects exclude caller-controlled configuration/source roots.
        CaptureDenied/OSError/ValueError reject unapproved shapes, revisions,
        modes, UID/PID/lifetime and changed paths. Reads are bounded and no process
        is executed. PID/command fields supplied over ingress are never used.
        deadline bounds process checks, default3s; the typed profile is mandatory.
        """
        if not isinstance(self.runtime_profile, NativeRuntimeProfile):
            raise CaptureDenied("Attested client runtime profile required")
        excluded = (vault, *projects)

        def source(
            path: Path, revision: str, limit: int = 131072
        ) -> tuple[tuple[int, int, str], bytes]:
            if any(path.is_relative_to(root) for root in excluded):
                raise CaptureDenied("Independent private client source required")
            _private_directory(path.parent, vault)
            if path.resolve(strict=True) != path:
                raise CaptureDenied("Canonical client source required")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                CaptureService._check_file(path)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or (info.st_dev, info.st_ino) != CaptureService._file_identity(path)
                ):
                    raise CaptureDenied("Client source replaced")
                raw = stream.read(limit + 1)
                digest = sha256(raw).hexdigest()
                if len(raw) > limit or digest != revision:
                    raise CaptureDenied("Current approved client revision required")
                current = os.fstat(stream.fileno())
                if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                    current.st_size,
                    current.st_mtime_ns,
                    current.st_ctime_ns,
                ) or (info.st_dev, info.st_ino) != CaptureService._file_identity(path):
                    raise CaptureDenied("Client source changed during read")
            return (info.st_dev, info.st_ino, digest), raw

        directory = _private_directory(self.directory, vault)
        if any(self.directory.is_relative_to(root) for root in excluded):
            raise CaptureDenied("Independent client descriptor directory required")
        config_identity, raw = source(self.config, self.revision, 8192)
        value = json.loads(raw, object_pairs_hook=_closed_pairs)
        if (
            not isinstance(value, dict)
            or set(value)
            != {"version", "purpose", "pid", "command_revision", "sources"}
            or type(value["version"]) is not int
            or value["version"] != 1
            or value["purpose"] != "native-digest-delivery"
            or type(value["pid"]) is not int
            or value["pid"] <= 0
            or not isinstance(value["command_revision"], str)
            or not isinstance(value["sources"], list)
            or not 1 <= len(value["sources"]) <= 8
        ):
            raise CaptureDenied("Explicit client-instance delivery policy required")
        identities = []
        contents: dict[Path, bytes] = {}
        for item in value["sources"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"path", "revision"}
                or not isinstance(item["path"], str)
                or not isinstance(item["revision"], str)
            ):
                raise CaptureDenied("Closed approved client sources required")
            path = Path(item["path"])
            current, content = source(path, item["revision"])
            identities.append(current)
            contents[path] = content
        proc = Path("/proc") / str(value["pid"])
        if proc.stat().st_uid != os.getuid():
            raise CaptureDenied("Current operator client process required")
        with (proc / "cmdline").open("rb") as stream:
            command = stream.read(8193)
        if (
            len(command) > 8192
            or sha256(command).hexdigest() != value["command_revision"]
        ):
            raise CaptureDenied("Selected client process command changed")
        with (proc / "stat").open() as stream:
            process_stat = stream.read(4097)
        fields = process_stat.rsplit(")", 1)[-1].split()
        if len(process_stat) > 4096 or len(fields) < 20 or fields[0] in ("Z", "X"):
            raise CaptureDenied("Live client process required")
        executable = (proc / "exe").stat()
        identity = (
            directory,
            config_identity,
            tuple(identities),
            value["pid"],
            fields[19],
            executable.st_dev,
            executable.st_ino,
            value["command_revision"],
        )
        if len(contents) != len(value["sources"]):
            raise CaptureDenied(
                "Distinct independently pinned candidate sources required"
            )
        verifiers = [
            Path(item["path"])
            for item in value["sources"]
            for role, _path, revision in self.runtime_profile.verifier_revisions
            if role == "ui-verifier" and item["revision"] == revision
        ]
        if len(verifiers) != 1:
            raise CaptureDenied("Selected reviewed UI verifier family required")
        verifier_directory = verifiers[0].parent
        bootstrap = verifier_directory / "client-runtime-bootstrap.json"
        manifest = verifier_directory / "package.json"
        cli = self.runtime_profile.configuration.parent / "cli.json"
        if any(path not in contents for path in (bootstrap, manifest, cli)):
            raise CaptureDenied(
                "Independently pinned candidate bootstrap/manifest/config required"
            )
        envelope = json.loads(contents[bootstrap], object_pairs_hook=_closed_pairs)
        profile = self.runtime_profile
        expected = profile.artifact.client_bootstrap(
            profile.executable, profile.family_revision
        )
        data = envelope.get("data") if isinstance(envelope, dict) else None
        if (
            not isinstance(envelope, dict)
            or set(envelope) != {"data", "sha256"}
            or not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data != expected
            or any(
                not isinstance(item, str) or not item.isascii() or len(item) > 4096
                for key, item in data.items()
                if key != "version"
            )
            or envelope["sha256"]
            != sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
        ):
            raise CaptureDenied(
                "Exact independently approved candidate bootstrap required"
            )
        package = json.loads(contents[manifest], object_pairs_hook=_closed_pairs)
        exports = package.get("exports") if isinstance(package, dict) else None
        entry = exports.get("./tui") if isinstance(exports, dict) else None
        if (
            not isinstance(entry, str)
            or not entry.startswith("./")
            or "/" in entry[2:]
            or entry[2:] in ("", ".", "..")
        ):
            raise CaptureDenied("Fixed approved client executable entry required")
        if verifier_directory / entry[2:] not in contents:
            raise CaptureDenied("Independently pinned client executable entry required")
        configuration = json.loads(contents[cli], object_pairs_hook=_closed_pairs)
        if not isinstance(configuration, dict) or configuration.get("plugins") != [
            str(verifier_directory)
        ]:
            raise CaptureDenied("Fixed approved client plugin configuration required")
        return (
            *identity,
            self.runtime_profile.family_revision,
            self.runtime_profile.client_snapshot(
                value["pid"], deadline or Deadline.after(3)
            ),
        )


@dataclass(frozen=True)
class ServiceContext:
    """Opaque verified native read context, not a grant or scope token."""

    token: str


@dataclass(frozen=True)
class AnalysisHandle:
    """Host worker association, never model-selected ancestry or administration."""

    token: str
    session_id: str = ""


@dataclass(frozen=True)
class DeliveryHandle:
    """Exact host digest preparation reference, not proof of client rendering."""

    token: str
    status: str
    summary: str = ""


@dataclass(frozen=True)
class AnalysisResult:
    """Actual completion/acceptance state, never worker labels or coverage."""

    status: Literal[
        "not-ready",
        "failed",
        "pending",
        "checked-no-change",
        "collected",
        "accepted",
        "timed-out",
    ]
    checkpoint_id: str
    job: JobResult | None = None
    proof_decisions: tuple[ProofDecision, ...] = ()


@dataclass(frozen=True)
class AnalysisPreparation:
    """Deterministic scheduling preparation, not uncertain native prompt admission."""

    status: Literal["prepared", "pending", "covered-by-input"]
    checkpoint_id: str
    input_kind: Literal["root-delta", "native-preloss-span"]
    in_flight: bool
    prior_input_refs: tuple[str, ...] = ()
    analysis: AnalysisHandle | None = None
    anchor: str = ""
    reason: str = ""


@dataclass(frozen=True)
class SpanAdmission:
    """Opaque host pre-loss input handle plus durable ACK, never a finished turn/job."""

    token: str
    checkpoint: CheckpointResult


@dataclass
class _Context:
    observation: NativeRootObservation
    origin: NativeOrigin
    scope: RootScope | None = None
    root: NativeRoot | None = None
    lease: CheckpointAuthority | None = None
    cursor: DeltaCursor | None = None
    inputs: set[str] = field(default_factory=set)
    proofs: dict[str, NativeProofCollection] = field(default_factory=dict)
    configured: bool = False


@dataclass
class _Session:
    """One actual observed birth's controller association, never a native-ID grant."""

    scopes: list[RootScope] = field(default_factory=list)
    off: bool = False
    revoked: bool = False
    history_limited: bool = False
    producer: ServiceContext | None = None
    rearm: bool = False
    resume_origin: NativeOrigin | None = None
    registration_failure: (
        Literal["registration-denied", "registration-unavailable"] | None
    ) = None


@dataclass(frozen=True)
class _Analysis:
    context: ServiceContext
    source: NativeWorker
    checkpoint_id: str
    anchor: str
    targets: tuple[tuple[str, str], ...] = ()
    projection: AnalysisInput | None = None
    prepared_prompt: str | None = None
    preparation_lease: CheckpointAuthority | None = None
    prompt_attempted: bool = False


@dataclass
class _DeliveryClient:
    """Private connected lifetime. Sequence/generation never authenticate a caller."""

    token: str
    expires: float
    sequence: int = 0
    generation: int = 0
    context: ServiceContext | None = None
    session: str = ""
    prepared: PreparedDigest | None = None
    transaction: str = ""
    transaction_expires: float = 0
    read: ReadAccess | None = None
    prepared_at: datetime | None = None
    last_frame: int = -1
    topics: dict[str, _TopicPreview] = field(default_factory=dict)
    retry_preview: RetryPreview | None = None


@dataclass(frozen=True)
class _NormalDigest:
    """One pending display bound to an actual local client and original native chat."""

    token: str
    peer: tuple[int, str, int, int]
    origin: NativeOrigin
    read: ReadAccess
    prepared: PreparedDigest
    expires: float


def _private_directory(path: Path, vault: Path) -> tuple[int, int]:
    """Check existing canonical mode-700 current-user host path; errors propagate."""
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or path.is_relative_to(vault)
        or not path.is_dir()
        or any(p.is_symlink() for p in (path, *path.parents))
    ):
        raise OwnerUnavailable("Private fixed service directory required")
    info = path.stat()
    if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise OwnerUnavailable("Private service directory ownership required")
    return info.st_dev, info.st_ino


def _closed_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous duplicate command fields, without object hooks/authority."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CaptureDenied("Duplicate command field")
        result[key] = value
    return result


def _daily_proposal(payload: str) -> DailyOutcome:
    """Decode existing DailyOutcome proposal only; never construct ClaimReceipt.

    payload must be closed bounded canonical JSON. Return proposal with exact
    stages, evidence and optional agent follow-up, without silent downgrading.
    Completed/verified/approval needs independent claims at core admission;
    sent remains unsupported. ValueError/CaptureDenied reject malformed fields.
    """
    value = json.loads(payload, object_pairs_hook=_closed_pairs)
    fields = {
        "activity_id",
        "summary",
        "action_stage",
        "evidence",
        "scope",
        "communication_stage",
        "source_role",
        "correction_of",
        "follow_up",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value["communication_stage"] == "sent"
    ):
        raise CaptureDenied("Closed daily proposal, no sent proof supported")
    raw_evidence = value["evidence"]
    if not isinstance(raw_evidence, list) or not 1 <= len(raw_evidence) <= 5:
        raise CaptureDenied("Bounded daily evidence required")
    evidence: list[Evidence] = []
    for item in raw_evidence:
        if (
            not isinstance(item, dict)
            or set(item) != {"text", "citation", "role"}
            or not isinstance(item["text"], str)
        ):
            raise CaptureDenied("Closed daily evidence required")
        citation = None
        if item["citation"] is not None:
            raw = item["citation"]
            if (
                not isinstance(raw, dict)
                or set(raw) != {"ref", "start_line", "end_line", "revision"}
                or not isinstance(raw["ref"], dict)
                or set(raw["ref"]) != {"path", "selector"}
            ):
                raise CaptureDenied("Closed daily citation required")
            citation = Citation(
                NoteRef(raw["ref"]["path"], raw["ref"]["selector"]),
                raw["start_line"],
                raw["end_line"],
                raw["revision"],
            )
        evidence.append(Evidence(item["text"], citation, item["role"]))
    task = value["follow_up"]
    follow_up = None
    if task is not None:
        if not isinstance(task, dict) or set(task) != {"task_id", "text", "state"}:
            raise CaptureDenied("Closed agent follow-up proposal required")
        follow_up = FollowUp(task["task_id"], task["text"], task["state"])
    return DailyOutcome(
        value["activity_id"],
        value["summary"],
        cast(ActionStage, value["action_stage"]),
        tuple(evidence),
        value["scope"],
        cast(CommunicationStage | None, value["communication_stage"]),
        cast(SourceRole, value["source_role"]),
        value["correction_of"],
        follow_up,
    )


_JIRA_COMMAND_SECONDS = 10


class _IngressServer(HTTPServer):
    """Fixed owner HTTP sockets with absolute pre-parser admission budgets."""

    def __init__(
        self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]
    ) -> None:
        self._active: dict[socket.socket, Timer] = {}
        self._sockets_lock = Lock()
        self._closing = False
        super().__init__(address, handler)

    @staticmethod
    def _abort(peer: socket.socket) -> None:
        """Cancel transport only; already closed sockets are safe."""
        try:
            peer.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        """Set absolute accepted-socket budget BEFORE HTTP parsing."""
        peer, address = super().get_request()
        peer.settimeout(3)
        timer = Timer(3, self._abort, args=(peer,))
        timer.daemon = True
        with self._sockets_lock:
            if self._closing:
                self._abort(peer)
                peer.close()
                return peer, address
            self._active[peer] = timer
        timer.start()
        return peer, address

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        """Cancel completed request timer; absolute deadlines cannot reset on drips."""
        if not isinstance(request, socket.socket):
            raise OwnerUnavailable("Fixed TCP ingress required")
        try:
            super().process_request(request, client_address)
        finally:
            with self._sockets_lock:
                timer = self._active.pop(request, None)
            if timer is not None:
                timer.cancel()

    def abort_requests(self) -> None:
        """Cancel all in-flight parsing before bounded shutdown/join."""
        with self._sockets_lock:
            self._closing = True
            for peer, timer in self._active.items():
                timer.cancel()
                self._abort(peer)

    def allow_jira_response(self, peer: socket.socket, deadline: Deadline) -> None:
        """Extend only an authenticated Jira request."""
        with self._sockets_lock:
            if self._closing or peer not in self._active:
                raise OwnerUnavailable("Service ingress unavailable")
            timeout = deadline.remaining()
            peer.settimeout(timeout)
            self._active[peer].cancel()
            timer = Timer(timeout, self._abort, args=(peer,))
            timer.daemon = True
            self._active[peer] = timer
            timer.start()

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        """Never log transport exceptions containing private request material."""


class _ClientIngressServer(_IngressServer):
    """Private Unix HTTP ingress with kernel peer credentials, same parser budgets."""

    address_family = socket.AF_UNIX

    def __init__(self, path: Path, handler: type[BaseHTTPRequestHandler]) -> None:
        """Bind fixed private socket path; filesystem/socket errors propagate."""
        # HTTPServer annotates TCP addresses, but socket.bind accepts a Unix path.
        super().__init__(cast(tuple[str, int], str(path)), handler)

    def server_bind(self) -> None:
        """Bind Unix address without HTTPServer's TCP host/port interpretation."""
        TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = 0


class CaptureService:
    """Host context manager owning SAME jobs/authority/native observer and ingress.

    No installation, activation, automatic regrant, replay of raw inputs, deletion,
    arbitrary transport/plugin registry, worker callbacks or outward sends.
    """

    def __init__(
        self,
        authority: CaptureAuthority,
        read: ReadAccess,
        native_access: NativeAccess,
        *,
        state_directory: Path,
        control_directory: Path,
        select_read: Callable[[NativeOrigin], ReadAccess],
        timezone: ZoneInfo | None = None,
        surface: str = "local-client",
        max_inputs: int = 256,
        max_input_bytes: int = 8 * 1024**2,
        automatic_policy: AutomaticCapturePolicy | None = None,
        client_policy: ClientDeliveryPolicy | None = None,
        application_check: Callable[[], None] | None = None,
        registry: ProjectRegistryAccess | None = None,
        jira_lookup: JiraLookup | None = None,
        digest_sources: tuple[tuple[Path, str], ...] = (),
        article_directory: str | None = None,
        ordinary_controls: bool = False,
        routing_check: Callable[[str], None] | None = None,
    ) -> None:
        """Bind independently selected host setup, performing no I/O; return None.

        authority/read/native_access are protected HOST configuration, never JSON.
        state_directory/control_directory must exist mode700 outside the vault.
        select_read revalidates current routing/eligibility/fixed lexical roots for
        each actual native origin; it is not a grant or worker callback. timezone/
        surface partition digest cadence, not client certification. Input limits
        match open_checkpoints. Errors arise at context entry, not construction.
        client_policy is independently approved private bootstrap, default denied;
        it issues neither HostControl nor grants. ACK requires a completed native
        write observed by the independently approved client, not continuous paint.
        application_check optionally rechecks independent deployment activation at
        the serialized application boundary; it never issues grants or repairs state.
        jira_lookup is an optional independent launch approval for issue reads.
        digest_sources selects the exact ordinary local renderer and TUI sources.
        article_directory is the independently selected normal capture namespace.
        ordinary_controls enables durable native birth controls on the normal owner.
        routing_check independently validates a current ordinary checkout.
        """
        self.authority = authority
        self.read = read
        self._native_access = native_access
        self._request_budget = local()
        self._state = state_directory
        self._control_directory = control_directory
        self._select_read = select_read
        self._timezone = timezone if timezone is not None else ZoneInfo("UTC")
        self._surface = surface
        self._max_inputs = max_inputs
        self._max_input_bytes = max_input_bytes
        self._automatic_policy = automatic_policy
        self._client_policy = client_policy
        self._application_check = application_check
        self._registry = registry
        self._article_directory = article_directory
        self._ordinary_controls = ordinary_controls
        self._routing_check = routing_check
        self._jira_lookup = jira_lookup
        self._digest_sources = digest_sources
        self._normal_digest: _NormalDigest | None = None
        self._client_secret = secrets.token_urlsafe(32)
        self._client: _DeliveryClient | None = None
        self._client_registrations = 0
        self._client_identity: tuple[object, ...] | None = None
        self._client_descriptor_identity: tuple[int, int] | None = None
        self._client_descriptor_revision = ""
        self._client_server: _ClientIngressServer | None = None
        self._client_thread: Thread | None = None
        self._client_socket: Path | None = None
        self._client_socket_identity: tuple[int, int] | None = None
        self.control_capability = HostControl()
        self._host_secret = secrets.token_urlsafe(32)
        self._control_secret = secrets.token_urlsafe(32)
        self._proposal_secret = secrets.token_urlsafe(32)
        self._contexts: dict[str, _Context] = {}
        self._sessions: dict[tuple[str, str], _Session] = {}
        self._analyses: dict[str, _Analysis] = {}
        self._collected_analyses: dict[str, CollectedAnalysis] = {}
        self._expired_analyses: set[str] = set()
        self._unstarted_analysis_jobs: dict[str, str] = {}
        self._proof_admissions: dict[str, HostAdmission] = {}
        self._topic_previews: dict[str, _TopicPreview] = {}
        self._spans: dict[
            str, tuple[ServiceContext, NativeSpan, RootSpanCoverage, SpanAdmission]
        ] = {}
        self._deliveries: dict[str, tuple[ServiceContext, PreparedDigest]] = {}
        self._pid = os.getpid()
        self._closed = True
        self._started = False
        self._fd: int | None = None
        self._server: _IngressServer | None = None
        self._descriptor_identity: tuple[int, int] | None = None
        self._thread: Thread | None = None
        self.jobs: JobAccess
        self.inputs: CheckpointStore
        self.native: NativeCapture
        self._digests: DigestStore

    def __enter__(self) -> Self:
        """Acquire private exclusive lifetime and native observation; return self.

        OSError/ValueError/CaptureDenied reject unsafe/duplicate/unavailable setup.
        Partial acquisition closes owned resources without deleting state/sessions.
        No native service is launched or modified.
        """
        self._native_access.validate()
        if self._started or self._pid != os.getpid() or _denial(self.read):
            raise OwnerUnavailable("Service setup unavailable")
        self._started = True
        if any(
            rule.handler.is_relative_to(self.authority.vault)
            for rule in self._native_access.tool_proof_rules
        ):
            raise CaptureDenied(
                "Tool proof configuration must be outside memory data roots"
            )
        self._state_identity = _private_directory(self._state, self.authority.vault)
        self._control_identity = _private_directory(
            self._control_directory, self.authority.vault
        )
        self._lock_path = self._control_directory / "service.lock"
        self._fd = os.open(
            self._lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            self._check_file(self._lock_path)
            self._lock_identity = self.authority._identity(self._lock_path)
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.jobs = open_jobs(
                self.authority, self.read, state_directory=self._state
            )
            if self._ordinary_controls:
                self.jobs._check_application = self._check_job_application
            self.inputs = open_checkpoints(
                self.jobs, max_inputs=self._max_inputs, max_bytes=self._max_input_bytes
            )
            if self._ordinary_controls:
                self._restore_chat_controls()
            self._digests = open_digest_store(
                ReviewAccess(self.read, "service-host"),
                state_directory=self._state,
                timezone=self._timezone,
                surface=self._surface,
            )
            self.native = NativeCapture(
                self._native_access,
                authorize=self._authorize,
                coverage_verifier=self.inputs,
                on_birth=self._registry.born if self._registry else None,
            )
            self.native.__enter__()
            self._closed = False
            if self._digest_sources:
                if self._client_policy is not None or self._registry is None:
                    raise CaptureDenied(
                        "Ordinary digest requires its own client channel"
                    )
                self._check_digest_sources()
            if self._client_policy is not None:
                if (
                    not isinstance(
                        self._client_policy.runtime_profile, NativeRuntimeProfile
                    )
                    or self._client_policy.runtime_profile
                    is not self._native_access.runtime_profile
                ):
                    raise CaptureDenied(
                        "Matching native service/client runtime family required"
                    )
                if any(
                    self._client_policy.directory.is_relative_to(path)
                    or path.is_relative_to(self._client_policy.directory)
                    for path in (self._state, self._control_directory)
                ):
                    raise CaptureDenied("Separate client-purpose directory required")
                self._client_identity = self._client_policy.snapshot(
                    self.authority.vault, self._native_access.work_roots
                )
            self._start_ingress()
            # Keep the existing durable owner, adding service lifetime guards to
            # EVERY direct/core authority check and accepted control, not only RPC.
            with self.authority._lock:
                self.authority._owner = self
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_args: object) -> None:
        """Close this owner's ingress/observation; cleanup errors propagate."""
        self.close()

    def close(self) -> None:
        """Close lifetime resources, leaving all files/sessions intact; return None.

        Inherited handles cannot close a parent's resources. Thread cleanup timeout
        propagates. Old capabilities/registrations/queued callbacks fail closed.
        """
        if self._pid != os.getpid():
            raise OwnerUnavailable("Inherited service handle")
        self._closed = True
        self._client = None
        if self._server is not None:
            self._server.abort_requests()
            shutdown = Thread(target=self._server.shutdown, daemon=True)
            shutdown.start()
            shutdown.join(timeout=_JIRA_COMMAND_SECONDS + 1 if self._jira_lookup else 3)
            if shutdown.is_alive():
                raise TimeoutError("Service ingress shutdown expired")
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            if self._thread.is_alive():
                raise TimeoutError("Service ingress cleanup expired")
            self._thread = None
        if self._client_server is not None:
            self._client_server.abort_requests()
            shutdown = Thread(target=self._client_server.shutdown, daemon=True)
            shutdown.start()
            shutdown.join(timeout=3)
            if shutdown.is_alive():
                raise TimeoutError("Client ingress shutdown expired")
            self._client_server.server_close()
            self._client_server = None
        if self._client_thread is not None:
            self._client_thread.join(timeout=3)
            if self._client_thread.is_alive():
                raise TimeoutError("Client ingress cleanup expired")
            self._client_thread = None
        try:
            if hasattr(self, "native"):
                self.native.close()
        finally:
            try:
                if hasattr(self, "_digests"):
                    self._digests.close()
            finally:
                if hasattr(self, "jobs"):
                    self.jobs.close()
                if self._fd is not None:
                    os.close(self._fd)
                    self._fd = None

    @staticmethod
    def _file_identity(path: Path) -> tuple[int, int]:
        """Return current file device/inode; filesystem errors propagate."""
        info = path.lstat()
        return info.st_dev, info.st_ino

    @staticmethod
    def _check_file(path: Path) -> None:
        """Require current-user mode600 regular single-link file; unsafe files deny."""
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise OwnerUnavailable("Unsafe private service file")

    def _guard(self, *, require_attestation: bool = True) -> None:
        """Check PID/UID/path/lifetime and SAME exclusive jobs owner; errors deny."""
        if self._closed or self._pid != os.getpid():
            raise OwnerUnavailable("Service unavailable")
        if require_attestation:
            budget = getattr(self._request_budget, "deadline", None)
            self._native_access.validate(
                budget if isinstance(budget, Deadline) else None
            )
        if (
            _private_directory(self._state, self.authority.vault)
            != self._state_identity
            or _private_directory(self._control_directory, self.authority.vault)
            != self._control_identity
            or self.authority._identity(self._lock_path) != self._lock_identity
        ):
            self.jobs._blocked = True
            raise OwnerUnavailable("Service lifetime path changed")
        self._check_file(self._lock_path)
        self._check_file(self._state / "owner.lock")
        self._check_file(self._state / "controller.json")
        self.jobs._guard()
        if self._descriptor_identity is not None:
            descriptor = self._control_directory / "service-ingress.json"
            try:
                self._check_file(descriptor)
                if self.authority._identity(descriptor) != self._descriptor_identity:
                    raise OwnerUnavailable("Private ingress descriptor replaced")
            except (OSError, ValueError):
                self.jobs._blocked = True
                raise OwnerUnavailable(
                    "Private ingress descriptor lifetime changed"
                ) from None

    def _human(self, capability: HostControl) -> None:
        """Authenticate exact protected host capability; shape/booleans do not count."""
        if capability is not self.control_capability:
            raise CaptureDenied("Protected host control required")
        self._guard()

    def _verify_application(self) -> None:
        """Check protected activation, current policy and native proof."""
        if self._closed or self._pid != os.getpid():
            raise OwnerUnavailable("Service unavailable")
        if self._application_check is not None:
            self._application_check()
        if self._registry:
            self._registry.require_capture()
        if self._automatic_policy is not None:
            self._automatic_policy.selection(self.authority.vault)
        self._guard()

    def _application_guard(self) -> None:
        """Require verified host policy and a current controller confirmation."""
        self._verify_application()
        self.jobs._application_guard()

    def _verify_ordinary_policy(self) -> None:
        """Recheck ordinary policy before a global confirm or resume."""
        self._verify_application()
        if self._routing_check is not None:
            for root in self._native_access.work_roots:
                self._routing_check(str(root))

    def _check_job_application(self, location: str) -> None:
        """Recheck the current ordinary grant, routing and day at a job boundary."""
        self._application_guard()
        if self._routing_check is not None:
            self._routing_check(location)

    def _restore_chat_controls(self) -> None:
        """Associate legacy jobs using exact trusted checkpoint birth provenance."""
        associations: dict[str, set[str]] = {}
        control_roots = self.jobs._control_roots()
        for record in self.inputs._records.values():
            origin = record["origin"]
            if not isinstance(origin, dict) or not origin.get("birth_id"):
                continue
            root, birth, actor, location = (
                str(origin[field])
                for field in ("root_id", "birth_id", "actor_id", "location")
            )
            job_id = record["job_id"]
            job = self.jobs._records.get(job_id) if isinstance(job_id, str) else None
            key_location = location
            if job is not None:
                key_location = control_roots.get(job.envelope.control_id, location)
            key = native_chat_key(root, birth, actor, key_location)
            controls = associations.setdefault(key, set())
            if job is not None:
                original = job.envelope.origin
                if (original.root_id, original.location, original.actor_id) == (
                    root,
                    location,
                    actor,
                ):
                    controls.add(job.envelope.control_id)
        self.jobs.restore_chat_associations(associations)

    def _control_changed(self, *, policy: bool = False) -> None:
        """Durably acknowledge through SAME jobs owner after service lifetime checks."""
        self._guard()
        self.jobs._control_changed(policy=policy)

    def _context(self, handle: ServiceContext) -> _Context:
        """Return exact registered host context; unknown tokens deny without I/O."""
        if not isinstance(handle, ServiceContext) or handle.token not in self._contexts:
            raise CaptureDenied("Unknown service context")
        return self._contexts[handle.token]

    def _authorize(self, origin: NativeOrigin) -> RootScope:
        """Check exact actual origin and independently selected CURRENT input lease."""
        for context in self._contexts.values():
            if context.origin is origin and context.lease is not None:
                if self._native_access.runtime_profile is None:
                    self._read_access(origin)
                return self.authority.check_checkpoint(context.lease)
        raise CaptureDenied("Independent current exact-origin selection required")

    def observe(self, actual_session_id: str, deadline: Deadline) -> ServiceContext:
        """Return grantless actual-root context after current host read checks.

        Birth/lifecycle/protected native access required. No grants selected by ID.
        Personal/no-birth/lost-stream roots deny. At most256 contexts per lifetime.
        """
        observation = self.native.observe_root(actual_session_id, deadline)
        origin = self.native.root_origin(observation, deadline)
        with self.authority._lock:
            self._guard()
            self._read_access(origin)
            if len(self._contexts) >= 256:
                raise CaptureDenied("Service context capacity exceeded")
            handle = ServiceContext(secrets.token_urlsafe(32))
            self._contexts[handle.token] = _Context(observation, origin)
            if not origin.birth_id:
                raise CaptureDenied("Actual observed native birth required")
            self._sessions.setdefault(
                (origin.root_id, origin.birth_id),
                _Session(
                    off=self._ordinary_controls
                    and self.jobs.chat_off(self._chat_key(origin))
                ),
            )
            return handle

    def _chat_key(self, origin: NativeOrigin) -> str:
        """Select the durable controller key for this verified ordinary origin."""
        location = origin.location
        if (
            self._ordinary_controls
            and self._registry is not None
            and self._registry._allow_worktrees
        ):
            location = str(self._registry.canonical_location(Path(origin.location)))
        return native_chat_key(
            origin.root_id, origin.birth_id, origin.actor_id, location
        )

    def _ordinary_chat_control(
        self, context: ServiceContext, *, off: bool, deadline: Deadline
    ) -> None:
        """Apply a durable chat choice after rechecking the exact selected origin."""
        item = self._context(context)
        origin = self.native.root_origin(item.observation, deadline)
        self._read_access(origin)
        session = self._session(item)
        if not off:
            self._application_guard()
            if session.revoked:
                raise CaptureDenied("Original session controller revoked")
            if not session.off and self._reported_capture(item, deadline):
                return
        self.jobs.set_chat_off(self._chat_key(origin), off=off)
        session.off = off
        session.rearm = not off and session.producer is not None
        session.resume_origin = origin if session.rearm else None
        session.registration_failure = None
        self._retire_session(item)

    def _select_ordinary_chat_capture(
        self,
        session_id: str,
        deadline: Deadline,
        *,
        off: bool,
        expected: tuple[str, datetime] | None = None,
    ) -> None:
        """Apply a human choice for the current root, freshly enrolling when needed."""
        registry, policy = self._registry, self._automatic_policy
        if not self._ordinary_controls or registry is None or policy is None:
            raise CaptureDenied("Ordinary capture controls unavailable")

        def check_snapshot(location: str, created: datetime) -> None:
            """Reject controls for a chat other than the user's selected snapshot."""
            if expected is not None and (location, created) != expected:
                raise CaptureDenied("Current selected chat required")

        if not off:
            self._application_guard()
            mode, targets = policy.selection(self.authority.vault)

            def validate_enrollment(location: str, created: datetime) -> None:
                """Require the approved project before enrolling an existing chat."""
                check_snapshot(location, created)
                self._require_registry_scope(
                    location, tuple(path for _, path in targets), mode
                )
                if (
                    registry._project_for(Path(location))
                    != registry.require_capture().project
                ):
                    raise CaptureDenied(
                        "Current approved registry capture project required"
                    )

            if self.native.enroll_existing_root(
                session_id, deadline, validate_selection=validate_enrollment
            ):
                return
        context = self.observe(session_id, deadline)
        origin = self._context(context).origin
        check_snapshot(origin.location, origin.native_created_at)
        self._ordinary_chat_control(context, off=off, deadline=deadline)

    def _prepare_chat_prompt(
        self, session_id: str, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Rearm a previously retired scheduler source before admitting a new turn."""
        if not self._ordinary_controls or self.authority._paused:
            raise CaptureDenied("Current ordinary capture required")
        for (root, birth), session in self._sessions.items():
            if (
                root != session_id
                or not session.rearm
                or session.off
                or session.revoked
            ):
                continue
            context = self.observe(session_id, deadline)
            if self._context(context).origin.birth_id != birth:
                break
            try:
                configure_session_capture(
                    self,
                    context,
                    deadline,
                    resume=True,
                    explicit_origin=session.resume_origin,
                )
            except (OSError, ValueError, TimeoutError) as error:
                session.registration_failure = (
                    "registration-denied"
                    if isinstance(error, CaptureDenied)
                    else "registration-unavailable"
                )
                raise
            session.rearm = False
            session.resume_origin = None
            session.registration_failure = None
            break
        return {"status": "ready"}

    def _session(self, item: _Context) -> _Session:
        """Return actual birth-associated control; empty birth never grants."""
        if not item.origin.birth_id:
            raise CaptureDenied("Actual observed native birth required")
        return self._sessions[(item.origin.root_id, item.origin.birth_id)]

    def _retire_session(self, item: _Context) -> None:
        """Retire ALL registrations/analysis inputs for this actual session birth."""
        key = item.origin.root_id, item.origin.birth_id
        for context in self._contexts.values():
            if (context.origin.root_id, context.origin.birth_id) == key:
                self._retire(context)

    def _read_access(self, origin: NativeOrigin) -> ReadAccess:
        """Reverify current protected host read selection; invalid reads deny."""
        access = self._select_read(origin)
        if (
            _denial(access)
            or access.vault != self.authority.vault
            or type(access.lexical_roots) is not tuple
            or not access.lexical_roots
            or len(access.lexical_roots) > 16
        ):
            raise CaptureDenied("Current scoped protected work read required")
        return access

    def _reader(self, context: ServiceContext, deadline: Deadline) -> ReviewAccess:
        """Build exact project/actor read selector, independent of write grant."""
        item = self._context(context)
        self._guard()
        origin = self.native.root_origin(item.observation, deadline)
        read = self._read_access(origin)
        self._guard()
        selected = select_job_ids(
            self.jobs, original_project=origin.location, actor_id=origin.actor_id
        )
        audience = sha256(repr((origin.location, origin.actor_id)).encode()).hexdigest()
        return ReviewAccess(read, audience, self.jobs, selected)

    def enable_configured(self, context: ServiceContext, deadline: Deadline) -> None:
        """Register the observed origin; retain a safe reason for startup failures."""
        with self.authority._lock:
            item = self._contexts.get(context.token)
            session = (
                self._session(item)
                if item is not None
                and self._registry is not None
                and self._native_access.runtime_profile is None
                and not self.authority._paused
                else None
            )
            if session is not None and (session.off or session.revoked):
                session = None
            elif (
                session is not None
                and session.producer is not None
                and item is not None
                and not (
                    self._ordinary_controls
                    and self.native.is_move_lifecycle(
                        item.origin.root_id, item.origin.lifecycle_id
                    )
                )
            ):
                session = None
            try:
                configure_session_capture(self, context, deadline)
            except (OSError, ValueError) as error:
                if session is not None:
                    first = session.registration_failure is None
                    session.registration_failure = (
                        "registration-denied"
                        if isinstance(error, CaptureDenied)
                        else "registration-unavailable"
                    )
                    if first:
                        failure = error.__cause__ or error
                        trace = failure.__traceback__
                        while trace is not None and trace.tb_next is not None:
                            trace = trace.tb_next
                        if trace is not None:
                            module = Path(trace.tb_frame.f_code.co_filename).name
                            print(
                                "Capture registration failed: "
                                f"{type(failure).__name__} "
                                f"at {module}:{trace.tb_lineno}",
                                file=sys.stderr,
                                flush=True,
                            )
                raise
            if session is not None:
                session.registration_failure = None

    def _require_registry_scope(
        self,
        location: str,
        destinations: tuple[str, ...],
        mode: RootMode,
    ) -> None:
        if self._routing_check is not None:
            self._routing_check(location)
        if self._registry is None:
            return
        self._registry.require_capture().require_scope(
            location=location,
            destinations=destinations,
            mode=mode,
            day=datetime.now(self._timezone).date(),
            allow_worktrees=self._registry._allow_worktrees,
            excluded=self._registry._excluded_worktree_roots(),
        )

    def enable(
        self,
        capability: HostControl,
        context: ServiceContext,
        *,
        destinations: tuple[str, ...],
        mode: RootMode,
        deadline: Deadline,
        purpose: Literal["evidenced-memory"] = "evidenced-memory",
    ) -> None:
        """Explicit operator current selection and deliberate fresh registration.

        destinations/mode/purpose come only from protected host administration, not
        repository/model/native permissions. Return only after effective durable
        control/grant ACK plus fresh observer registration AFTER current boundary.
        Rejected native registration leaves capture off; no disabled backfill.
        CaptureDenied/OSError/ValueError propagate, never auto-regrant on restart.
        """
        with self.authority._lock:
            self._human(capability)
            item = self._context(context)
            # A grantless read context is still bound to its ORIGINAL actual origin.
            # Never adopt a replacement through a fresh lookup of the same ID.
            try:
                original = self.native.root_origin(item.observation, deadline)
            except CaptureDenied:
                raise CaptureDenied(
                    "Original origin changed; select a fresh context"
                ) from None
            if original is not item.origin:
                raise CaptureDenied("Original origin changed; select a fresh context")
            if purpose != "evidenced-memory" or mode not in ("work-plan", "work-build"):
                raise CaptureDenied("Explicit evidenced-memory selection required")
            self._require_registry_scope(original.location, destinations, mode)
            if self._article_directory is not None and (
                self._registry is None
                or self._registry.require_capture().project.memory.article_directory
                != self._article_directory
            ):
                raise CaptureDenied("Current independent article approval required")
            session = self._session(item)
            if session.revoked or (self._ordinary_controls and session.off):
                raise CaptureDenied("Original session controller revoked")
            self._retire_session(item)
            observation = self.native.observe_root(item.origin.root_id, deadline)
            origin = self.native.root_origin(observation, deadline)
            self._read_access(origin)
            if item.scope is not None and (
                origin.root_id != item.origin.root_id
                or origin.birth_id != item.origin.birth_id
                or origin.lifecycle_id != item.origin.lifecycle_id
                or origin.native_created_at != item.origin.native_created_at
                or origin.actor_id != item.origin.actor_id
            ):
                raise CaptureDenied("Original origin changed; select a fresh context")
            if item.scope is not None and origin.location != item.origin.location:
                raise CaptureDenied("Original scope cannot migrate projects")
            # The exact observation is independently selected by this human call.
            item.observation, item.origin = observation, origin
            if item.scope is None:
                item.scope = next(
                    (
                        scope
                        for scope in session.scopes
                        if self.authority._root(scope).location == origin.location
                    ),
                    None,
                )
                if item.scope is None:
                    item.scope = self.authority.register_scope(
                        origin.location, mode=mode
                    )
                    session.scopes.append(item.scope)
            if self._ordinary_controls:
                self.jobs.bind_chat_control(self._chat_key(origin), item.scope)
                if self._registry is not None and self._registry._allow_worktrees:
                    canonical = str(
                        self._registry.canonical_location(Path(origin.location))
                    )
                    if canonical != origin.location:
                        self.jobs.record_control_root(item.scope, canonical)
            try:
                self.authority.register_grant(
                    MemoryCaptureGrant(
                        item.scope, destinations, self._article_directory
                    )
                )
                self.authority.set_capture(item.scope, True)
                item.lease = self.authority.checkpoint_authority(item.scope)
                item.root = self.native.register_root(observation, deadline)
                # Live capturing scopes cannot be reassociated to historical jobs.
                self.authority.pin_checkpoint_scope(item.lease)
                session.off = False
            except BaseException:
                item.lease = None
                self.authority.set_capture(item.scope, False)
                if not self._ordinary_controls:
                    session.off = True
                raise

    def _retire(self, item: _Context) -> None:
        """Retire observation atomically with controls, preventing backfill."""
        if item.lease is not None:
            self.inputs.retire_coverage(item.lease)
        if item.root is not None:
            self.native.retire_root(item.root)
        item.root = None
        item.lease = None
        item.cursor = None
        item.inputs.clear()
        item.proofs.clear()

    def control(
        self,
        capability: HostControl,
        command: str,
        *,
        context: ServiceContext | None = None,
        allowed: bool = True,
    ) -> None:
        """Apply closed human controls with effective durable ACK.

        Resume-all removes global pause only; it does NOT re-register native sources
        or grant/backfill intervals. Enable is a separate explicit current selection.
        Model booleans/claimed human fields cannot enter here. Invalid/current/state
        errors propagate. Routing/recall never toggle off. No notes/jobs deleted.
        """
        with self.authority._lock:
            self._human(capability)
            if self._registry and command == "resume-all":
                if self._registry.capture is None:
                    raise CaptureDenied("Project registry is recall-only")
                self._registry.require_capture()
            if command in ("off", "revoke", "binding-invalid"):
                if context is None:
                    raise CaptureDenied("Context required")
                item = self._context(context)
                session = self._session(item)
                if command == "off" and self._ordinary_controls:
                    self._ordinary_chat_control(
                        context, off=True, deadline=Deadline.after(3)
                    )
                    return
                if not session.scopes:
                    raise CaptureDenied("No capture scope")
                if command == "off":
                    for scope in session.scopes:
                        self.authority.set_capture(scope, False)
                    session.off = True
                else:
                    for scope in session.scopes:
                        self.authority.invalidate_root(scope)
                    session.revoked = True
                self._retire_session(item)
            elif command in (
                "pause-all",
                "resume-all",
                "reload-policy",
                "confirm-policy",
            ):
                if command == "pause-all":
                    self.jobs.set_global_pause(True, manual=True)
                elif command == "resume-all":
                    if self._ordinary_controls:
                        self._verify_ordinary_policy()
                        self.jobs._application_guard()
                    if self._ordinary_controls and not self.authority._paused:
                        return
                    self.jobs.set_global_pause(False, manual=True)
                elif command == "reload-policy":
                    self.authority.reload_policy()
                else:
                    approved = None
                    if self._ordinary_controls and allowed:
                        self._verify_ordinary_policy()
                        approved = self._native_access.work_config_revision
                    self.jobs.confirm_policy(
                        allowed=allowed, approval_revision=approved
                    )
                if self._ordinary_controls:
                    for session in self._sessions.values():
                        if session.producer is not None and not session.off:
                            session.rearm = True
                            session.resume_origin = None
                for item in self._contexts.values():
                    self._retire(item)
            else:
                raise CaptureDenied("Unsupported human control")

    def checkpoint(
        self, context: ServiceContext, deadline: Deadline
    ) -> CheckpointResult | None:
        """Boundedly admit new actual completed input, not analysis/application.

        None means no newer completed boundary. Native gaps fail closed and retire
        registration; no pre-loss compaction promise. Cursor advances ONLY after
        durable input ACK, never after observation alone. Errors propagate.
        """
        with self.authority._lock:
            item = self._context(context)
            if item.lease is None or item.root is None:
                raise CaptureDenied(
                    "Current independently selected input grant required"
                )
            self.authority.check_checkpoint(item.lease)
            self._guard()

            def fits_analysis(messages: tuple[NativeMessage, ...]) -> bool:
                """Check whether ordinary evidence fits the worker prompt."""
                if (
                    self._native_access.runtime_profile is not None
                    or self._automatic_policy is None
                ):
                    return True
                _, targets = self._automatic_policy.selection(self.authority.vault)
                try:
                    self._analysis_text(
                        "0" * 64,  # The durable checkpoint ID is a SHA-256 hex digest.
                        targets[0][1],
                        targets,
                        AnalysisInput("root-delta", False, messages),
                    )
                except CaptureDenied:
                    return False
                return True

            try:
                delta = self.native.observe_delta(
                    item.root,
                    deadline,
                    cursor=item.cursor,
                    allow_partial=True,
                    fits_analysis=fits_analysis,
                )
            except HistoryLimit:
                self._session(item).history_limited = True
                self._retire(item)
                raise
            except (OSError, ValueError, TimeoutError):
                self._retire(item)
                raise
            if delta is None:
                return None
            collection = (
                self.native.collect_host_evidence(item.root, delta, deadline)
                if delta.coverage is None
                else None
            )
            result = self.inputs.admit(
                item.lease, item.origin, delta, recorded_at=datetime.now(UTC)
            )
            item.cursor = delta.cursor
            item.inputs.add(result.checkpoint_id)
            if collection is not None:
                item.proofs[result.checkpoint_id] = collection
            return result

    def preloss_checkpoint(
        self,
        context: ServiceContext,
        deadline: Deadline,
        *,
        request_ids: tuple[str, ...],
        request_messages: tuple[str, ...],
    ) -> SpanAdmission:
        """Admit actual full pre-loss input BEFORE ordinary summary dispatch.

        context is current birth-bound registration; request IDs/canonical hook rows
        are selectors only, independently verified by NativeCapture. Return opaque
        span handle and file+parent-fsynced ACK, not an idle/proposal/job. Foreground
        never awaits analysis/application. Unsupported/mode/overflow/stale/I/O deny.
        """
        with self.authority._lock:
            item = self._context(context)
            if item.root is None or item.lease is None:
                raise CaptureDenied("Current original pre-loss registration required")
            self.authority.check_checkpoint(item.lease)
            self._guard()
            span = self.native.observe_pre_loss(
                item.root,
                deadline,
                request_ids=request_ids,
                request_messages=request_messages,
            )
            if span.origin is not item.origin:
                raise CaptureDenied("Actual original span registration required")
            ack, coverage = self.inputs.admit_span(
                item.lease, span, recorded_at=datetime.now(UTC)
            )
            # Durable INPUT survives a collection failure honestly pending. The
            # owner, not hook JSON or a worker, selects ALL AND ONLY NEW originals.
            item.inputs.add(ack.checkpoint_id)
            if ack.checkpoint_id not in item.proofs:
                projection = self.inputs.analysis_input(
                    item.lease, item.origin, ack.checkpoint_id
                )
                collection = self.native.collect_span_host_evidence(
                    item.root, span, deadline, messages=projection.messages
                )
                item.proofs[ack.checkpoint_id] = collection
            for token, previous in self._spans.items():
                if previous[0] == context and previous[1] is span:
                    return SpanAdmission(token, ack)
            if len(self._spans) >= 256:
                raise CaptureDenied("Pre-loss handle capacity exceeded")
            handle = SpanAdmission(secrets.token_urlsafe(32), ack)
            self._spans[handle.token] = context, span, coverage, handle
            return handle

    def rebase_compacted(
        self, context: ServiceContext, admission: SpanAdmission, deadline: Deadline
    ) -> None:
        """Publish continuity only after actual first textual summary + opaque coverage.

        context/admission must be this owner's exact registered source/issued span.
        SAME lock spans native summary/full-loss verification, current scope/epochs,
        durable issuer check and cursor publication. No summary/recent text evidence,
        copied receipts, off-interval rebase or rehydration on restart. Errors deny.
        """
        with self.authority._lock:
            self._guard()
            item = self._context(context)
            stored = self._spans.get(admission.token)
            if (
                stored is None
                or stored[0] != context
                or item.root is None
                or item.lease is None
            ):
                raise CaptureDenied("Actual current issued span handle required")
            self.authority.check_checkpoint(item.lease)
            _context, span, receipt, _admission = stored
            cursor = self.native.rebase_compacted(item.root, span, receipt, deadline)
            item.cursor = cursor

    def _reported_capture(self, reader: _Context, deadline: Deadline) -> bool:
        """Report current same-origin producer authority, never grant the reader.

        reader has passed fresh native/read verification; deadline bounds producer
        revalidation. Return False for off/revoked/paused/stale registrations.
        Transport/lifetime errors propagate. Observation-specific nonce equality
        is not required, but actual birth/project/actor/creation/lifecycle are.
        """
        return self._current_capture(reader, deadline) is not None

    def _current_capture(
        self, reader: _Context, deadline: Deadline
    ) -> CheckpointAuthority | None:
        """Return a still-current producer lease for the same actual birth, or None."""
        session = self._session(reader)
        if session.off or session.revoked or self.authority._paused:
            return None
        origin = reader.origin
        for producer in self._contexts.values():
            if (
                producer.root is None
                or producer.lease is None
                or producer.scope is None
                or producer.scope not in session.scopes
            ):
                continue
            source = producer.origin
            if not same_capture_origin(source, origin):
                continue
            try:
                current = self.native.root_origin(producer.observation, deadline)
                scope = self.authority.check_checkpoint(producer.lease)
                if (
                    current is source
                    and scope == producer.scope
                    and self.authority._root(scope).location == origin.location
                ):
                    return producer.lease
            except CaptureDenied:
                continue
        return None

    def status(
        self, context: ServiceContext, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Report the verified session's scoped status; no authority is transferred."""
        with self.authority._lock:
            read = self._reader(context, deadline).read
            item = self._context(context)
            enabled = self._reported_capture(item, deadline)
            count, omitted, pending, result = self.inputs.session_status(
                item.origin, enabled=enabled
            )
            session = self._session(item)
            if session.registration_failure is not None:
                result = {"status": "pending", "reason": session.registration_failure}
            limited = session.history_limited
            return {
                "capture": enabled,
                "paused": self.authority._paused,
                "checkpoint_count": count,
                "capture_result": result,
                "routing": "protected-read",
                "delivery": "requires-local-client-proof",
                "compaction": "pre-loss-unproved",
                **({"vault_search": True} if read.allow_vault_search else {}),
                **(
                    {
                        "coverage": {
                            "omitted": omitted,
                            "pending": pending,
                            "read_limited": limited,
                        }
                    }
                    if omitted or pending or limited
                    else {}
                ),
            }

    def inspect(self, context: ServiceContext, deadline: Deadline) -> ReviewResult:
        """Inspect scoped pending/history via public review; read errors deny."""
        with self.authority._lock:
            return inspect_review(self._reader(context, deadline))

    def checkpoint_status(
        self, context: ServiceContext, deadline: Deadline
    ) -> tuple[CheckpointResult, ...]:
        """Return exact read-scoped historical input ACKs, including off/restart.

        Fresh actual root/current host routing/read selection is required. No
        evidence/grants/native identity cache is restored. Read errors deny.
        """
        with self.authority._lock:
            self._reader(context, deadline)
            origin = self._context(context).origin
            return self.inputs.select(
                original_project=origin.location, actor_id=origin.actor_id
            )

    def recall(
        self, context: ServiceContext, request: RecallRequest, deadline: Deadline
    ) -> RecallResult:
        """Use unchanged recall under fresh routing/read scope, including off."""
        with self.authority._lock:
            return recall(self._reader(context, deadline).read, request)

    def prepare_delivery(
        self, context: ServiceContext, deadline: Deadline, *, now: datetime
    ) -> DeliveryHandle:
        """Prepare bounded opaque local digest handle, not an actual-delivery receipt.

        Host-selected timezone/current reader apply. At most32 outstanding handles.
        Denial/capacity errors propagate. Nothing is rendered or marked delivered.
        """
        with self.authority._lock:
            if len(self._deliveries) >= 32:
                raise CaptureDenied("Delivery handle capacity exceeded")
            prepared = prepare_digest(
                self._digests, self._reader(context, deadline), now=now
            )
            handle = DeliveryHandle(
                secrets.token_urlsafe(32), prepared.status, prepared.summary
            )
            if prepared.status == "ready":
                self._deliveries[handle.token] = context, prepared
            return handle

    def acknowledge_local_delivery(
        self,
        capability: HostControl,
        handle: DeliveryHandle,
        deadline: Deadline,
        *,
        delivered_text: str,
        delivered_at: datetime,
        now: datetime,
    ) -> str:
        """HOST local-client delivery protocol; this code proves no rendering.

        The later native client adapter MUST verify actual delivery before calling.
        Shape/model boolean/context injection is not proof. Fresh read/routing and
        exact handle/text/day/backlog are checked; only recorded is durable ACK.
        Unknown/stale/forged handles deny; receipt/state failures propagate.
        """
        with self.authority._lock:
            self._human(capability)
            item = self._deliveries.get(handle.token)
            if (
                item is None
                or delivered_text != item[1].summary
                or handle.summary != item[1].summary
            ):
                raise CaptureDenied("Exact host delivery handle required")
            context, prepared = item
            reader = self._reader(context, deadline)
            receipt = local_delivery_receipt(
                self._digests,
                prepared,
                delivered_text=delivered_text,
                delivered_at=delivered_at,
            )
            result = acknowledge_delivery(self._digests, reader, receipt, now=now)
            if result == "recorded":
                del self._deliveries[handle.token]
            return result

    def create_analysis(
        self, context: ServiceContext, checkpoint_id: str, deadline: Deadline
    ) -> AnalysisHandle:
        """Create a real restricted worker for this live registration's admitted input.

        Historical/restarted/lost-producer checkpoints cannot create fresh sources.
        At most512 live worker handles. No prompt/analysis is awaited at checkpoint.
        Current/native/capacity errors propagate. HOST only, not a worker endpoint.
        """
        with self.authority._lock:
            self._guard()
            item = self._context(context)
            if (
                checkpoint_id not in item.inputs
                or item.root is None
                or item.lease is None
                or self.inputs.inspect(checkpoint_id).status != "checkpointed"
            ):
                raise CaptureDenied("Live original input source required")
            self.authority.check_checkpoint(item.lease)
            projection = self.inputs.analysis_input(
                item.lease, item.origin, checkpoint_id
            )
            if projection.kind == "native-preloss-span":
                prepared = self.prepare_analysis(context, checkpoint_id, deadline)
                if prepared.analysis is None:
                    raise CaptureDenied("Span preparation is " + prepared.status)
                return prepared.analysis
            if len(self._analyses) >= 512:
                raise CaptureDenied("Analysis capacity exceeded")
            if item.scope is None:
                raise CaptureDenied("Current analysis scope required")
            grant = self.authority._root(item.scope).grant
            if grant is None:
                raise CaptureDenied("Current analysis target selection required")
            targets = (
                ()
                if self._automatic_policy is None
                else self._automatic_policy.selection(self.authority.vault)[1]
            )
            source = self.native.create_worker(item.root, deadline)
            handle = AnalysisHandle(secrets.token_urlsafe(32), source.session_id)
            self._analyses[handle.token] = _Analysis(
                context, source, checkpoint_id, grant.destinations[0], targets
            )
            return handle

    def prepare_analysis(
        self, context: ServiceContext, checkpoint_id: str, deadline: Deadline
    ) -> AnalysisPreparation:
        """Prepare whole NEW evidence before worker creation or one-shot native prompt.

        context/ID are live original host selectors, never caller filters/receipts.
        Current lease is checked BEFORE memory I/O; real native origin/registration,
        fresh reader and full acknowledged ledger span are independently verified.
        Returns prepared(handle), pending(oversize/no-policy/no-useful-evidence), or
        covered-by-input(prior ordinary ADMITTED refs only). No checked/job/application
        receipt, stage/intent inference, trimming or uncertain-prompt retry is made.
        CaptureDenied/OSError/ValueError/TimeoutError reject stale/lost/corrupt source.
        """
        with self.authority._lock:
            item = self._context(context)
            if item.lease is None or item.root is None or item.scope is None:
                raise CaptureDenied("Live original analysis registration required")
            self.authority.check_checkpoint(item.lease)
            self._guard()
            self.native.root_origin(item.observation, deadline)
            self._reader(context, deadline)
            if (
                checkpoint_id not in item.inputs
                or self.inputs.inspect(checkpoint_id).status != "checkpointed"
            ):
                raise CaptureDenied("Live original input source required")
            projection = self.inputs.analysis_input(
                item.lease, item.origin, checkpoint_id
            )
            fields = (
                checkpoint_id,
                projection.kind,
                projection.in_flight,
                projection.prior_input_refs,
            )
            if projection.kind == "native-preloss-span" and not projection.messages:
                if projection.prior_input_refs:
                    return AnalysisPreparation("covered-by-input", *fields)
                return AnalysisPreparation(
                    "pending", *fields, reason="no-new-useful-evidence"
                )
            if self._automatic_policy is None:
                return AnalysisPreparation(
                    "pending", *fields, reason="configured-policy-required"
                )
            targets = self._automatic_policy.selection(self.authority.vault)[1]
            grant = self.authority._root(item.scope).grant
            if (
                grant is None
                or tuple(path for _kind, path in targets) != grant.destinations
            ):
                raise CaptureDenied(
                    "Exact current registered analysis targets required"
                )
            anchor = grant.destinations[0]
            try:
                prompt = self._analysis_text(
                    checkpoint_id,
                    anchor,
                    targets,
                    projection,
                    article_directory=self._article_directory,
                )
            except CaptureDenied:
                return AnalysisPreparation(
                    "pending", *fields, anchor=anchor, reason="prompt-oversize"
                )
            for token, analysis in self._analyses.items():
                if (
                    analysis.context == context
                    and analysis.checkpoint_id == checkpoint_id
                    and analysis.prepared_prompt == prompt
                ):
                    return AnalysisPreparation(
                        "prepared",
                        *fields,
                        analysis=AnalysisHandle(token, analysis.source.session_id),
                        anchor=anchor,
                    )
            if len(self._analyses) >= 512:
                return AnalysisPreparation(
                    "pending", *fields, anchor=anchor, reason="analysis-capacity"
                )
            source = self.native.create_worker(item.root, deadline)
            handle = AnalysisHandle(secrets.token_urlsafe(32), source.session_id)
            self._analyses[handle.token] = _Analysis(
                context,
                source,
                checkpoint_id,
                anchor,
                targets,
                projection,
                prompt,
                preparation_lease=item.lease,
            )
            return AnalysisPreparation(
                "prepared", *fields, analysis=handle, anchor=anchor
            )

    def checkpoint_evidence(
        self, context: ServiceContext, checkpoint_id: str, deadline: Deadline
    ) -> tuple[JSONValue, ...]:
        """Return bounded canonical input after fresh scoped HOST read checks.

        context/ID are opaque selectors, not permissions. At most64 messages and
        32KiB canonical native evidence; no grants/cursors/control registries.
        CaptureDenied/OSError/ValueError/TimeoutError reject current reader/selection.
        Historical evidence grants no fresh source after retirement/producer loss.
        """
        with self.authority._lock:
            self._reader(context, deadline)
            if checkpoint_id not in {
                item.checkpoint_id for item in self.checkpoint_status(context, deadline)
            }:
                raise CaptureDenied("Scoped input evidence required")
            return tuple(
                cast(
                    JSONValue,
                    {**asdict(message), "recorded_at": message.recorded_at.isoformat()},
                )
                for message in self.inputs.evidence(checkpoint_id)
            )

    def _preview_topic(
        self,
        context: ServiceContext,
        request: _TopicRequest | None,
        previews: dict[str, _TopicPreview],
        deadline: Deadline,
    ) -> dict[str, JSONValue]:
        """Preview under the ingress lock and fresh work read access."""
        if self._registry:
            return {"status": "capture-authority-unavailable"}
        origin = self.native.root_origin(self._context(context).observation, deadline)
        access = self._read_access(origin)
        title = (
            self.native._session(origin.root_id, deadline).get("title")
            if request is None
            else None
        )
        return _prepare_topic_preview(
            self.inputs,
            self.authority,
            access,
            origin,
            context.token,
            previews,
            datetime.now(self._timezone),
            deadline,
            request,
            title=title,
        )

    def _approve_topic(
        self, preview: _TopicPreview, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Apply one selected preview under current authority and the ingress lock."""
        reader = self._context(ServiceContext(preview.context))
        origin = self.native.root_origin(reader.observation, deadline)
        access = self._read_access(origin)
        lease = self._current_capture(reader, deadline)
        if lease is None:
            return {"status": "capture-authority-unavailable"}
        return _apply_topic_preview(
            self.inputs, self.authority, access, origin, lease, preview, deadline
        )

    def analysis_prompt(self, handle: AnalysisHandle, deadline: Deadline) -> str:
        """Return fixed host grammar/evidence prompt; never silently trim32KiB into8KiB.

        handle is an actual registered source; deadline bounds fresh reader checks.
        Returns complete canonical prompt <=8KiB. Oversize raises CaptureDenied,
        retaining durable checkpoint as pending input with zero analysis coverage.
        No JSON proof constructor or automatic literal semantic review is called.
        """
        with self.authority._lock:
            analysis = self._analysis(handle)
            if not analysis.targets:
                raise CaptureDenied("Configured typed analysis targets required")
            if analysis.projection is not None:
                item = self._context(analysis.context)
                if item.lease is None:
                    raise CaptureDenied("Live original prepared input required")
                self.authority.check_checkpoint(item.lease)
                self.native.source_registration(analysis.source, deadline)
                self._reader(analysis.context, deadline)
                current = self.inputs.analysis_input(
                    item.lease, item.origin, analysis.checkpoint_id
                )
                if current != analysis.projection:
                    raise CaptureDenied("Original prepared projection changed")
                return self._analysis_text(
                    analysis.checkpoint_id,
                    analysis.anchor,
                    analysis.targets,
                    current,
                    article_directory=self._article_directory,
                )
            # Legacy HOST composition retains full evidence, without caller filters.
            prompt = json.dumps(
                {
                    "task": "evidenced-memory-proposal-v1",
                    "logical_id": analysis.checkpoint_id,
                    "anchor": analysis.anchor,
                    "targets": [
                        {"kind": kind, "destination": path}
                        for kind, path in analysis.targets
                    ],
                    "schema": (
                        "canonical_job_payload: logical_id, ordered typed changes; "
                        "first change must use anchor; no NoteUpdate, receipts, "
                        "controls or grant fields"
                    ),
                    "proof": (
                        "Absent independent host proof remains provisional/pending; "
                        "never claim sends or externally verified event times"
                    ),
                    "empty_payload": EMPTY_ANALYSIS_PAYLOAD,
                    "evidence": self.checkpoint_evidence(
                        analysis.context, analysis.checkpoint_id, deadline
                    ),
                },
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
            if len(prompt.encode()) > 8192:
                raise CaptureDenied(
                    "Analysis input exceeds native8KiB prompt; "
                    "durable input remains pending"
                )
            return prompt

    @staticmethod
    def _analysis_text(
        checkpoint_id: str,
        anchor: str,
        targets: tuple[tuple[str, str], ...],
        projection: AnalysisInput,
        *,
        article_directory: str | None = None,
    ) -> str:
        """Render full authenticated NEW evidence; oversize denies before admission."""
        anchor_rule = "first uses anchor"
        if any(kind == "preference-v1" for kind, _ in targets[1:]):
            anchor_rule += " unless an approved preference stands alone"
        if article_directory is not None:
            anchor_rule += "; an article may stand alone"
        prompt = json.dumps(
            {
                "task": "evidenced-memory-proposal-v1",
                "logical_id": checkpoint_id,
                "anchor": anchor,
                "targets": [
                    {"kind": kind, "destination": path} for kind, path in targets
                ],
                "schema": (
                    "canonical_job_payload: logical_id, ordered typed changes; "
                    f"{anchor_rule}; "
                    "no NoteUpdate, receipts, controls or grant fields"
                ),
                **(
                    {"article_directory": article_directory}
                    if article_directory
                    else {}
                ),
                "proof": (
                    "Missing independent host proof stays provisional/pending. "
                    "No sends or external event-time claims."
                ),
                "empty_payload": EMPTY_ANALYSIS_PAYLOAD,
                "input_kind": projection.kind,
                "in_flight": projection.in_flight,
                "source_state": "observed-unconfirmed"
                if projection.in_flight
                else "successful-boundary-evidence-not-semantic-proof",
                "completion_warning": (
                    "Pre-loss in-flight input proves no successful idle, "
                    "completed/verified root action, decision, durable user intent "
                    "or approval/send. Never fabricate or downgrade stages."
                ),
                "prior_input_refs": list(projection.prior_input_refs),
                "prior_coverage_meaning": (
                    "admitted-input-only; prior pending inputs remain pending, "
                    "not checked or applied"
                ),
                "evidence": [
                    {**asdict(message), "recorded_at": message.recorded_at.isoformat()}
                    for message in projection.messages
                ],
                **(
                    {
                        "partial_capture": {
                            **asdict(projection.coverage),
                            "rule": (
                                "Use only this batch. Omitted tool bodies and other "
                                "batches are not proof."
                            ),
                        }
                    }
                    if projection.coverage is not None
                    else {}
                ),
            },
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        if len(prompt.encode()) > 8192:
            raise CaptureDenied("Whole NEW evidence prompt exceeds native8KiB")
        return prompt

    def _article_change(
        self, analysis: _Analysis, entry: dict[str, object]
    ) -> PublicationChange:
        """Bind a worker article to an approved target and exact retained excerpts."""
        directory = self._article_directory
        if (
            directory is None
            or analysis.projection is None
            or analysis.projection.in_flight
            or set(entry) != {"kind", "destination", "payload"}
            or not isinstance(entry["payload"], str)
        ):
            raise CaptureDenied("Approved completed-turn article scope required")
        publication, title = decode_article(entry["payload"])
        path = f"{directory}/{title}.md"
        if (
            entry["destination"] != path
            or publication.change_id != analysis.checkpoint_id
            or any(path == selected for _, selected in analysis.targets)
        ):
            raise CaptureDenied("Article target or checkpoint outside approved scope")
        visible: list[str] = []
        for message in analysis.projection.messages:
            row = json.loads(message.canonical)
            if message.role == "user" and isinstance(row.get("text"), str):
                visible.append(row["text"])
            if message.role == "assistant":
                visible.extend(
                    part["text"]
                    for part in row.get("content", [])
                    if isinstance(part, dict)
                    and part.get("type") == "text"
                    and isinstance(part.get("text"), str)
                )
        if not all(
            any(item.text in text for text in visible) for item in publication.evidence
        ):
            raise CaptureDenied(
                "Article excerpt not present in the retained checkpoint"
            )
        return PublicationChange(NoteRef(path), publication)

    def plan_from_projection(
        self,
        handle: AnalysisHandle,
        canonical: str,
        *,
        deadline: Deadline | None = None,
    ) -> JobPlan:
        """Decode closed worker projection to HOST typed operations, never JSON proofs.

        handle selects privately registered targets/order/anchor and logical ID.
        canonical must be bounded actual completed proposal bytes supplied by the
        native preview composition, not an authentication claim. Returns a plan
        with receipts from independently collected pre-worker evidence where fixed
        rules support it; acceptance still verifies the whole completed source.
        deadline optionally bounds fresh native/current-authority proof checks.
        ValueError/CaptureDenied reject unknown fields/kinds/targets/order/proofs or
        noncanonical round trips. Missing independent receipts stay absent/pending;
        their precise safe reason is exposed in AnalysisResult.proof_decisions.
        """
        with self.authority._lock:
            self._guard()
            analysis = self._analysis(handle)
            self._proof_admissions.pop(handle.token, None)
            if (
                not analysis.targets
                or not isinstance(canonical, str)
                or len(canonical.encode()) > 8192
            ):
                raise CaptureDenied("Registered bounded domain projection required")
            value = json.loads(canonical, object_pairs_hook=_closed_pairs)
            if (
                not isinstance(value, dict)
                or set(value) != {"logical_id", "changes"}
                or value["logical_id"] != analysis.checkpoint_id
                or not isinstance(value["changes"], list)
                or not 1 <= len(value["changes"]) <= 5
            ):
                raise CaptureDenied("Closed registered worker manifest required")
            operations: list[DomainOperation | DailyChange] = []
            article: tuple[PublicationChange, ...] = ()
            previous = -1
            for entry in value["changes"]:
                if article:
                    raise CaptureDenied("The one permitted article must be last")
                if isinstance(entry, dict) and entry.get("kind") == "publication":
                    article = (self._article_change(analysis, entry),)
                    continue
                if isinstance(entry, dict) and entry.get("kind") == "daily":
                    if set(entry) != {"kind", "payload"} or not isinstance(
                        entry["payload"], str
                    ):
                        raise CaptureDenied("Closed daily proposal required")
                    matches = [
                        (index, path)
                        for index, (kind, path) in enumerate(analysis.targets)
                        if kind == "daily"
                    ]
                    if len(matches) != 1:
                        raise CaptureDenied("Explicit exact host daily target required")
                    index, destination = matches[0]
                    if index <= previous or (not operations and index != 0):
                        raise CaptureDenied("Registered manifest order/anchor required")
                    if destination != self.authority._daily_path(
                        datetime.now(UTC).astimezone(self._timezone).date()
                    ):
                        raise CaptureDenied(
                            "Host-day changed; daily proposal remains pending"
                        )
                    previous = index
                    operations.append(DailyChange(_daily_proposal(entry["payload"])))
                    continue
                if (
                    not isinstance(entry, dict)
                    or set(entry) != {"kind", "destination", "payload"}
                    or (entry["kind"], entry["destination"]) not in analysis.targets
                    or not isinstance(entry["payload"], str)
                ):
                    raise CaptureDenied("Exact host typed target required")
                index = analysis.targets.index((entry["kind"], entry["destination"]))
                preference_only = (
                    self._registry is not None
                    and entry["kind"] == "preference-v1"
                    and len(value["changes"]) == 1
                )
                if index <= previous or (
                    not operations and index != 0 and not preference_only
                ):
                    raise CaptureDenied("Registered manifest order/anchor required")
                previous = index
                envelope = json.loads(entry["payload"], object_pairs_hook=_closed_pairs)
                if (
                    not isinstance(envelope, dict)
                    or set(envelope) != {"change_id", "canonical_payload", "evidence"}
                    or not isinstance(envelope["canonical_payload"], str)
                ):
                    raise CaptureDenied("Proposal-only domain envelope required")
                payload = envelope["canonical_payload"]
                target = NoteRef(entry["destination"])
                if entry["kind"] == "preference-v1":
                    operations.append(
                        PreferenceOperation(target, decode_preference_change(payload))
                    )
                elif entry["kind"] == "observation-v1":
                    raw = json.loads(payload, object_pairs_hook=_closed_pairs)
                    if (
                        not isinstance(raw, dict)
                        or raw.pop("verification", "missing") is not None
                    ):
                        raise CaptureDenied("Worker verification is not host proof")
                    operations.append(
                        ObservationOperation(
                            target,
                            decode_observation(
                                json.dumps(
                                    raw,
                                    sort_keys=True,
                                    ensure_ascii=False,
                                    allow_nan=False,
                                )
                            ),
                        )
                    )
                else:
                    raw = json.loads(payload, object_pairs_hook=_closed_pairs)
                    if (
                        not isinstance(raw, dict)
                        or set(raw) != {"schema", "title", "fields", "history"}
                        or raw["schema"] != "project-update-v1"
                        or raw["history"] is not None
                    ):
                        raise CaptureDenied("Worker history is not applied proof")
                    change = {
                        "change_id": envelope["change_id"],
                        "title": raw["title"],
                        "fields": raw["fields"],
                    }
                    operations.append(
                        ProjectOperation(
                            target,
                            decode_project_update(
                                json.dumps(
                                    change,
                                    sort_keys=True,
                                    ensure_ascii=False,
                                    allow_nan=False,
                                )
                            ),
                        )
                    )
            plan = JobPlan(analysis.checkpoint_id, (*operations, *article))
            if canonical_job_payload(plan) != canonical:
                raise CaptureDenied("Completed canonical projection mismatch")
            item = self._context(analysis.context)
            collection = item.proofs.get(analysis.checkpoint_id)
            if operations and collection is not None and item.root is not None:
                admission = self.native.issue_host_receipts(
                    item.root,
                    collection,
                    tuple(operations),
                    Deadline.after(15) if deadline is None else deadline,
                )
                self._proof_admissions[handle.token] = admission
                plan = JobPlan(
                    analysis.checkpoint_id, (*admission.operations, *article)
                )
            else:
                self._proof_admissions[handle.token] = HostAdmission(
                    tuple(operations),
                    (),
                    tuple(
                        ProofDecision(
                            candidate_identity(operation),
                            "unsupported",
                            "pre-worker-host-evidence-unavailable",
                        )
                        for operation in operations
                    ),
                )
            return plan

    def source_registration(
        self, handle: AnalysisHandle, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Return actual private HOST native tool registration, not model claims.

        handle must be this owner's registered AnalysisHandle; deadline bounds
        current actual worker/root lookup. Returns parent/location/incarnation and
        native root/worker creation metadata for private glue BEFORE prompting.
        CaptureDenied rejects stale/unknown source; OSError/ValueError/TimeoutError
        propagate from current protected profile/native transport verification.
        """
        with self.authority._lock:
            self._guard()
            analysis = self._analysis(handle)
            return self.native.source_registration(analysis.source, deadline)

    def _prepared_analysis(
        self, context: ServiceContext, checkpoint_id: str
    ) -> AnalysisPreparation:
        """Look up one unprompted preparation under its original current lease.

        The caller holds the owner lock and must verify the native registration
        before returning it. No worker is created or prompted. Unknown, stale or
        ambiguous preparations raise CaptureDenied.
        """
        self._guard()
        item = self._context(context)
        if item.lease is None or checkpoint_id not in item.inputs:
            raise CaptureDenied("Original preparation lease required")
        self.authority.check_checkpoint(item.lease)
        if self.inputs.inspect(checkpoint_id).status != "checkpointed":
            raise CaptureDenied("Original unprocessed input required")
        matches = [
            (token, analysis)
            for token, analysis in self._analyses.items()
            if analysis.context == context
            and analysis.checkpoint_id == checkpoint_id
            and analysis.preparation_lease == item.lease
            and not analysis.prompt_attempted
        ]
        if len(matches) != 1:
            raise CaptureDenied("Exact unprompted preparation required")
        token, analysis = matches[0]
        projection = analysis.projection
        if projection is None:
            raise CaptureDenied("Prepared input projection required")
        return AnalysisPreparation(
            "prepared",
            checkpoint_id,
            projection.kind,
            projection.in_flight,
            projection.prior_input_refs,
            analysis=AnalysisHandle(token, analysis.source.session_id),
            anchor=analysis.anchor,
        )

    def complete_analysis(
        self, handle: AnalysisHandle, deadline: Deadline
    ) -> AnalysisResult:
        """Complete trusted local collection and acceptance under one deadline."""
        with self.authority._lock:
            collected = collect_analysis(self, handle, deadline)
            if collected.status == "collected":
                return accept_collected_analysis(self, handle, deadline)
            return collected

    def _analysis_acceptance(
        self,
        context: ServiceContext,
        handle: AnalysisHandle,
        deadline: Deadline | None = None,
        *,
        allow_uncollected: bool = False,
    ) -> AnalysisResult:
        """Read an exact live collection or its durable unstarted job under the lock.

        context and handle are host selectors; mismatch, stale authority, an absent
        durable link or an already attempted application raises CaptureDenied.
        No job is accepted, repaired or applied by this lookup. I/O errors propagate.
        """
        analysis = self._analysis(handle)
        item = self._context(context)
        if analysis.context != context or item.lease is None:
            raise CaptureDenied("Original analysis lease required")
        self.authority.check_checkpoint(item.lease)
        staged = self._collected_analyses.get(handle.token)
        if staged is not None and staged.current(item.lease):
            return AnalysisResult("collected", analysis.checkpoint_id)
        checkpoint = self.inputs.inspect(analysis.checkpoint_id)
        if (
            allow_uncollected
            and deadline is not None
            and checkpoint.status == "checkpointed"
            and analysis.preparation_lease == item.lease
            and self.native.collection_pending(analysis.source, deadline)
        ):
            return AnalysisResult("not-ready", analysis.checkpoint_id)
        job_id = checkpoint.job_id
        if job_id is None or self._unstarted_analysis_jobs.get(job_id) != handle.token:
            raise CaptureDenied("Exact unstarted analysis job required")
        job = inspect_job(self.jobs, job_id)
        if (
            not checkpoint.durable
            or not job.accepted
            or job.status != "accepted"
            or job.cursor != 0
        ):
            raise CaptureDenied("Durable unstarted analysis job required")
        return AnalysisResult("accepted", analysis.checkpoint_id, job)

    def expire_analysis(
        self, context: ServiceContext, handle: AnalysisHandle
    ) -> AnalysisResult:
        """Settle one exact analysis timeout under the acceptance lock; idempotent."""
        with self.authority._lock:
            return settle_analysis_timeout(self, context, handle)

    def _analysis(self, handle: AnalysisHandle) -> _Analysis:
        """Return registered host source association; invalid handle denies."""
        item = self._analyses.get(handle.token)
        if item is None or handle.token in self._expired_analyses:
            raise CaptureDenied("Unknown or expired analysis handle")
        return item

    def prompt_analysis(
        self, handle: AnalysisHandle, text: str, deadline: Deadline
    ) -> str:
        """Admit one actual prompt, returning its native prompt message ID.

        handle is a registered HOST AnalysisHandle; text is nonempty bounded8KiB
        input, not administrative fields; deadline bounds current native checks.
        Never await analysis/application. CaptureDenied rejects stale/used/source/
        permission/prompt bounds. OSError/ValueError/TimeoutError propagate. An
        uncertain admission cannot be retried as a fresh execution.
        """
        with self.authority._lock:
            self._guard()
            analysis = self._analysis(handle)
            self._analyses[handle.token] = replace(analysis, prompt_attempted=True)
            return self.native.prompt_worker(analysis.source, text, deadline)

    def remember(
        self,
        handle: AnalysisHandle,
        plan: JobPlan,
        deadline: Deadline,
        *,
        claims: tuple[ClaimReceipt, ...] = (),
    ) -> JobResult:
        """Verify whole completed canonical source and accept existing typed job.

        HOST chooses exact operation targets and independently validated domain proofs.
        claims are separately verified HOST daily-stage receipts, never worker labels.
        Missing proofs remain provisional/pending per existing adapters. No automatic
        literal-to-host-review conversion. Accepted jobs retain original provenance
        under CURRENT authority; no note writes occur here. Errors propagate.
        """
        with self.authority._lock:
            self._guard()
            analysis = self._analysis(handle)
            canonical = canonical_job_payload(plan)
            observed = self.native.observe_completed(
                analysis.source, canonical, deadline
            )
            return self._accept_completed(analysis, observed, plan, claims=claims)

    def _accept_completed(
        self,
        analysis: _Analysis,
        observed: CompletedSource,
        plan: JobPlan,
        *,
        claims: tuple[ClaimReceipt, ...],
    ) -> JobResult:
        """Under the owner lock, admit an exact consumed source using current authority.

        analysis selects the input link; observed carries native evidence; plan and
        claims must match host projections. Return the durable result; errors propagate.
        """
        if canonical_job_payload(plan) != observed.canonical_payload:
            raise CaptureDenied("Completed canonical proposal mismatch")
        if self._registry:
            for operation in plan.changes:
                if isinstance(operation, PreferenceOperation):
                    if (
                        self._article_directory is not None
                        and operation.confirmation is None
                    ):
                        raise CaptureDenied(
                            "Explicit operator preference acceptance required"
                        )
                    self._registry.require_capture().require_preference(
                        operation.destination.path,
                        operation.change.scope,
                        self._registry.selection.environment,
                    )
        first = plan.changes[0]
        anchor = (
            self.authority._daily_path(
                observed.completed_at.astimezone(self._timezone).date()
            )
            if isinstance(first, DailyChange)
            else first.destination.path
        )
        if (
            self._registry
            and isinstance(first, PreferenceOperation)
            and len(plan.changes) == 1
            and ("preference-v1", first.destination.path) in analysis.targets
        ):
            anchor = analysis.anchor
        if isinstance(first, PublicationChange) and first.update is None:
            anchor = analysis.anchor
        if observed.proposal.destination != anchor:
            raise CaptureDenied("Completed host manifest anchor mismatch")
        binding = self.authority.bind_worker(
            observed.origin.session_id,
            observed.scope,
            observed.origin.location,
            origin=observed.origin,
        )
        issue_links: list[str] = []
        if analysis.projection is not None and isinstance(first, DailyChange):
            for message in analysis.projection.messages:
                if message.role == "user":
                    row = json.loads(message.canonical)
                    if isinstance(row, dict) and isinstance(
                        text := row.get("text"), str
                    ):
                        issue_links.extend(_issue_links_in(text))
        job_binding = bind_job(
            self.jobs,
            binding,
            plan,
            recorded_at=observed.completed_at,
            execution_id=observed.execution_id,
            timezone=self._timezone,
            claims=claims,
            issue_links=tuple(issue_links),
        )
        result = accept_job(job_binding, plan)
        if result.accepted and result.job_id is not None:
            self.inputs.link_job(analysis.checkpoint_id, result.job_id)
        return result

    def retry(
        self, capability: HostControl, job_id: str, *, current_scope: RootScope
    ) -> JobResult:
        """Retry job_id with current_scope; denial and I/O errors propagate."""
        with self.authority._lock:
            authorize_retry(self, capability, job_id, current_scope)
        return resume_job(self.jobs, job_id)

    def apply(self, context: ServiceContext, job_id: str) -> JobResult:
        """Apply this context's genuinely accepted job under CURRENT original scope.

        Producer move/deletion and submission-only denial do not revoke application.
        Exact original project/actor and controller association still apply. This
        HOST method is separate from checkpoint and awaits no analysis. Historical
        restart jobs require explicit recovery scope via retry, not native ID lookup.
        Current veto/conflict returns pending or denial; I/O exceptions propagate.
        """
        with self.authority._lock:
            self._guard()
            item = self._context(context)
            if item.scope is None or job_id not in select_job_ids(
                self.jobs,
                original_project=item.origin.location,
                actor_id=item.origin.actor_id,
            ):
                raise CaptureDenied("Original accepted job selection required")
            self._unstarted_analysis_jobs.pop(job_id, None)
            authorize_job(self.jobs, job_id, current_scope=item.scope)
        return resume_job(self.jobs, job_id)

    def job_status(
        self, context: ServiceContext, job_id: str, deadline: Deadline
    ) -> JobResult:
        """Inspect exact actual-project/actor selected durable job, including off.

        context and job_id are opaque HOST selectors; deadline bounds fresh read/
        routing checks. Returns genuine durable file receipts/cursor, not tool
        labels or current-note certification. Scope/owner/transport errors deny.
        """
        with self.authority._lock:
            reader = self._reader(context, deadline)
            if job_id not in reader.job_ids:
                raise CaptureDenied("Scoped job inspection required")
            return inspect_job(self.jobs, job_id)

    @property
    def endpoint(self) -> str:
        """Return fixed loopback ingress address; unavailable owner raises denial."""
        self._guard()
        if self._server is None:
            raise OwnerUnavailable("Service ingress unavailable")
        return f"http://127.0.0.1:{self._server.server_port}"

    def _start_ingress(self) -> None:
        """Start bounded loopback ingress; durably record private descriptor."""
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def parse_request(self) -> bool:
                """Bound total header bytes/lines before standard HTTP parsing."""
                original = self.rfile
                chunks: list[bytes] = []
                total = 0
                for _ in range(64):
                    line = original.readline(4097)
                    total += len(line)
                    if not line or len(line) > 4096 or total > 8192:
                        self.close_connection = True
                        return False
                    chunks.append(line)
                    if line in (b"\r\n", b"\n"):
                        break
                else:
                    self.close_connection = True
                    return False
                self.rfile = io.BytesIO(b"".join(chunks))
                try:
                    return super().parse_request()
                finally:
                    self.rfile = original

            def log_message(self, format: str, *args: object) -> None:
                """Do not log request bodies, tokens, native IDs or private paths."""

            def do_POST(self) -> None:
                """Dispatch closed ingress; emit safe errors, never private text."""
                if owner._native_access.runtime_profile is not None:
                    owner._request_budget.deadline = Deadline.after(3)
                try:
                    peer_pid = None
                    if self.path in ("/client", "/digest"):
                        if self.server is not owner._client_server:
                            raise CaptureDenied("Private Unix client ingress required")
                        with owner.authority._lock:
                            pid, uid, _gid = struct.unpack(
                                "3i",
                                self.connection.getsockopt(
                                    socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                                ),
                            )
                            if uid != os.getuid():
                                raise CaptureDenied(
                                    "Actual selected client peer required"
                                )
                            if self.path == "/client":
                                owner._client_guard()
                                if (
                                    owner._client_identity is None
                                    or pid != owner._client_identity[3]
                                ):
                                    raise CaptureDenied(
                                        "Actual selected client peer required"
                                    )
                            else:
                                peer_pid = pid
                    elif self.server is owner._client_server:
                        raise CaptureDenied("Client-purpose commands only")
                    else:
                        owner._guard()
                    size = int(self.headers.get("Content-Length", "0"))
                    if not 0 < size <= 16384 or self.headers.get("Transfer-Encoding"):
                        raise CaptureDenied("Bounded command required")
                    secret = (
                        owner._client_secret
                        if self.path in ("/client", "/digest")
                        else owner._control_secret
                        if self.path == "/control"
                        else owner._proposal_secret
                        if self.path == "/proposal"
                        else owner._host_secret
                    )
                    if not hmac.compare_digest(
                        self.headers.get("Authorization", ""), f"Bearer {secret}"
                    ):
                        raise CaptureDenied("Protected host ingress required")
                    value = json.loads(
                        self.rfile.read(size), object_pairs_hook=_closed_pairs
                    )
                    result = (
                        recovery_command(owner, value)
                        if self.path == "/control"
                        else None
                    )
                    if self.path == "/jira-issue" and owner._jira_lookup:
                        assert isinstance(self.server, _IngressServer)
                        deadline = Deadline.after(_JIRA_COMMAND_SECONDS)
                        self.server.allow_jira_response(self.connection, deadline)
                        owner._request_budget.deadline = deadline
                        result = owner._read_jira_issue(value, deadline)
                    elif result is None:
                        with owner.authority._lock:
                            result = (
                                owner._digest_command(peer_pid, value)
                                if peer_pid is not None
                                else owner._command(self.path, value)
                            )
                    if isinstance(result, RetryDispatch):
                        result = result.run()
                    raw = json.dumps(
                        result, ensure_ascii=False, allow_nan=False
                    ).encode()
                    if len(raw) > 131072:
                        raise CaptureDenied("Command response bound")
                    if owner._native_access.runtime_profile is not None:
                        owner._request_budget.deadline.remaining()
                    self.send_response(200)
                except (
                    OSError,
                    ValueError,
                    TimeoutError,
                    KeyError,
                    TypeError,
                    RecursionError,
                ):
                    raw = b'{"status":"denied"}'
                    self.send_response(403)
                finally:
                    if owner._native_access.runtime_profile is not None:
                        del owner._request_budget.deadline
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._server = _IngressServer(("127.0.0.1", 0), Handler)
        self._server.timeout = 5
        self._thread = Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="capture-host-ingress",
            daemon=True,
        )
        self._thread.start()
        descriptor = self._control_directory / "service-ingress.json"
        if descriptor.exists():
            self._check_file(descriptor)
        self.jobs._atomic(
            descriptor,
            {
                "version": 1,
                "endpoint": self.endpoint,
                "host_token": self._host_secret,
                "control_token": self._control_secret,
                "proposal_token": self._proposal_secret,
            },
        )
        self._descriptor_identity = self.authority._identity(descriptor)
        if self._client_policy is not None or self._digest_sources:
            directory = (
                self._client_policy.directory
                if self._client_policy
                else self._control_directory
            )
            self._client_socket = directory / (
                "client-" + secrets.token_hex(4) + ".sock"
                if self._client_policy
                else "digest.sock"
            )
            if len(os.fsencode(self._client_socket)) > 107:
                raise CaptureDenied("Bounded private Unix client address required")
            if len(tuple(directory.iterdir())) > 32:
                raise CaptureDenied("Private client directory capacity exceeded")
            self._client_server = _ClientIngressServer(self._client_socket, Handler)
            self._client_socket.chmod(0o600)
            self._client_socket_identity = self._file_identity(self._client_socket)
            self._client_thread = Thread(
                target=self._client_server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="capture-client-ingress",
                daemon=True,
            )
            self._client_thread.start()
            if self._digest_sources:
                descriptor = directory / "digest-ingress.json"
                self.jobs._atomic(
                    descriptor,
                    {
                        "version": 1,
                        "socket": str(self._client_socket),
                        "token": self._client_secret,
                    },
                )
                return
            descriptor = directory / "client-ingress.json"
            if descriptor.exists():
                self._check_file(descriptor)
            data: dict[str, JSONValue] = {
                "version": 2,
                "purpose": "native-digest-delivery",
                "endpoint": "unix:" + str(self._client_socket),
                "client_token": self._client_secret,
            }
            profile = self._native_access.runtime_profile
            if not isinstance(profile, NativeRuntimeProfile):
                raise CaptureDenied(
                    "Attested client descriptor runtime profile required"
                )
            data.update(
                family=profile.artifact.family, family_revision=profile.family_revision
            )
            self.jobs._atomic(descriptor, data)
            self._client_descriptor_identity = self._file_identity(descriptor)
            self._client_descriptor_revision = sha256(
                descriptor.read_bytes()
            ).hexdigest()

    def _check_digest_sources(self) -> None:
        """Verify the ordinary renderer sources against protected operator revisions."""
        sources = self._digest_sources
        if len(sources) != 2 or sources[0][0] == sources[1][0]:
            raise CaptureDenied("Ordinary digest source approval required")
        excluded = (self.authority.vault, *self._native_access.work_roots)
        for path, revision in sources:
            if (
                any(path.is_relative_to(root) for root in excluded)
                or sha256(private_bytes(path)).hexdigest() != revision
            ):
                raise CaptureDenied("Current approved digest source required")

    def _digest_peer(self, pid: int, deadline: Deadline) -> tuple[int, str, int, int]:
        """Verify the kernel-selected terminal process; untrusted peers are denied."""
        from .normal_native import NormalNativeAccess, _process

        native = self._native_access
        if not isinstance(native, NormalNativeAccess) or pid == native.pid:
            raise CaptureDenied("Ordinary local TUI peer required")
        identity = _process(pid, deadline)
        if identity[1:] != native.process_identity[1:]:
            raise CaptureDenied("Digest client must use the current native executable")
        proc = Path("/proc") / str(pid)
        with (proc / "cmdline").open("rb") as file:
            command = file.read(8193)
        if len(command) > 8192 or set(command.split(b"\0")) & {
            b"mini",
            b"run",
            b"api",
            b"acp",
            b"serve",
            b"web",
        }:
            raise CaptureDenied("Full local TUI required")
        terminals = []
        for number in (0, 1):
            fd = os.open(
                proc / "fd" / str(number), os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK
            )
            try:
                if not os.isatty(fd):
                    raise CaptureDenied("Digest requires a local terminal")
                info = os.fstat(fd)
                terminals.append((info.st_dev, info.st_ino, info.st_rdev))
            finally:
                os.close(fd)
        if terminals[0] != terminals[1] or _process(pid, deadline) != identity:
            raise CaptureDenied("Digest terminal identity changed")
        return pid, *identity

    def _digest_reader(
        self, session_id: str, deadline: Deadline
    ) -> tuple[NativeOrigin, ReviewAccess]:
        """Return fresh approved root/read metadata without registering capture."""
        from .native_capture import _object

        root = self.native._session(session_id, deadline)
        if root.get("fork") is not None:
            raise CaptureDenied("Original native digest root required")
        location = self.native._eligible_location(root)
        birth, event = self.native._birth_event(session_id, deadline)
        origin = NativeOrigin(
            session_id,
            location,
            _timestamp(_object(root.get("time")).get("created")),
            event,
            "",
            self._native_access.actor_id,
            birth,
        )
        self.native._verify_origin(origin, deadline)
        read = self._read_access(origin)
        jobs = select_job_ids(
            self.jobs, original_project=location, actor_id=origin.actor_id
        )
        audience = sha256(repr((location, origin.actor_id)).encode()).hexdigest()
        return origin, ReviewAccess(read, audience, self.jobs, jobs)

    def _tui_capture_control(
        self, value: dict[object, object], deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Dispatch closed commands only after the Unix TUI peer was verified."""
        if not self._ordinary_controls:
            raise CaptureDenied("Ordinary controls unavailable")
        match value:
            case {"action": "pause-all" | "resume-all" as action} if len(value) == 2:
                self.control(self.control_capability, str(action))
            case {"action": "prepare-off", "location": str(location)} if (
                len(value) == 3
            ):
                if self._automatic_policy is None:
                    raise CaptureDenied("Current ordinary grant required")
                mode, targets = self._automatic_policy.selection(self.authority.vault)
                self._require_registry_scope(
                    location, tuple(path for _, path in targets), mode
                )
            case {
                "action": "off" | "on" as action,
                "session_id": str(session),
                "location": str(location),
                "created": int() as created,
            } if len(value) == 5 and type(created) is not bool:
                self._select_ordinary_chat_capture(
                    session,
                    deadline,
                    off=action == "off",
                    expected=(location, _timestamp(created)),
                )
            case _:
                raise CaptureDenied("Closed ordinary capture control required")
        return {"status": "effective"}

    def _digest_command(self, pid: int, value: object) -> dict[str, JSONValue]:
        """Handle a verified local TUI display or human capture command."""
        self._guard()
        if not self._digest_sources or self._client_socket is None:
            raise CaptureDenied("Ordinary digest not approved")
        if self._application_check is not None:
            self._application_check()
        self._check_digest_sources()
        info = self._client_socket.lstat()
        if (
            not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or (info.st_dev, info.st_ino) != self._client_socket_identity
        ):
            raise CaptureDenied("Current ordinary digest socket required")
        deadline = Deadline.after(3)
        peer = self._digest_peer(pid, deadline)
        if not isinstance(value, dict):
            raise CaptureDenied("Closed ordinary digest command required")
        if value.get("command") == "capture-control":
            return self._tui_capture_control(value, deadline)
        current = self._normal_digest
        if current is not None and monotonic() >= current.expires:
            retire_prepared_digest(self._digests, current.prepared)
            self._normal_digest = current = None
        command = value.get("command")
        if command == "prepare" and set(value) == {"command", "session_id"}:
            session_id = value["session_id"]
            if (
                not isinstance(session_id, str)
                or not 1 <= len(session_id.encode()) <= 256
            ):
                raise CaptureDenied("Bounded digest root required")
            origin, reader = self._digest_reader(session_id, deadline)
            if current is not None:
                return {"status": "busy"}
            prepared = prepare_digest(self._digests, reader, now=datetime.now(UTC))
            if prepared.status != "ready":
                return {"status": prepared.status}
            token = secrets.token_urlsafe(32)
            self._normal_digest = _NormalDigest(
                token, peer, origin, reader.read, prepared, monotonic() + 5
            )
            return {
                "status": "ready",
                "transaction": token,
                "summary": prepared.summary,
                "expires_ms": 5000,
            }
        if (
            current is None
            or current.peer != peer
            or value.get("transaction") != current.token
        ):
            raise CaptureDenied("Exact local digest transaction required")
        if command == "cancel" and set(value) == {"command", "transaction"}:
            self._normal_digest = None
            retire_prepared_digest(self._digests, current.prepared)
            return {"status": "cancelled"}
        if command != "delivered" or set(value) != {
            "command",
            "transaction",
            "summary",
            "delivered_at",
            "frame",
        }:
            raise CaptureDenied("Closed ordinary digest command required")
        delivered = value["delivered_at"]
        if (
            value["summary"] != current.prepared.summary
            or not isinstance(delivered, str)
            or len(delivered) > 64
            or type(value["frame"]) is not int
            or not 0 < value["frame"] <= 2**53 - 1
        ):
            raise CaptureDenied("Exact rendered digest required")
        self._normal_digest = None
        receipt = None
        try:
            origin, reader = self._digest_reader(current.origin.root_id, deadline)
            if (
                origin != current.origin
                or reader.read != current.read
                or monotonic() >= current.expires
            ):
                raise CaptureDenied("Digest origin or current read scope changed")
            self._check_digest_sources()
            if self._digest_peer(pid, deadline) != peer:
                raise CaptureDenied("Digest client process changed")
            self._guard()
            if self._application_check is not None:
                self._application_check()
            receipt = local_delivery_receipt(
                self._digests,
                current.prepared,
                delivered_text=current.prepared.summary,
                delivered_at=datetime.fromisoformat(delivered),
            )
            return {
                "status": acknowledge_delivery(
                    self._digests, reader, receipt, now=datetime.now(UTC)
                )
            }
        finally:
            if receipt is None:
                retire_prepared_digest(self._digests, current.prepared)

    def _client_guard(self) -> None:
        """Recheck protected bootstrap identity; failure retires connected state."""
        try:
            self._guard()
            if self._client_policy is None or self._client_identity is None:
                raise CaptureDenied("Private client bootstrap unavailable")
            if (
                self._client_policy.snapshot(
                    self.authority.vault,
                    self._native_access.work_roots,
                    getattr(self._request_budget, "deadline", None),
                )
                != self._client_identity
            ):
                raise CaptureDenied("Client source/process lifetime changed")
            descriptor = self._client_policy.directory / "client-ingress.json"
            if self._client_socket is None:
                raise CaptureDenied("Private client socket unavailable")
            info = self._client_socket.lstat()
            if (
                not stat.S_ISSOCK(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != self._client_socket_identity
            ):
                raise CaptureDenied("Private client socket lifetime changed")
            self._check_file(descriptor)
            if self._file_identity(descriptor) != self._client_descriptor_identity:
                raise CaptureDenied("Client descriptor replaced")
            with descriptor.open("rb") as stream:
                raw = stream.read(8193)
            if (
                len(raw) > 8192
                or sha256(raw).hexdigest() != self._client_descriptor_revision
            ):
                raise CaptureDenied("Client descriptor contents changed")
        except (OSError, ValueError):
            previous = self._client
            self._client = None
            if previous is not None:
                self._retire_client_preparation(previous)
            raise

    def _retire_client_preparation(self, client: _DeliveryClient) -> None:
        """Cancel exact ephemeral transaction, never historical cadence or jobs."""
        prepared = client.prepared
        client.prepared = None
        client.transaction = ""
        client.transaction_expires = 0
        client.read = None
        client.prepared_at = None
        if prepared is not None:
            retire_prepared_digest(self._digests, prepared)

    def _client_command(self, value: dict[str, object]) -> JSONValue | RetryDispatch:
        """Closed client-only protocol. Called under the SAME authority lock."""
        self._client_guard()
        if value == {"command": "recover"}:
            if self._client_registrations >= 32:
                raise CaptureDenied("Client registration capacity exceeded")
            fresh = _DeliveryClient(secrets.token_urlsafe(32), monotonic() + 300)
            previous = self._client
            # Fence before fallible retirement. A failed cancellation never
            # restores an uncertain instance or publishes a replacement ACK.
            self._client = None
            if previous is not None:
                self._retire_client_preparation(previous)
            self._client_registrations += 1
            self._client = fresh
            return {
                "status": "recovered",
                "instance": fresh.token,
                "generation": 0,
                "sequence": 0,
                "lifetime_ms": 300000,
            }
        if value == {"command": "register"}:
            if self._client is not None and monotonic() < self._client.expires:
                raise CaptureDenied("Exclusive client instance already registered")
            if self._client_registrations >= 32:
                raise CaptureDenied("Client registration capacity exceeded")
            if self._client is not None:
                self._retire_client_preparation(self._client)
            self._client_registrations += 1
            self._client = _DeliveryClient(secrets.token_urlsafe(32), monotonic() + 300)
            return {
                "status": "registered",
                "instance": self._client.token,
                "generation": 0,
                "sequence": 0,
                "lifetime_ms": 300000,
            }
        client = self._client
        if client is None or monotonic() >= client.expires:
            if client is not None:
                self._retire_client_preparation(client)
            self._client = None
            raise CaptureDenied("Connected client lifetime required")
        command = value.get("command")
        extra = {
            "bind": {"session_id"},
            "invalidate": set(),
            "disconnect": set(),
            "read-state": set(),
            "prepare": set(),
            "delivered": {"transaction", "delivered_at", "observation"},
            "topic-preview": set(),
            "topic-approve": {"approval"},
            "topic-dismiss": {"approval"},
            "vault-search": {"query"},
            **RECOVERY_CLIENT,
        }
        if (
            not isinstance(command, str)
            or command not in extra
            or set(value)
            != {"command", "instance", "sequence", "generation"} | extra[command]
            or value["instance"] != client.token
            or type(value["sequence"]) is not int
            or value["sequence"] != client.sequence + 1
            or type(value["generation"]) is not int
            or value["generation"] != client.generation
        ):
            raise CaptureDenied("Exact ordered client instance command required")
        # Consume the command before any fallible work. A lost response or rejected
        # operation cannot be retried as a fresh execution with the same sequence.
        client.sequence += 1
        deadline = Deadline.after(2)
        if command in ("invalidate", "disconnect", "bind"):
            self._retire_client_preparation(client)
            client.topics.clear()
            client.context = None
            client.session = ""
            client.generation += 1
            if command == "disconnect":
                self._client = None
            elif command == "bind":
                selector = value["session_id"]
                if (
                    not isinstance(selector, str)
                    or not 1 <= len(selector.encode()) <= 256
                ):
                    raise CaptureDenied("Bounded native root selector required")
                if self._registry:
                    project = self._registry.resolve(self.native, selector, deadline)
                    if project and self._registry.can_capture(project.key):
                        client.context = self.observe(selector, deadline)
                else:
                    client.context = self.observe(selector, deadline)
                client.session = selector
            result: dict[str, JSONValue] = {
                "status": "bound" if command == "bind" else "effective",
                "generation": client.generation,
                "sequence": client.sequence,
            }
            if client.session:
                result.update(root=client.session, session=client.session)
            return result
        cursor: dict[str, int] = {
            "generation": client.generation,
            "sequence": client.sequence,
        }
        if (
            self._registry
            and client.session
            and (command in ("read-state", "vault-search") or client.context is None)
        ):
            read = self._registry.client_read(
                self.native, client.session, command, value.get("query"), deadline
            )
            if (
                command == "read-state"
                and client.context
                and self._registry.can_capture(read.get("project"))
            ):
                read.update(self.status(client.context, deadline), review=True)
            return {**read, **cursor}
        if client.context is None:
            raise CaptureDenied("Current native root selection required")
        if command.startswith("topic-"):
            if command == "topic-preview":
                client.topics.clear()
                topic = self._preview_topic(
                    client.context, None, client.topics, deadline
                )
            else:
                approval = value["approval"]
                preview = (
                    client.topics.pop(approval, None)
                    if isinstance(approval, str)
                    else None
                )
                topic = {"status": "invalid-topic-approval"}
                if preview is not None:
                    topic = (
                        self._approve_topic(preview, deadline)
                        if command == "topic-approve"
                        else {"status": "dismissed"}
                    )
            return {**topic, **cursor}
        try:
            if command == "read-state":
                return {
                    **self.status(client.context, deadline),
                    "delivery": "requires-observed-native-write",
                    **cursor,
                }
            reader = self._reader(client.context, deadline)
            if command in RECOVERY_CLIENT:
                return client_recovery(self, client, value, reader.job_ids, cursor)
            if command == "vault-search":
                return {
                    **search_work_vault(reader.read, value["query"], deadline),
                    **cursor,
                }
            if command == "prepare":
                self._retire_client_preparation(client)
                prepared_at = datetime.now(UTC)
                prepared = prepare_digest(self._digests, reader, now=prepared_at)
                result: dict[str, JSONValue] = {
                    "status": prepared.status,
                    "summary": prepared.summary,
                    **cursor,
                    "delivery": "requires-observed-native-write",
                }
                if prepared.status == "ready":
                    client.prepared = prepared
                    client.read = reader.read
                    client.prepared_at = prepared_at
                    client.transaction = secrets.token_urlsafe(32)
                    client.transaction_expires = monotonic() + 5
                    result.update(
                        {
                            "transaction": client.transaction,
                            "expires_ms": 5000,
                            "root": self._context(client.context).origin.root_id,
                            "session": client.session,
                        }
                    )
                return result
            prepared = client.prepared
            observation = value["observation"]
            if (
                prepared is None
                or value["transaction"] != client.transaction
                or monotonic() >= client.transaction_expires
                or client.read != reader.read
                or not isinstance(observation, dict)
                or set(observation)
                != {"frameId", "root", "session", "generation", "summary"}
                or type(observation["frameId"]) is not int
                or not client.last_frame < observation["frameId"] <= 2**53 - 1
                or observation["root"] != self._context(client.context).origin.root_id
                or observation["session"] != client.session
                or type(observation["generation"]) is not int
                or observation["generation"] != client.generation
                or observation["summary"] != prepared.summary
                or not isinstance(value["delivered_at"], str)
                or len(value["delivered_at"]) > 64
            ):
                raise CaptureDenied("Exact current client transaction required")
            delivered_at = datetime.fromisoformat(value["delivered_at"])
            # The independently approved client observed a completed focused
            # native write FIRST. Its event is historical: no physical-route,
            # continuously visible cells or later suspension predicate is checked
            # here. JSON shape alone does not establish that observation.
            self._client_guard()
            reader = self._reader(client.context, deadline)
            if (
                self._client is not client
                or monotonic() >= min(client.expires, client.transaction_expires)
                or client.read != reader.read
                or delivered_at.tzinfo is None
                or delivered_at.utcoffset() is None
                or client.prepared_at is None
                or delivered_at.astimezone(UTC) < client.prepared_at
                or delivered_at.astimezone(UTC) > datetime.now(UTC)
                or delivered_at.astimezone(self._timezone).date().isoformat()
                != prepared.local_date
            ):
                raise CaptureDenied("Client transaction expired or read scope changed")
            review = inspect_review(reader, unresolved_only=True)
            if review.status != "ok" or review.fingerprint != prepared.fingerprint:
                raise CaptureDenied("Client preparation backlog changed")
            receipt = local_delivery_receipt(
                self._digests,
                prepared,
                delivered_text=prepared.summary,
                delivered_at=delivered_at,
            )
            client.last_frame = observation["frameId"]
            self._retire_client_preparation(client)
            result_status = acknowledge_delivery(
                self._digests, reader, receipt, now=datetime.now(UTC)
            )
            return {
                "status": result_status,
                "generation": client.generation,
                "sequence": client.sequence,
            }
        except (OSError, ValueError, TimeoutError):
            self._retire_client_preparation(client)
            raise

    def _read_jira_issue(
        self, value: object, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Read a scoped issue for an actual approved root or raise on denial."""
        registry, lookup = self._registry, self._jira_lookup
        if registry is None or lookup is None:
            raise CaptureDenied("Jira lookup unavailable")

        def resolve(session: str) -> RegisteredProject | None:
            with self.authority._lock:
                self._guard()
                return registry.resolve(self.native, session, deadline)

        return {**lookup.read(value, deadline, resolve)}

    def _command(self, path: str, value: object) -> JSONValue | RetryDispatch:
        """Closed host protocol, never dynamic callbacks or arbitrary path APIs."""
        if not isinstance(value, dict):
            raise CaptureDenied("Closed command required")
        if path == "/client":
            return self._client_command(value)
        command = value.get("command")
        budget = getattr(self._request_budget, "deadline", None)
        deadline = budget if isinstance(budget, Deadline) else Deadline.after(5)
        if self._registry and path == "/host" and command == "project-read":
            return self._registry.recall_scope(self.native, value, deadline)
        if (
            path == "/host"
            and command == "prepare-chat-prompt"
            and set(value) == {"command", "session_id"}
        ):
            return self._prepare_chat_prompt(_text(value["session_id"], 256), deadline)
        if path == "/control":
            match value:
                case {
                    "command": "resume-ordinary-chat",
                    "session_id": str(session),
                } if len(value) == 2:
                    self._human(self.control_capability)
                    self._select_ordinary_chat_capture(session, deadline, off=False)
                    return {"status": "effective"}
                case {
                    "command": "preview-topic",
                    "session_id": str(session),
                    "topic": str(topic),
                    "quote": str(quote),
                    "scope": str(scope),
                    "limitations": str(limits),
                } if len(value) == 6:
                    return self._preview_topic(
                        self.observe(session, deadline),
                        _TopicRequest(topic, quote, scope, limits),
                        self._topic_previews,
                        deadline,
                    )
                case {
                    "command": "approve-topic",
                    "approval": str(token),
                    "target": str(target),
                } if len(value) == 3:
                    preview = self._topic_previews.get(token)
                    if preview is None or target != preview.proposal.destination:
                        return {"status": "invalid-topic-approval"}
                    return self._approve_topic(preview, deadline)
        if (
            path == "/host"
            and command in ("prepare-analysis", "prepared-analysis")
            and set(value) == {"command", "context", "checkpoint_id"}
        ):
            context = ServiceContext(str(value["context"]))
            checkpoint_id = str(value["checkpoint_id"])
            prepared = (
                self.prepare_analysis(context, checkpoint_id, deadline)
                if command == "prepare-analysis"
                else self._prepared_analysis(context, checkpoint_id)
            )
            result: dict[str, JSONValue] = {
                "status": prepared.status,
                "checkpoint_id": prepared.checkpoint_id,
                "input_kind": prepared.input_kind,
                "in_flight": prepared.in_flight,
                "prior_input_refs": list(prepared.prior_input_refs),
                "reason": prepared.reason,
            }
            if prepared.analysis is not None:
                result.update(
                    {
                        "analysis": prepared.analysis.token,
                        "worker_id": prepared.analysis.session_id,
                        "anchor": prepared.anchor,
                        "registration": self.source_registration(
                            prepared.analysis, deadline
                        ),
                    }
                )
            return result
        if (
            path == "/host"
            and command == "preloss"
            and set(value) == {"command", "context", "request_ids", "request_messages"}
        ):
            ids, messages = value["request_ids"], value["request_messages"]
            if (
                not isinstance(ids, list)
                or not isinstance(messages, list)
                or not 1 <= len(ids) == len(messages) <= 64
                or not all(isinstance(item, str) for item in ids + messages)
            ):
                raise CaptureDenied("Bounded exact hook selectors required")
            admitted = self.preloss_checkpoint(
                ServiceContext(str(value["context"])),
                deadline,
                request_ids=tuple(ids),
                request_messages=tuple(messages),
            )
            return {
                "status": "checkpointed-preloss-input",
                "span_handle": admitted.token,
                "checkpoint": cast(JSONValue, asdict(admitted.checkpoint)),
            }
        if (
            path == "/host"
            and command == "rebase-compacted"
            and set(value) == {"command", "context", "span_handle"}
        ):
            token = str(value["span_handle"])
            stored = self._spans.get(token)
            if stored is None:
                raise CaptureDenied("Actual issued span handle required")
            self.rebase_compacted(
                ServiceContext(str(value["context"])), stored[3], deadline
            )
            return {"status": "continuity-verified"}
        if path == "/host" and set(value) == {"command", "context", "job_id"}:
            context = ServiceContext(str(value["context"]))
            job_id = str(value["job_id"])
            if command == "job-status":
                return cast(
                    JSONValue, asdict(self.job_status(context, job_id, deadline))
                )
            if command == "apply":
                item = self._context(context)
                if item.configured and item.lease is None:
                    raise CaptureDenied("Scheduler registration retired")
                return cast(JSONValue, asdict(self.apply(context, job_id)))
        if (
            path == "/host"
            and set(value) == {"command", "session_id"}
            and command == "observe"
        ):
            if not isinstance(value["session_id"], str):
                raise CaptureDenied("Native selector required")
            context = self.observe(value["session_id"], deadline)
            return {"status": "read-verified", "context": context.token}
        if (
            path == "/host"
            and set(value) == {"command", "context", "checkpoint_id"}
            and command == "create-analysis"
        ):
            context = ServiceContext(str(value["context"]))
            handle = self.create_analysis(
                context, str(value["checkpoint_id"]), deadline
            )
            item = self._analysis(handle)
            return {
                "status": "registered",
                "analysis": handle.token,
                "worker_id": handle.session_id,
                "anchor": item.anchor,
                "registration": self.source_registration(handle, deadline),
            }
        if (
            path == "/host"
            and set(value) == {"command", "context", "checkpoint_id"}
            and command == "evidence"
        ):
            evidence = self.checkpoint_evidence(
                ServiceContext(str(value["context"])),
                str(value["checkpoint_id"]),
                deadline,
            )
            return {"status": "ok", "messages": list(evidence)}
        if (
            path == "/host"
            and set(value) == {"command", "analysis"}
            and command == "prompt-analysis"
        ):
            handle = AnalysisHandle(str(value["analysis"]))
            text = self.analysis_prompt(handle, deadline)
            prompt_id = self.prompt_analysis(handle, text, deadline)
            return {"status": "admitted", "prompt_id": prompt_id}
        if (
            path == "/host"
            and set(value)
            in ({"command", "analysis"}, {"command", "analysis", "stage"})
            and command == "complete-analysis"
        ):
            handle = AnalysisHandle(str(value["analysis"]))
            if "stage" not in value:
                outcome = self.complete_analysis(handle, deadline)
            elif value["stage"] == "collect":
                outcome = collect_analysis(self, handle, deadline)
            elif value["stage"] == "accept":
                outcome = accept_collected_analysis(self, handle, deadline)
            else:
                raise CaptureDenied("Closed completion stage required")
            return cast(JSONValue, asdict(outcome))
        if (
            path == "/host"
            and command == "expire-analysis"
            and set(value) == {"command", "context", "analysis"}
        ):
            return cast(
                JSONValue,
                asdict(
                    self.expire_analysis(
                        ServiceContext(str(value["context"])),
                        AnalysisHandle(str(value["analysis"])),
                    )
                ),
            )
        if (
            path == "/host"
            and command == "analysis-acceptance"
            and set(value)
            in (
                {"command", "context", "analysis"},
                {"command", "context", "analysis", "uncollected"},
            )
        ):
            if "uncollected" in value and value["uncollected"] is not True:
                raise CaptureDenied("Explicit uncollected analysis lookup required")
            return cast(
                JSONValue,
                asdict(
                    self._analysis_acceptance(
                        ServiceContext(str(value["context"])),
                        AnalysisHandle(str(value["analysis"])),
                        deadline,
                        allow_uncollected=value.get("uncollected") is True,
                    )
                ),
            )
        if path == "/control" and set(value) == {"command", "context"}:
            context = (
                ServiceContext(str(value["context"]))
                if value["context"] is not None
                else None
            )
            if command == "on" and context is not None:
                if self._ordinary_controls:
                    self._ordinary_chat_control(context, off=False, deadline=deadline)
                else:
                    configure_session_capture(self, context, deadline, resume=True)
                return {"status": "effective"}
            if command not in (
                "off",
                "revoke",
                "binding-invalid",
                "pause-all",
                "resume-all",
                "reload-policy",
                "confirm-policy",
            ):
                raise CaptureDenied("Unsupported ingress control")
            self.control(self.control_capability, str(command), context=context)
            return {"status": "effective"}
        if path == "/host" and set(value) == {"command", "context"}:
            context = ServiceContext(str(value["context"]))
            if command == "enable-configured":
                self.enable_configured(context, deadline)
                if self._registry is not None:
                    return {"status": "effective", "handoff": True}
                return {"status": "effective"}
            if command == "capture-context":
                return capture_context(self, context)
            if command == "status":
                return self.status(context, deadline)
            if command == "checkpoint-status":
                return {
                    "status": "ok",
                    "inputs": [
                        cast(JSONValue, asdict(item))
                        for item in self.checkpoint_status(context, deadline)
                    ],
                }
            if command in ("checkpoint", "close"):
                result = self.checkpoint(context, deadline)
                return {
                    "status": "no-new-boundary" if result is None else result.status,
                    "checkpoint_id": None if result is None else result.checkpoint_id,
                    **(
                        {"more_batches": True}
                        if result is not None
                        and result.coverage is not None
                        and result.coverage.batch < result.coverage.total
                        else {}
                    ),
                }
            if command in ("inspect", "review"):
                result = self.inspect(context, deadline)
                return {"status": result.status, "summary": result.summary}
        # Worker glue deliberately has no administration, writes or caller proofs.
        if path == "/proposal" and set(value) == {"source", "destination", "content"}:
            analysis = self._analysis(AnalysisHandle(str(value["source"])))
            registration = self.native.source_registration(analysis.source, deadline)
            content, destination = value["content"], value["destination"]
            if (
                not isinstance(content, str)
                or not content
                or len(content.encode()) > 8192
                or not isinstance(destination, str)
                or len(destination.encode()) > 512
            ):
                raise CaptureDenied("Bounded proposal required")
            context = self._context(analysis.context)
            if context.scope is None:
                raise CaptureDenied("Current proposal selection required")
            grant = self.authority._root(context.scope).grant
            if (
                grant is None
                or destination not in grant.destinations
                or destination != analysis.anchor
            ):
                raise CaptureDenied("Host-selected proposal target required")
            return {
                "status": "proposed",
                "sessionID": analysis.source.session_id,
                "parentID": registration["parentID"],
                "location": registration["location"],
                "incarnation": registration["incarnation"],
                "proposal": {"destination": destination, "content": content},
            }
        raise CaptureDenied("Unsupported fixed command")
