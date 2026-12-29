"""Operator-owned capture service for the normal, already-running OpenCode daemon."""

import argparse
import fcntl
import json
import os
import select
import signal
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import date, datetime
from hashlib import sha256
from pathlib import Path
from threading import Event
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .capture_authority import CaptureAuthority, CaptureDenied
from .capture_policy import (
    AutomaticCapturePolicy,
    RegistryCaptureGrant,
    registry_capture_grant,
)
from .capture_service import CaptureService
from .deployment import (
    _control_transport,
    _pause_before_shutdown,
    human_capture_health,
    human_capture_recovery,
    human_control,
    json_revision,
)
from .deployment_config import (
    private_bytes,
    private_directory,
    write_private,
    writer_instructions,
)
from .memory import ReadAccess
from .native_capture import NativeOrigin
from .normal_native import (
    NormalNativeAccess,
    attach_normal_service,
    normal_explicit_config,
    normal_listener_pid,
)
from .normal_recall import _personal_roots, _repo_override
from .preparation_bridge import _canonical, _object, _text
from .project_registry import (
    ProjectRegistryAccess,
    RegistrySelection,
    load_project_registry,
)
from .support import Deadline, JSONValue, decode_json

_DEFAULT_ZONE = ZoneInfo("Europe/Warsaw")
_OWNER = "normal-capture-owner.json"


class _NativeLost(CaptureDenied):
    """The current native binding failed while the capture owner was running."""


class _DayChanged(CaptureDenied):
    """The approved daily destination must be selected for a new local day."""


@dataclass(frozen=True)
class ApprovedCapture:
    """Exact local operator approvals for starting and controlling capture."""

    file: Path
    revision: str
    recall: Path
    recall_revision: str
    state: Path
    service: Path
    scope: RegistrySelection
    grant: RegistryCaptureGrant
    digest_sources: tuple[tuple[Path, str], ...] = ()
    auto_resume: bool = False
    timezone: ZoneInfo = _DEFAULT_ZONE

    def require_current(self) -> None:
        """Recheck both approvals and the exact registry; drift or I/O denies."""
        if (
            sha256(private_bytes(self.file)).hexdigest() != self.revision
            or sha256(private_bytes(self.recall)).hexdigest() != self.recall_revision
        ):
            raise CaptureDenied("Independent normal capture approval changed")
        self.grant.require_current()


def load_approval(path: Path) -> ApprovedCapture:
    """Read the closed ordinary capture policy at path; invalid inputs raise."""
    raw = private_bytes(path)
    document = decode_json(raw.decode())
    data = _object(
        document,
        {
            "version",
            "recall_revision",
            "state",
            "service",
            "actor_id",
            "registry_capture",
        }
        | (
            {"auto_resume", "digest", "timezone"} & document.keys()
            if isinstance(document, dict)
            else set()
        ),
    )
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Current ordinary capture approval required")
    auto_resume = data.get("auto_resume", False)
    if type(auto_resume) is not bool:
        raise ValueError("Auto-resume approval must be a boolean")
    timezone = _DEFAULT_ZONE
    if "timezone" in data:
        zone_name = _text(data["timezone"], 128)
        try:
            timezone = ZoneInfo(zone_name)
        except ZoneInfoNotFoundError as error:
            raise ValueError("Valid IANA timezone required") from error
    recall = path.with_name("normal-recall.json")
    recall_raw = private_bytes(recall)
    revision = sha256(recall_raw).hexdigest()
    if data["recall_revision"] != revision:
        raise ValueError("Capture must match the approved recall scope")
    recall_data = decode_json(recall_raw.decode())
    keys = {"version", "python", "vault", "registry", "environment", "standalone_root"}
    if isinstance(recall_data, dict):
        keys |= {"shared_catalog", "personal_roots"} & recall_data.keys()
    config = _object(recall_data, keys)
    if (
        type(config["version"]) is not int
        or config["version"] != 1
        or config["python"] != sys.executable
        or not sys.flags.isolated
    ):
        raise ValueError("Unsupported ordinary recall approval")
    state = _canonical(data["state"])
    private_directory(state)
    vault = _canonical(config["vault"])
    registry_path = _canonical(config["registry"])
    all_roots = tuple(
        root
        for project in load_project_registry(registry_path, vault)
        for root in project.roots
    )
    personal = (
        _personal_roots(config["personal_roots"], vault=vault, roots=all_roots)
        if "personal_roots" in config
        else ()
    )
    scope = RegistrySelection(
        vault,
        registry_path,
        (state,),
        _text(data["actor_id"], 64),
        _text(config["environment"], 256),
        _canonical(config["shared_catalog"]) if "shared_catalog" in config else None,
        _canonical(config["standalone_root"])
        if config["standalone_root"] is not None
        else None,
        personal_roots=personal,
    )
    grant = registry_capture_grant(scope, data["registry_capture"])
    if any(scope.is_marked_location(root) for root in grant.project.roots):
        raise ValueError("Ordinary capture does not use standalone work markers")
    if any(
        path.is_relative_to(root) for root in grant.project.roots
    ) or path.is_relative_to(scope.vault):
        raise ValueError("Capture approval must be outside work data")
    if state.is_relative_to(scope.vault) or scope.vault.is_relative_to(state):
        raise ValueError("Capture state must be outside the vault")
    digest_sources: list[tuple[Path, str]] = []
    if "digest" in data:
        sources = _object(data["digest"], {"tui", "renderer"})
        roots = tuple(
            root
            for project in load_project_registry(scope.project_registry, scope.vault)
            for root in project.roots
        )
        for name in ("tui", "renderer"):
            source = _object(sources[name], {"path", "revision"})
            source_path = _canonical(source["path"])
            if any(source_path.is_relative_to(root) for root in (scope.vault, *roots)):
                raise CaptureDenied("Independent digest sources required")
            digest_sources.append((source_path, _text(source["revision"], 64)))
    service = Path(_text(data["service"], 4096))
    if not service.is_absolute() or service.resolve() != service:
        raise ValueError("Canonical ordinary service registration path required")
    return ApprovedCapture(
        path,
        sha256(raw).hexdigest(),
        recall,
        revision,
        state,
        service,
        scope,
        grant,
        tuple(digest_sources),
        auto_resume,
        timezone,
    )


def _attach(config: ApprovedCapture, deadline: Deadline) -> NormalNativeAccess:
    """Verify the actual registered loopback listener within the caller's deadline."""
    return attach_normal_service(
        config.service,
        expected_pid=normal_listener_pid(config.service, deadline),
        work_config=config.file,
        work_roots=config.grant.project.roots,
        actor_id=config.scope.actor_id,
        deadline=deadline,
        worker_agent="plan",
    )


def _require_day(config: ApprovedCapture, day: date) -> None:
    """Reject approval drift or a different local capture date."""
    config.require_current()
    if datetime.now(config.timezone).date() != day:
        raise _DayChanged("The current capture day changed")


def _policy_for_day(
    config: ApprovedCapture, run: Path, day: date
) -> AutomaticCapturePolicy:
    """Write and pin the private policy for the independently selected Warsaw day."""
    targets: list[JSONValue] = [
        {"kind": "daily", "destination": f"dev/daily/{day.isoformat()}.md"},
        {
            "kind": "project-v1",
            "destination": config.grant.project.memory.project_state,
        },
        {"kind": "observation-v1", "destination": config.grant.project.memory.findings},
    ]
    if config.grant.preference is not None:
        targets.append(
            {"kind": "preference-v1", "destination": config.grant.preference}
        )
    purpose = run / f"purpose-{day.isoformat()}.json"
    write_private(
        purpose,
        {
            "version": 1,
            "purpose": "evidenced-memory",
            "mode": "work-plan",
            "targets": targets,
        },
    )
    return AutomaticCapturePolicy(purpose, sha256(private_bytes(purpose)).hexdigest())


def _auto_confirm(config: ApprovedCapture, owner: CaptureService) -> None:
    """Confirm current authority and resume only if the operator has not paused."""
    controller = owner.jobs._controller
    if (
        not config.auto_resume
        or controller["approval_revision"] not in (None, config.revision)
        or controller["allowed"] is not True
    ):
        return
    try:
        owner._verify_ordinary_policy()
    except (OSError, ValueError):
        return  # Keep the paused owner available for review.
    owner.jobs.confirm_policy(approval_revision=config.revision)
    if controller["manual_pause"] is False:
        owner.jobs.set_global_pause(False, manual=False)


def _serve_attached(
    config: ApprovedCapture, stop: Event, access: NormalNativeAccess, day: date
) -> None:
    """Run one verified daemon lifetime; persist pause on stop or native loss."""
    explicit = normal_explicit_config(access.pid)
    registry = ProjectRegistryAccess(
        config.scope,
        config.require_current,
        config.grant,
        allow_worktrees=True,
    )

    def current() -> None:
        """Keep the same host-day grant and approvals for this owner lifetime."""
        _require_day(config, day)

    def check_route(location: str) -> None:
        """Reject current repository routing overrides at the selected checkout."""
        path = Path(location)
        roots = config.grant.project.roots
        if path.is_dir():
            checkout = registry.checkout_root(path)
            if checkout is not None and checkout not in roots:
                roots = (checkout, *roots)
        if _repo_override(path, explicit, roots):
            raise CaptureDenied("Project routing overrides disable capture")

    def select_read(origin: NativeOrigin) -> ReadAccess:
        """Recheck ordinary project routing before selecting the approved note scope."""
        check_route(origin.location)
        return registry.capture_read(origin)

    current()
    run = Path(tempfile.mkdtemp(prefix="normal-capture-", dir=config.state))
    authority = CaptureAuthority(
        config.scope.vault,
        daily_directory="dev/daily",
        publication_destinations=(config.grant.project.memory.project_state,),
    )
    with CaptureService(
        authority,
        registry._read_access(config.grant.project),
        access,
        state_directory=config.state,
        control_directory=run,
        select_read=select_read,
        timezone=config.timezone,
        automatic_policy=_policy_for_day(config, run, day),
        application_check=current,
        registry=registry,
        digest_sources=config.digest_sources,
        article_directory=config.grant.project.memory.article_directory,
        ordinary_controls=True,
        routing_check=check_route,
    ) as owner:
        try:
            with authority._lock:
                # The shutdown/initialization pause does not change human intent.
                owner.jobs.pause_for_shutdown()
                _auto_confirm(config, owner)
            owner.jobs._atomic(
                config.state / _OWNER,
                {
                    "version": 1,
                    "approval_revision": config.revision,
                    "native_pid": access.pid,
                    "run": run.name,
                    "scope": sha256(
                        os.fsencode(config.scope.vault)
                        + b"\0"
                        + config.grant.project.key.encode()
                    ).hexdigest(),
                    "writer_system": writer_instructions(
                        preference_capture=config.grant.preference is not None,
                        article_capture=config.grant.project.memory.article_directory
                        is not None,
                    ),
                },
            )
            print(
                '{"status":"paused"}' if authority._paused else '{"status":"ready"}',
                flush=True,
            )
            while not stop.wait(0.5):
                config.require_current()
                try:
                    access.validate()
                    owner.native._available()
                except (OSError, ValueError, TimeoutError) as error:
                    raise _NativeLost("Ordinary OpenCode binding was lost") from error
                next_day = datetime.now(config.timezone).date()
                if next_day == day:
                    continue
                if not config.auto_resume or next_day < day:
                    raise CaptureDenied("The current capture day changed")
                with authority._lock:
                    owner.jobs.pause_for_shutdown()
                    owner.control(owner.control_capability, "reload-policy")
                    owner._automatic_policy = _policy_for_day(config, run, next_day)
                    day = next_day
                    _auto_confirm(config, owner)
                print(
                    '{"status":"paused"}'
                    if authority._paused
                    else '{"status":"ready"}',
                    flush=True,
                )
        finally:
            _pause_before_shutdown(owner)


def _replacement(
    config: ApprovedCapture, stop: Event, day: date, previous: NormalNativeAccess
) -> NormalNativeAccess | None:
    """Wait for a verified replacement while the original approval stays current."""
    deadline = Deadline.after(60)
    while not stop.is_set():
        _require_day(config, day)
        attempt = Deadline.after(min(3, deadline.remaining()))
        try:
            access = _attach(config, attempt)
        except (OSError, ValueError, TimeoutError):
            stop.wait(min(0.25, deadline.remaining()))
            continue
        if (access.pid, access.process_identity) == (
            previous.pid,
            previous.process_identity,
        ):
            raise CaptureDenied("Replacement daemon must have a new native lifetime")
        return access
    return None


def _recheck_binding(
    config: ApprovedCapture,
    stop: Event,
    day: date,
    access: NormalNativeAccess,
    observed: int,
) -> bool:
    """Revalidate the original binding within ten seconds while capture is paused.

    Return False when the observed process exits or the owner is stopped. A
    persistent verification failure or changed approval raises and leaves capture
    paused. A live process with a different listener or registration is not a
    replacement. The caller owns the pidfd and ledger lock throughout this check.
    """
    deadline = Deadline.after(10)
    while not stop.is_set() and not select.select([observed], [], [], 0)[0]:
        _require_day(config, day)
        attempt = Deadline.after(min(3, deadline.remaining()))
        try:
            access.validate(attempt)
        except (OSError, ValueError):
            stop.wait(min(0.1, deadline.remaining()))
        else:
            return not select.select([observed], [], [], 0)[0]
    return False


def _serve(config: ApprovedCapture, stop: Event, *, follow_service: bool) -> None:
    """Own the ledger for the selected daemon, with optional one-shot behavior."""
    fd = os.open(
        config.state / "launcher.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "r+b") as lock:
        info = os.fstat(lock.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise CaptureDenied("Private exclusive capture owner required")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if config.auto_resume and follow_service:
            _follow_automatic(config, stop)
            return
        day = datetime.now(config.timezone).date()
        access = _attach(config, Deadline.after(15))
        if not follow_service:
            _serve_attached(config, stop, access, day)
            return
        while access is not None and not stop.is_set():
            observed = os.pidfd_open(access.pid)
            try:
                access.validate()
                while not stop.is_set():
                    try:
                        _serve_attached(config, stop, access, day)
                        return
                    except _NativeLost:
                        if not _recheck_binding(config, stop, day, access, observed):
                            break
            finally:
                os.close(observed)
            if not stop.is_set():
                print('{"status":"waiting-for-service"}', flush=True)
                access = _replacement(config, stop, day, access)


def _follow_automatic(config: ApprovedCapture, stop: Event) -> None:
    """Wait for the protected daemon and reselect the daily grant at rollover."""
    print('{"status":"waiting-for-service"}', flush=True)
    access: NormalNativeAccess | None = None
    while not stop.is_set():
        config.require_current()
        if access is None:
            try:
                access = _attach(config, Deadline.after(3))
            except (OSError, ValueError, TimeoutError, subprocess.SubprocessError):
                stop.wait(1)
                continue
        day = datetime.now(config.timezone).date()
        observed = os.pidfd_open(access.pid)
        try:
            _serve_attached(config, stop, access, day)
            return
        except _DayChanged:
            pass
        except _NativeLost:
            try:
                if not _recheck_binding(config, stop, day, access, observed):
                    access = None
                    print('{"status":"waiting-for-service"}', flush=True)
            except _DayChanged:
                pass
        finally:
            os.close(observed)


def _descriptor(config: ApprovedCapture) -> Path:
    """Read the current ordinary owner's descriptor path; reject stale selectors."""
    record = decode_json(private_bytes(config.state / _OWNER, limit=16384).decode())
    wrapper = _object(record, {"data", "sha256"})
    data = _object(
        wrapper["data"],
        {"version", "approval_revision", "run", "scope", "native_pid", "writer_system"},
    )
    run = _text(data["run"], 128)
    if (
        data["version"] != 1
        or wrapper["sha256"] != json_revision(data)
        or data["approval_revision"] != config.revision
        or not run.startswith("normal-capture-")
        or Path(run).name != run
    ):
        raise ValueError("Current ordinary capture owner required")
    return config.state / run / "service-ingress.json"


def main() -> int:
    """Start a paused local owner or issue authenticated operator controls."""
    parser = argparse.ArgumentParser(
        description="Capture controls for ordinary OpenCode"
    )
    parser.add_argument(
        "action",
        choices=(
            "serve",
            "status",
            "off",
            "on",
            "pause-all",
            "resume-all",
            "confirm-policy",
            "pending",
            "health",
            "retry",
        ),
    )
    parser.add_argument(
        "--approval",
        type=Path,
        default=Path.home() / ".config/opencode-work-memory/normal-capture.json",
    )
    parser.add_argument("--session")
    parser.add_argument("--job")
    parser.add_argument(
        "--follow-service",
        action=argparse.BooleanOptionalAction,
        help="With serve, follow verified daemon restarts (default) or exit on loss",
    )
    args = parser.parse_args()
    try:
        if (args.action in ("status", "off", "on")) != bool(args.session) or (
            args.action == "retry"
        ) != bool(args.job):
            raise ValueError(
                "An explicit chat or job selector is required for this action"
            )
        if args.follow_service is not None and args.action != "serve":
            raise ValueError("The service-follow option requires serve")
        config = load_approval(args.approval)
        if args.action == "serve":
            stop = Event()
            for sig in (signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, lambda _sig, _frame: stop.set())
            _serve(config, stop, follow_service=args.follow_service is not False)
            return 0
        location = Path.cwd().resolve(strict=True)
        excluded = (
            config.scope.vault,
            config.state,
            *config.scope.personal_roots,
            *(
                (config.scope.work_marker_root,)
                if config.scope.work_marker_root is not None
                else ()
            ),
        )
        config.grant.require_scope(
            location=str(location),
            destinations=config.grant.project.memory.focus,
            mode="work-plan",
            day=datetime.now(config.timezone).date(),
            allow_worktrees=True,
            excluded=excluded,
        )
        descriptor = _descriptor(config)
        if args.action == "health":
            result = human_capture_health(descriptor, location)
        elif args.action in ("pending", "retry"):
            result = human_capture_recovery(descriptor, location, job_id=args.job)
        elif args.action == "on":
            request, credentials = _control_transport(descriptor)
            result = request(
                "/control",
                {"command": "resume-ordinary-chat", "session_id": args.session},
                credentials["control_token"],
            )
            if result != {"status": "effective"}:
                raise CaptureDenied("Current chat control was not acknowledged")
        else:
            result = human_control(descriptor, args.action, session_id=args.session)
        print(json.dumps(result))
        return (
            0
            if result.get("status")
            in (None, "effective", "listed", "health", "applied", "already-applied")
            else 2
        )
    except (ValueError, OSError, TimeoutError, subprocess.SubprocessError):
        print("Ordinary capture unavailable or outside the current approval.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
