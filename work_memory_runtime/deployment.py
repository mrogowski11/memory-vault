"""Work-only startup owner. No installer, auto-update, automatic activation or cleanup.

The CLI requires separately approved protected selection and activation receipts.
Only a human control channel owns off/pause. Model tools cannot call this interface.
"""

import argparse
import fcntl
import http.client
import json
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import FrameType
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from . import capture_service, deployment_config, native_capture
from .background import _pairs
from .capture_authority import CaptureAuthority, CaptureDenied
from .capture_policy import (
    AutomaticCapturePolicy,
    RegistryCaptureGrant,
    registry_capture_grant,
)
from .capture_service import (
    CaptureService,
    ClientDeliveryPolicy,
)
from .deployment_config import (
    LOOPBACK_PROXY_BYPASS,
    PROFILE,
    RUNTIME_VERSION,
    STOCK_RUNTIME_VERSION,
    PilotSelection,
    RuntimeArtifact,
    load_selection,
    load_shared_catalog,
    native_configuration,
    private_bytes,
    private_directory,
    runtime_artifact,
    write_private,
)
from .jira_lookup import JiraLookup
from .memory import NoteRef, ReadAccess, Router
from .native_capture import NativeAccess, NativeOrigin, NativeRuntimeProfile
from .project_registry import ProjectRegistryAccess
from .support import Deadline, JSONValue, LoopbackClient, decode_json, validate_json


def approved_activation(path: Path, selection: PilotSelection) -> str:
    """Return recall/capture mode from separate exact approval at path; otherwise deny.

    selection is independently validated. Receipt bytes name current selection,
    original work root/vault, three bounded targets and fixed Warsaw timezone.
    ValueError/OSError reject inactive, stale or expanded receipts; no writes occur.
    """
    return activation_snapshot(path, selection)[0]


def activation_snapshot(path: Path, selection: PilotSelection) -> tuple[str, str]:
    """Return mode/revision of the SAME checked activation bytes; unsafe input raises.

    path/selection are current protected human inputs. ValueError/OSError/UnicodeError
    deny stale/private/schema drift. A later snapshot cannot approve an earlier mode.
    """
    mode, revision, _ = _approval(path, selection)
    return mode, revision


def _approval(
    path: Path,
    selection: PilotSelection,
) -> tuple[str, str, RegistryCaptureGrant | None]:
    """Return mode, revision and registry grant from the same protection receipt."""
    raw = private_bytes(path)
    value = validate_json(json.loads(raw, object_pairs_hook=_pairs))
    if not isinstance(value, dict) or value.get("mode") not in ("recall", "capture"):
        raise ValueError("Separate current pilot activation approval required")
    expected: dict[str, JSONValue] = {
        "version": 1,
        "purpose": "work-memory-pilot-activation",
        "selection_revision": selection.revision,
        "project": str(selection.project),
        "vault": str(selection.vault),
        "timezone": "Europe/Warsaw",
        "destinations": []
        if selection.project_registry
        else [*selection.destinations, "dev/daily/YYYY-MM-DD.md"],
    }
    capture = None
    if selection.project_registry and value["mode"] == "capture":
        capture = registry_capture_grant(selection, value.get("registry_capture"))
        if any(
            path.is_relative_to(root)
            for root in (selection.vault, *capture.project.roots)
        ):
            raise ValueError("Independent registry capture activation required")
        expected["registry_capture"] = value["registry_capture"]
        expected["destinations"] = list(capture.destinations)
    if (
        set(value) != {*expected, "mode"}
        or any(value.get(k) != v for k, v in expected.items())
        or type(value["version"]) is not int
    ):
        raise ValueError("Separate current pilot activation approval required")
    return str(value["mode"]), sha256(raw).hexdigest(), capture


def child_environment(
    selection: PilotSelection,
    run: Path,
    inherited: dict[str, str],
    password: str,
) -> dict[str, str]:
    """Return clean work-only environment; unsafe overrides/credential drift deny.

    selection/run/password are host inputs. inherited supplies only the approved
    credential, selected proxy and terminal provenance, never ambient auth, config or
    telemetry. HOME/XDG/PTY/database paths are separate. No process is launched.
    """
    forbidden = ("LD_", "NODE_", "BUN_", "OTUI_", "OPENTUI_")
    if any(k.startswith(forbidden) for k in inherited) or any(
        k in inherited
        for k in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_CLI_CONFIG_CONTENT")
    ):
        raise ValueError("External runtime resolver/configuration denied")
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(selection.native / "home"),
        "XDG_CONFIG_HOME": str(run / "xdg-config"),
        "XDG_DATA_HOME": str(selection.native / "data"),
        "XDG_STATE_HOME": str(selection.native / "state"),
        "XDG_CACHE_HOME": str(selection.cache),
        "XDG_RUNTIME_DIR": str(run / "runtime"),
        "TMPDIR": str(run / "tmp"),
        "OPENCODE_CONFIG_DIR": str(run),
        "OPENCODE_CONFIG": str(run / "opencode.json"),
        "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS": "1",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_FREE_MODELS": "1",
        "OPENCODE_DB": str(selection.native / "data" / "work.db"),
        "OPENCODE_PTY_SOCKET_DIR": str(run / "pty"),
        "OPENCODE_PASSWORD": password,
        "OPENCODE_SERVER_PASSWORD": password,
        selection.credential_env: selection.credential(inherited),
    }
    proxy = selection.https_proxy(inherited)
    if proxy is not None:
        environment.update(
            HTTPS_PROXY=proxy,
            https_proxy=proxy,
            NO_PROXY=LOOPBACK_PROXY_BYPASS,
            no_proxy=LOOPBACK_PROXY_BYPASS,
        )
    # Preserve unsupported terminal provenance rather than manufacturing focus proof.
    for key in ("TERM", "COLORTERM", "SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"):
        if key in inherited:
            environment[key] = inherited[key]
    return environment


def _directory(path: Path) -> None:
    """Create one absent private path or check existing privacy; unsafe I/O raises."""
    if not path.exists():
        path.mkdir(mode=0o700)
    private_directory(path)


def _recall_routers(selection: PilotSelection) -> tuple[Router, ...]:
    """Return the trusted project and exact topic routes for this pilot."""
    if selection.project_memory is not None:
        return selection.project_memory.routers
    return (
        Router(
            NoteRef("wiki/entities/sample-project.md"),
            "subject",
            selection.project_key,
        ),
        Router(
            NoteRef("wiki/concepts/Fixture Snapshot.md", "Publish safeguards"),
            "topic",
            "publish safeguards",
        ),
    )


def run_documents(
    selection: PilotSelection,
    run: Path,
    *,
    day: datetime,
    activation: Path,
    activation_revision: str,
    registry_capture: RegistryCaptureGrant | None = None,
) -> dict[str, JSONValue]:
    """Render closed host documents and independent expected pins; no I/O or authority.

    selection/run/day/activation identify current human-approved host inputs.
    registry_capture supplies the independently approved project for registry writes.
    Return exact path-relative JSON objects. Missing source pins raise ValueError.
    Hashes derive from those inputs and never from later reads of staged files.
    """
    if day.tzinfo is None:
        raise ValueError("Aware host launch time required")
    preference = registry_capture.preference if registry_capture else None
    configured = native_configuration(
        selection,
        run,
        registry_capture=registry_capture is not None,
        preference_capture=preference is not None,
    )
    target_selection = (
        replace(selection, project_memory=registry_capture.project.memory)
        if registry_capture
        else selection
    )
    targets = target_selection.targets(day.astimezone(ZoneInfo("Europe/Warsaw")).date())
    if preference is not None:
        targets.append({"kind": "preference-v1", "destination": preference})
    scope = selection.project_memory.note_scope if selection.project_memory else None
    return {
        "background/package.json": {"type": "module"},
        "recall/package.json": {"type": "module"},
        "client/package.json": {
            "name": "work-memory-pilot-client",
            "type": "module",
            "exports": {"./tui": "./entry.mjs"},
        },
        "opencode.json": configured,
        "cli.json": {"plugins": [str(run / "client")]},
        "recall.json": {
            "version": 1,
            "runtime_version": selection.runtime.version,
            "routing_profile": PROFILE,
            "work_config": str(run / "opencode.json"),
            "work_config_revision": json_revision(configured),
            "vault": str(selection.vault),
            "work_roots": [str(selection.project)],
            "marked_sessions": [],
            **(
                {"registry_host": str(run / "control/service-ingress.json")}
                if selection.project_registry
                else {}
            ),
            "activation": {
                "path": str(activation),
                "revision": activation_revision,
            },
            "routers": [
                {
                    "path": router.ref.path,
                    "selector": router.ref.selector,
                    "role": router.role,
                    "key": router.key,
                }
                for router in _recall_routers(selection)
            ],
            "relevance": {
                "project": selection.project_key,
                "environment": selection.environment,
                "focus": list(selection.destinations),
                "lexical_roots": list(scope or (*selection.destinations, "dev/daily")),
                **({"notes_only": True} if scope is not None else {}),
                **(
                    {"shared_catalog": str(selection.shared_catalog)}
                    if selection.shared_catalog is not None
                    else {}
                ),
            },
        },
        "background-bootstrap.json": {
            "version": 1,
            "descriptor": str(run / "control/service-ingress.json"),
            "scheduler": str(selection.release / "work_memory_runtime/background.py"),
            "scheduler_sha256": selection.source_revision(
                "work_memory_runtime/background.py"
            ),
        },
        "capture-purpose.json": {
            "version": 1,
            "purpose": "evidenced-memory",
            "mode": "work-plan",
            "targets": targets,
        },
    }


def json_revision(value: JSONValue) -> str:
    """Return digest of the exact write_private JSON representation of value; no I/O."""
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


RUN_SOURCES = (
    ("background/index.js", "background/capture-plugin.mjs"),
    ("recall/index.js", "pre-action/recall-plugin.mjs"),
    ("client/tui.tsx", "background/capture-client/tui.tsx"),
    ("client/entry.mjs", "background/capture-client/entry.mjs"),
)


def stage_run(
    selection: PilotSelection,
    *,
    day: datetime,
    activation: Path,
    activation_revision: str,
    registry_capture: RegistryCaptureGrant | None = None,
) -> Path:
    """Allocate private launch using only approved source bytes; return run path.

    selection/day/activation name independently approved host inputs. No vault note,
    grant, activation or service is created. Drift/private/I/O errors propagate;
    partial stages remain for inspection. No fresh hash can renew source approval.
    """
    if day.tzinfo is None:
        raise ValueError("Aware host launch time required")
    if sha256(private_bytes(activation)).hexdigest() != activation_revision:
        raise ValueError("Approved activation changed before staging")
    source_bytes = {name: selection.read_source(name) for name, _ in selection.sources}
    run = selection.runs / secrets.token_hex(4)
    run.mkdir(mode=0o700)
    for name in (
        "background",
        "recall",
        "client",
        "control",
        "runtime",
        "tmp",
        "pty",
        "xdg-config",
    ):
        _directory(run / name)
    for name in ("home", "data", "state"):
        _directory(selection.native / name)
    for target, source in RUN_SOURCES:
        write_private(run / target, source_bytes[source])
    for target, value in run_documents(
        selection,
        run,
        day=day,
        activation=activation,
        activation_revision=activation_revision,
        registry_capture=registry_capture,
    ).items():
        write_private(run / target, value)
    if sha256(private_bytes(activation)).hexdigest() != activation_revision:
        raise ValueError("Approved activation changed during staging")
    return run


def startup_revisions(
    selection: PilotSelection,
    run: Path,
    *,
    day: datetime,
    activation: Path,
    activation_revision: str,
    registry_capture: RegistryCaptureGrant | None = None,
) -> dict[Path, str]:
    """Verify staged inputs against independent expected revisions; return fixed pins.

    All inputs are host-selected. Staged replacements cannot renew pins. Unsafe,
    missing or changed files raise ValueError/OSError before native launch.
    """
    pins = {
        run / target: selection.source_revision(source)
        for target, source in RUN_SOURCES
    }
    pins.update(
        {
            run / target: json_revision(value)
            for target, value in run_documents(
                selection,
                run,
                day=day,
                activation=activation,
                activation_revision=activation_revision,
                registry_capture=registry_capture,
            ).items()
        }
    )
    for path, expected in pins.items():
        if sha256(private_bytes(path)).hexdigest() != expected:
            raise ValueError("Approved staged input changed")
    return pins


def verifier_revisions(
    selection: PilotSelection, run: Path
) -> tuple[tuple[str, Path, str], ...]:
    """Return four-source pins from approved inventory, not fresh source hashes.

    selection/run are host inputs. The three actually imported Python modules must
    belong to that release. Unsafe/changed source or path mismatch raises ValueError
    or OSError before native launch; cold attestation rechecks these exact pins.
    """
    sources = (
        (
            "release-profile",
            Path(str(deployment_config.__file__)).resolve(),
            "work_memory_runtime/deployment_config.py",
        ),
        (
            "native-observer",
            Path(str(native_capture.__file__)).resolve(),
            "work_memory_runtime/native_capture.py",
        ),
        (
            "capture-service",
            Path(str(capture_service.__file__)).resolve(),
            "work_memory_runtime/capture_service.py",
        ),
        ("ui-verifier", run / "client/tui.tsx", "background/capture-client/tui.tsx"),
    )
    revisions: list[tuple[str, Path, str]] = []
    for role, path, source in sources:
        expected = selection.source_revision(source)
        if role == "ui-verifier":
            if sha256(private_bytes(path)).hexdigest() != expected:
                raise ValueError("Approved verifier source changed")
        else:
            if path != selection.release / source:
                raise ValueError("Imported verifier outside selected release")
            selection.read_source(source)
        revisions.append((role, path, expected))
    return tuple(revisions)


def _stop(child: subprocess.Popen[bytes], *, group: bool = False) -> None:
    """Stop/reap owned child/group; timeout/error propagates, no files deleted.

    group is true only for a server launched in its own new session. Descendants
    cannot survive an exited native parent. The foreground TUI uses child-only stop.
    """
    if group:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    if not group and child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=8)
    except subprocess.TimeoutExpired:
        if group:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            child.kill()
        child.wait(timeout=3)
    finally:
        if group:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def wait_gate(fd: int, child: subprocess.Popen[bytes], deadline: Deadline) -> None:
    """Require exact ready byte on fd; EOF/exit/timeout raises without ACK."""
    while True:
        if child.poll() is not None:
            raise ValueError("Selected client exited before readiness")
        ready, _, _ = select.select([fd], [], [], min(0.05, deadline.remaining()))
        if ready:
            if os.read(fd, 2) != b"R":
                raise ValueError("Exact private client readiness required")
            return


def _native_url(
    output: Path, child: subprocess.Popen[bytes], deadline: Deadline
) -> str:
    """Return owned native loopback announcement from bounded output; failure raises."""
    import re

    while True:
        if child.poll() is not None:
            raise ValueError("Selected native server exited")
        with output.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Native startup output exceeds bound")
        match = re.search(rb"server listening on (http://127\.0\.0\.1:\d+)", raw)
        if match:
            return match[1].decode("ascii")
        time.sleep(min(0.025, deadline.remaining()))


def _verify_executable(
    path: Path,
    artifact: RuntimeArtifact | None = None,
) -> None:
    """Confirm the selected reviewed executable at path; unsafe identity raises."""
    artifact = artifact or runtime_artifact(RUNTIME_VERSION)
    if artifact.version == RUNTIME_VERSION:
        private_directory(path.parent)
    info = path.lstat()
    parent = path.parent.stat()
    if (
        path.resolve(strict=True) != path
        or stat.S_IMODE(info.st_mode) not in artifact.executable_modes
        or info.st_uid != os.getuid()
        or parent.st_uid != info.st_uid
        or parent.st_mode & 0o022
        or info.st_nlink != 1
        or not stat.S_ISREG(info.st_mode)
        or info.st_size != artifact.size
    ):
        raise ValueError("Exact private reviewed executable required")
    with path.open("rb") as stream:
        digest = sha256()
        while chunk := stream.read(1048576):
            digest.update(chunk)
    if digest.hexdigest() != artifact.sha256 or (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    ) != (
        path.stat().st_dev,
        path.stat().st_ino,
        path.stat().st_size,
        path.stat().st_mtime_ns,
        path.stat().st_ctime_ns,
    ):
        raise ValueError("Official executable changed or unsupported")


def _pause_before_shutdown(owner: CaptureService) -> None:
    """Persist pause before releasing the private owner, even after native loss."""
    with owner.authority._lock:
        owner._guard(require_attestation=False)
        owner.jobs.pause_for_shutdown()


@contextmanager
def start_pilot(
    selection_path: Path,
    activation_path: Path,
    *,
    inherited: dict[str, str],
    terminal_in: int = 0,
    terminal_out: int = 1,
    location: Path | None = None,
    resume_capture: bool = False,
    work_marker: bool = False,
    jira_approval: Path | None = None,
) -> Generator[tuple[CaptureService, subprocess.Popen[bytes], Path], None, None]:
    """Own one approved native/service/Full TUI lifetime; yield service, client, run.

    Protected selection/activation paths are human inputs. inherited supplies the
    approved credential and terminal metadata. Terminal descriptors must be TTYs.
    resume_capture is explicit operator consent for this approved registry launch.
    work_marker explicitly selects the preapproved standalone root for this launch.
    jira_approval opts a recall launch into independently approved issue lookup.
    Denial, startup, native, deadline and cleanup errors propagate; no repair,
    automatic retry/regrant, personal attachment or file deletion is performed.
    """
    actual_location = (location if location is not None else Path.cwd()).resolve(
        strict=True
    )
    selection = load_selection(selection_path, location=actual_location)
    mode, activation_revision, registry_capture = _approval(activation_path, selection)
    if work_marker != selection.is_marked_location(actual_location):
        raise CaptureDenied("Work marker and approved standalone root must match")
    jira = None
    if jira_approval is not None:
        if resume_capture or selection.runtime.version != STOCK_RUNTIME_VERSION:
            raise CaptureDenied("Jira lookup requires the reviewed recall launch")
        jira = JiraLookup.load(jira_approval, selection, inherited)
        mode, registry_capture = "recall", None

    def current_registry() -> None:
        """Verify activation and selection independently of registry edits."""
        try:
            current = (
                sha256(private_bytes(selection_path)).hexdigest() == selection.revision
                and sha256(private_bytes(activation_path)).hexdigest()
                == activation_revision
            )
        except (OSError, ValueError) as error:
            raise CaptureDenied("Registry activation is unavailable") from error
        if not current:
            raise CaptureDenied("Current registry activation required")

    registry = (
        ProjectRegistryAccess(
            selection, current_registry, registry_capture, work_marker=work_marker
        )
        if selection.project_registry
        else None
    )
    if jira is not None:
        assert registry is not None
        project = registry._project_for(actual_location)
        if (
            project is None
            or project.key != jira.work_project
            or any(
                jira.approval.is_relative_to(root) or jira.python.is_relative_to(root)
                for policy in registry._projects()
                for root in policy.roots
            )
        ):
            raise CaptureDenied(
                "Independent Jira approval for this work profile required"
            )
    marker = selection.work_marker_root if work_marker else None
    if resume_capture:
        if registry_capture is None:
            raise CaptureDenied("A current registry capture approval is required")
        if not any(
            actual_location.is_relative_to(root)
            for root in registry_capture.project.roots
        ):
            raise CaptureDenied("Selected work root needs independent capture approval")
    if not os.isatty(terminal_in) or not os.isatty(terminal_out):
        raise ValueError("Local Full TUI terminal required")
    if any(
        inherited.get(k) for k in ("SSH_CONNECTION", "SSH_TTY", "TMUX", "STY")
    ) or inherited.get("TERM", "").startswith(("screen", "tmux")):
        raise ValueError("Unsupported terminal delivery environment")
    # The installed package must be the selected frozen release, never an editable
    # repository source or a different ambient interpreter/module resolution.
    module = Path(__file__).resolve()
    if (
        not sys.flags.isolated
        or not module.is_relative_to(selection.release)
        or module.relative_to(selection.release).as_posix()
        not in dict(selection.sources)
        or Path(sys.executable) != selection.python
    ):
        raise ValueError("Selected installed interpreter/package required")
    _verify_executable(selection.executable, selection.runtime)
    day = datetime.now(UTC)
    run = stage_run(
        selection,
        day=day,
        activation=activation_path,
        activation_revision=activation_revision,
        registry_capture=registry_capture,
    )
    pins = startup_revisions(
        selection,
        run,
        day=day,
        activation=activation_path,
        activation_revision=activation_revision,
        registry_capture=registry_capture,
    )
    verifiers = verifier_revisions(selection, run)
    password = secrets.token_hex(32)
    environment = child_environment(selection, run, inherited, password)
    with ExitStack() as stack:
        lock_path = selection.state / "launcher.lock"
        lock = stack.enter_context(
            os.fdopen(
                os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+b"
            )
        )
        info = os.fstat(lock.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise ValueError("Private exclusive launcher ownership required")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        output = run / "native-output.log"
        native_stream = stack.enter_context(output.open("xb"))
        output.chmod(0o600)
        server = subprocess.Popen(
            [
                str(selection.executable),
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                "0",
            ],
            cwd=actual_location,
            env={**environment, **({"WORK_MEMORY_JIRA_LOOKUP": "1"} if jira else {})},
            stdin=subprocess.DEVNULL,
            stdout=native_stream,
            stderr=native_stream,
            start_new_session=True,
        )
        stack.callback(_stop, server, group=True)
        url = _native_url(output, server, Deadline.after(25))
        native_client = LoopbackClient(url, password)
        info = native_client.request("/api/info", deadline=Deadline.after(3))
        if (
            not isinstance(info.data, dict)
            or info.data.get("version") != selection.runtime.version
        ):
            raise ValueError("Selected native release unavailable")
        credentials = native_client.request(
            "/api/credential", deadline=Deadline.after(3)
        )
        if credentials.status != 200 or credentials.data != {"data": []}:
            raise ValueError("Saved provider accounts are outside the selected profile")
        configuration = run / "opencode.json"
        plugins = tuple(
            (
                run / folder / name,
                pins[run / folder / name],
            )
            for folder in (
                ("recall",)
                if selection.project_registry and registry_capture is None
                else ("background", "recall")
            )
            for name in ("index.js", "package.json")
        )
        access = NativeAccess(
            url,
            native_client.authorization,
            selection_path,
            selection.revision,
            (marker,)
            if marker is not None
            else registry_capture.project.roots
            if registry_capture
            else (selection.project,),
            runtime_version=selection.runtime.version,
            actor_id=selection.actor_id,
            compaction_config=configuration,
            compaction_config_revision=pins[configuration],
            compaction_plugin_revisions=plugins,
        )
        profile = NativeRuntimeProfile.attest(
            access,
            executable=selection.executable,
            server_pid=server.pid,
            verifier_revisions=verifiers,
            deadline=Deadline.after(15),
        )
        stack.callback(profile.close)
        access = replace(access, runtime_profile=profile)
        data = profile.artifact.client_bootstrap(
            profile.executable, profile.family_revision
        )
        bootstrap_path = run / "client/client-runtime-bootstrap.json"
        bootstrap: JSONValue = {"data": data, "sha256": json_revision(data)}
        write_private(bootstrap_path, bootstrap)
        pins[bootstrap_path] = json_revision(bootstrap)
        ready_read, ready_write = os.pipe()
        gate_read, gate_write = os.pipe()
        for fd in (ready_read, ready_write, gate_read, gate_write):
            stack.callback(os.close, fd)
        client_environment = {
            **environment,
            "WORK_MEMORY_READY_FD": str(ready_write),
            "WORK_MEMORY_GATE_FD": str(gate_read),
        }
        errors = run / "client-output.log"
        error_stream = stack.enter_context(errors.open("xb"))
        errors.chmod(0o600)
        client = subprocess.Popen(
            [str(selection.executable), "--server", url],
            cwd=actual_location,
            env=client_environment,
            stdin=terminal_in,
            stdout=terminal_out,
            stderr=error_stream,
            pass_fds=(ready_write, gate_read),
        )
        stack.callback(_stop, client)
        wait_gate(ready_read, client, Deadline.after(25))
        policy_sources = (
            run / "client/entry.mjs",
            run / "client/tui.tsx",
            run / "client/package.json",
            run / "client/client-runtime-bootstrap.json",
            run / "cli.json",
        )
        policy_path = run / "client/policy.json"
        client_policy: JSONValue = {
            "version": 1,
            "purpose": "native-digest-delivery",
            "pid": client.pid,
            "command_revision": sha256(
                (Path("/proc") / str(client.pid) / "cmdline").read_bytes()
            ).hexdigest(),
            "sources": [{"path": str(p), "revision": pins[p]} for p in policy_sources],
        }
        for path in policy_sources:
            if sha256(private_bytes(path)).hexdigest() != pins[path]:
                raise ValueError("Approved client source changed")
        write_private(policy_path, client_policy)
        memory = (
            registry_capture.project.memory
            if registry_capture
            else selection.project_memory
        )
        scope = memory.note_scope if memory else None
        read = ReadAccess(
            selection.vault,
            "verified-work",
            PROFILE,
            memory.routers if memory else _recall_routers(selection),
            lexical_roots=scope or (*selection.destinations, "dev/daily"),
            note_scope=scope,
            allow_vault_search=selection.allow_vault_search,
        )

        def select_read(origin: NativeOrigin) -> ReadAccess:
            """Recheck exact live approved origin/route; mismatched selection denies."""
            if registry:
                return registry.capture_read(origin)
            current = load_selection(selection_path)
            approved_activation(activation_path, current)
            if (
                current != selection
                or Path(origin.location).resolve(strict=True) != Path(origin.location)
                or not Path(origin.location).is_relative_to(selection.project)
                or origin.actor_id != selection.actor_id
            ):
                raise CaptureDenied("Current pilot read selection required")
            if current.shared_catalog is None:
                return read
            return replace(
                read,
                shared_notes=load_shared_catalog(current.shared_catalog, current.vault),
            )

        purpose = run / "capture-purpose.json"
        grant_day = day.astimezone(ZoneInfo("Europe/Warsaw")).date()

        def application_check() -> None:
            """Recheck independent activation before each serialized file commit."""
            if mode != "capture":
                raise CaptureDenied("Recall activation cannot apply capture")
            if not registry_capture and (
                sha256(private_bytes(activation_path)).hexdigest()
                != activation_revision
            ):
                raise CaptureDenied("Current independent capture activation required")
            if (
                datetime.now(UTC).astimezone(ZoneInfo("Europe/Warsaw")).date()
                != grant_day
            ):
                raise CaptureDenied("Local day changed; deliberate refresh required")

        owner = stack.enter_context(
            CaptureService(
                CaptureAuthority(
                    selection.vault,
                    daily_directory="dev/daily",
                    publication_destinations=(
                        memory.project_state if memory else selection.destinations[0],
                    )
                    if mode == "capture"
                    else (),
                ),
                read,
                access,
                state_directory=selection.state,
                control_directory=run / "control",
                select_read=select_read,
                timezone=ZoneInfo("Europe/Warsaw"),
                surface="pilot-full-tui",
                automatic_policy=AutomaticCapturePolicy(purpose, pins[purpose])
                if mode == "capture"
                else None,
                client_policy=ClientDeliveryPolicy(
                    policy_path,
                    json_revision(client_policy),
                    run / "client",
                    runtime_profile=profile,
                ),
                application_check=application_check,
                registry=registry,
                jira_lookup=jira,
            )
        )
        stack.callback(_pause_before_shutdown, owner)
        # A saved receipt alone never resumes capture or authorizes old jobs.
        if sha256(private_bytes(activation_path)).hexdigest() != activation_revision:
            raise CaptureDenied("Activation changed before client release")
        if registry and registry_capture:
            registry.require_capture()
        if registry:
            owner.control(owner.control_capability, "pause-all")
        if resume_capture:
            with owner.authority._lock:
                if owner.jobs._controller["allowed"] is not True:
                    raise CaptureDenied("Current application policy denies capture")
                application_check()
                owner.control(owner.control_capability, "confirm-policy")
                owner.control(owner.control_capability, "resume-all")
        if registry_capture:
            owner.jobs._atomic(
                selection.state / "recovery-owner.json",
                {
                    "version": 1,
                    "run": run.name,
                    "selection_revision": selection.revision,
                    "activation_revision": activation_revision,
                },
            )
        os.write(gate_write, b"G")
        yield owner, client, run


def _control_transport(
    descriptor: Path,
) -> tuple[
    Callable[[str, dict[str, JSONValue], JSONValue], dict[str, JSONValue]],
    dict[str, JSONValue],
]:
    """Read protected loopback credentials; return a bounded request and token map."""
    wrapper = decode_json(private_bytes(descriptor, limit=16384).decode())
    data = wrapper.get("data") if isinstance(wrapper, dict) else None
    if (
        not isinstance(wrapper, dict)
        or set(wrapper) != {"data", "sha256"}
        or not isinstance(data, dict)
        or set(data)
        != {"version", "endpoint", "host_token", "control_token", "proposal_token"}
        or data["version"] != 1
        or type(data["version"]) is not int
        or wrapper["sha256"]
        != sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    ):
        raise ValueError("Current protected service descriptor required")
    endpoint = urlsplit(str(data["endpoint"]))
    if (
        endpoint.scheme != "http"
        or endpoint.hostname != "127.0.0.1"
        or not endpoint.port
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
        or endpoint.path not in ("", "/")
    ):
        raise ValueError("Protected loopback control required")

    def request(
        path: str, fields: dict[str, JSONValue], token: JSONValue
    ) -> dict[str, JSONValue]:
        """Return authenticated JSON for path/fields/token or raise denial/I/O."""
        if (
            not isinstance(token, str)
            or len(token) < 32
            or "\n" in token
            or "\r" in token
        ):
            raise ValueError("Protected control credential required")
        client = http.client.HTTPConnection("127.0.0.1", endpoint.port, timeout=3)
        try:
            client.request(
                "POST",
                path,
                json.dumps(fields).encode(),
                {
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            raw = response.read(131073)
            if response.status != 200 or len(raw) > 131072:
                raise ValueError("Human control unavailable; no effective ACK")
            result = decode_json(raw.decode())
            if not isinstance(result, dict):
                raise ValueError("Closed control response required")
            return result
        finally:
            client.close()

    return request, data


def human_control(
    descriptor: Path, command: str, *, session_id: str | None = None
) -> dict[str, JSONValue]:
    """Issue human control through descriptor; return safe effective/status result.

    descriptor is independently selected private ingress, never worker input.
    command permits on/off, pause/resume, policy confirmation and status.
    session_id selects an actual native birth for on/off/status. Refusal,
    malformed response, I/O and timeout raise without ACK.
    """
    if command not in (
        "on",
        "off",
        "pause-all",
        "resume-all",
        "confirm-policy",
        "status",
    ) or (command in ("on", "off", "status")) != (session_id is not None):
        raise ValueError("Explicit bounded human control required")
    request, data = _control_transport(descriptor)
    context: JSONValue = None
    if session_id is not None:
        if (
            not session_id
            or len(session_id) > 256
            or any(c in session_id for c in "\r\n\0")
        ):
            raise ValueError("Bounded native session selector required")
        observed = request(
            "/host",
            {"command": "observe", "session_id": session_id},
            data["host_token"],
        )
        if observed.get("status") != "read-verified" or not isinstance(
            observed.get("context"), str
        ):
            raise ValueError("Actual current read context required")
        context = observed["context"]
    if command == "status":
        result = request(
            "/host", {"command": "status", "context": context}, data["host_token"]
        )
        if (
            type(result.get("capture")) is not bool
            or type(result.get("paused")) is not bool
        ):
            raise ValueError("Current authenticated state required")
        answer: dict[str, JSONValue] = {
            "capture": result["capture"],
            "paused": result["paused"],
        }
        if "coverage" in result:
            coverage = result["coverage"]
            if (
                not isinstance(coverage, dict)
                or set(coverage) != {"omitted", "pending", "read_limited"}
                or any(
                    type(value) is not int or value < 0
                    for value in (coverage["omitted"], coverage["pending"])
                )
                or type(coverage["read_limited"]) is not bool
            ):
                raise ValueError("Invalid capture coverage status")
            answer["coverage"] = coverage
        return answer
    result = request(
        "/control", {"command": command, "context": context}, data["control_token"]
    )
    if result != {"status": "effective"}:
        raise ValueError("No effective human control acknowledgement")
    return result


def _active_recovery_descriptor(selection: PilotSelection, revision: str) -> Path:
    """Locate the matching locked owner; stale/private or missing state denies.

    selection and revision have already been checked against the current
    approval. This finds a protected descriptor; the owner still authorizes
    every request independently.
    """
    fd = os.open(
        selection.state / "launcher.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise ValueError("Private launcher lock required")
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise ValueError("No active recovery owner")
        value = decode_json(
            private_bytes(selection.state / "recovery-owner.json", limit=4096).decode()
        )
    if not isinstance(value, dict) or set(value) != {"data", "sha256"}:
        raise ValueError("Invalid recovery owner record")
    data = value["data"]
    if (
        not isinstance(data, dict)
        or set(data) != {"version", "run", "selection_revision", "activation_revision"}
        or type(data["version"]) is not int
        or data["version"] != 1
        or data["selection_revision"] != selection.revision
        or data["activation_revision"] != revision
        or not isinstance(data["run"], str)
        or not re.fullmatch(r"[a-f0-9]{8}", data["run"])
        or value["sha256"] != json_revision(data)
    ):
        raise ValueError("Recovery owner does not match current approval")
    return selection.runs / data["run"] / "control/service-ingress.json"


def _registry_control_descriptor(
    selection: PilotSelection, activation: Path, revision: str, explicit: Path | None
) -> Path:
    """Select protected ingress for this approval, or raise on a stale binding."""
    descriptor = explicit or _active_recovery_descriptor(selection, revision)
    run = descriptor.parent.parent
    if (
        run.parent != selection.runs
        or descriptor != run / "control/service-ingress.json"
    ):
        raise ValueError("Explicit current recovery descriptor required")
    recall = decode_json(private_bytes(run / "recall.json").decode())
    if not isinstance(recall, dict) or recall.get("activation") != {
        "path": str(activation),
        "revision": revision,
    }:
        raise ValueError("Descriptor does not match the current activation")
    return descriptor


def human_capture_recovery(
    descriptor: Path, location: Path, *, job_id: str | None = None
) -> dict[str, JSONValue]:
    """List pending jobs or explicitly retry one through the protected owner.

    location is an independently selected checkout. job_id selects one accepted
    record when supplied. Denials, unavailable owners and transport errors raise.
    """
    request, data = _control_transport(descriptor)
    fields: dict[str, JSONValue] = {
        "command": "pending-captures" if job_id is None else "retry-capture",
        "location": str(location),
    }
    if job_id is not None:
        fields["job_id"] = job_id
    return request("/control", fields, data["control_token"])


def human_capture_health(descriptor: Path, location: Path) -> dict[str, JSONValue]:
    """Read health for the operator's checkout; denial and I/O errors propagate."""
    request, data = _control_transport(descriptor)
    return request(
        "/control",
        {"command": "capture-health", "location": str(location)},
        data["control_token"],
    )


def _topic_command(descriptor: Path, fields: dict[str, JSONValue]) -> int:
    """Run one protected topic command; return 0 on preview/apply/no-op, 2 on veto."""
    request, data = _control_transport(descriptor)
    result = request("/control", fields, data["control_token"])
    diff = result.pop("diff", None)
    print(json.dumps(result, ensure_ascii=True))
    if isinstance(diff, str):
        # A diff can include pre-existing Markdown. Do not execute terminal escapes.
        sys.stdout.write(
            "".join(
                char if char.isprintable() or char in "\n\t" else ascii(char)[1:-1]
                for char in diff
            )
        )
    return (
        0 if result.get("status") in ("preview", "applied", "already-retained") else 2
    )


def main() -> int:
    """Run explicitly selected pilot, returning exit code; private errors stay redacted.

    Arguments select protected host documents, not model tool input. Signals and
    local-day changes pause capture before exit. No automatic retries or activation.
    Expected setup/control errors return 2 with a fixed diagnostic; cleanup I/O can
    also fail closed. CLI creates no installation or approval receipt.
    """
    parser = argparse.ArgumentParser(
        description="Protected work-memory pilot owner",
        epilog=(
            "For topic review, keep the pilot running and use Copy session ID in "
            "the TUI. Preview reads one excerpt from a completed checkpoint; "
            "approval uses the token and target printed by that preview."
        ),
    )
    parser.add_argument("selection", type=Path)
    parser.add_argument("activation", type=Path, nargs="?")
    parser.add_argument(
        "--work",
        action="store_true",
        help="explicitly mark a launch in the approved standalone work root",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true")
    action.add_argument(
        "--capture-health",
        action="store_true",
        help="show the running capture owner's policy, pause, and storage usage",
    )
    action.add_argument(
        "--capture",
        action="store_true",
        help="resume approved registry capture for this Full TUI launch",
    )
    action.add_argument(
        "--jira-lookup",
        type=Path,
        metavar="APPROVAL",
        help="launch recall with independently approved read-only Jira issue lookup",
    )
    action.add_argument(
        "--control",
        choices=("on", "off", "pause-all", "resume-all", "confirm-policy", "status"),
        help="use the active owner from a capture checkout, or pass --descriptor",
    )
    action.add_argument(
        "--pending-captures",
        action="store_true",
        help="list accepted jobs with unapplied changes in the current checkout",
    )
    action.add_argument(
        "--retry-capture",
        metavar="JOB_ID",
        help="retry one accepted job in the current checkout under current approval",
    )
    parser.add_argument("--descriptor", type=Path)
    parser.add_argument("--session")
    action.add_argument(
        "--preview-topic",
        metavar="TITLE",
        help="preview one saved finding; reads the exact excerpt from stdin",
    )
    action.add_argument(
        "--approve-topic",
        metavar="TOKEN",
        help="apply a preview with an explicit one-note grant",
    )
    parser.add_argument(
        "--topic-scope",
        metavar="SCOPE",
        help="environment and version that the finding applies to",
    )
    parser.add_argument(
        "--topic-limitations", metavar="TEXT", help="limits or caveats for this finding"
    )
    parser.add_argument(
        "--topic-target",
        metavar="PATH",
        help="exact vault-relative target printed by preview",
    )
    args = parser.parse_args()
    if args.work and (
        args.check
        or args.capture_health
        or args.control
        or args.pending_captures
        or args.retry_capture is not None
        or args.preview_topic is not None
        or args.approve_topic is not None
    ):
        parser.error("--work applies only to launcher startup")
    stop = Event()
    handlers: dict[
        signal.Signals, int | Callable[[int, FrameType | None], object] | None
    ] = {}
    try:
        if args.preview_topic is not None or args.approve_topic is not None:
            if not args.activation or not args.descriptor or args.check or args.control:
                raise ValueError("Topic commands require an explicit live descriptor")
            selection = load_selection(args.selection)
            mode = approved_activation(args.activation, selection)
            if args.preview_topic is not None:
                if (
                    not args.session
                    or not args.topic_scope
                    or args.topic_target is not None
                ):
                    parser.error("--preview-topic needs --session and --topic-scope")
                if sys.stdin.isatty():
                    print(
                        "Paste one exact line or excerpt from the saved turn:",
                        file=sys.stderr,
                    )
                quote = sys.stdin.readline(1026).removesuffix("\n")
                if len(quote.encode()) > 1024:
                    raise ValueError("Excerpt exceeds 1024 bytes")
                return _topic_command(
                    args.descriptor,
                    {
                        "command": "preview-topic",
                        "session_id": args.session,
                        "topic": args.preview_topic,
                        "quote": quote,
                        "scope": args.topic_scope,
                        "limitations": args.topic_limitations
                        or "Only applies to the stated scope.",
                    },
                )
            if (
                mode != "capture"
                or not args.topic_target
                or any(
                    value is not None
                    for value in (
                        args.session,
                        args.topic_scope,
                        args.topic_limitations,
                    )
                )
            ):
                parser.error(
                    "--approve-topic needs capture activation and --topic-target"
                )
            return _topic_command(
                args.descriptor,
                {
                    "command": "approve-topic",
                    "approval": args.approve_topic,
                    "target": args.topic_target,
                },
            )
        if any(
            value is not None
            for value in (args.topic_scope, args.topic_limitations, args.topic_target)
        ):
            parser.error("Topic options require --preview-topic or --approve-topic")
        if args.check:
            if args.control or args.descriptor is not None or args.session is not None:
                raise ValueError("Readiness cannot accept control selectors")
            selection = load_selection(args.selection)
            _verify_executable(selection.executable, selection.runtime)
            inherited = dict(os.environ)
            selection.credential(inherited)
            selection.https_proxy(inherited)
            print(
                json.dumps(
                    {
                        "runtime": selection.runtime.version,
                        "memoryEnabled": False,
                        "activation": "not-checked",
                        "provider": "not-contacted",
                    }
                )
            )
            return 0
        if args.activation is None:
            raise ValueError("Separate activation receipt required")
        if (
            args.capture_health
            or args.pending_captures
            or args.retry_capture is not None
        ):
            if args.session is not None:
                raise ValueError("Recovery selects a checkout, not a chat")
            location = Path.cwd()
            selection = load_selection(args.selection, location=location)
            mode, revision, grant = _approval(args.activation, selection)
            if mode != "capture" or grant is None:
                raise ValueError("Explicit current registry recovery required")
            descriptor = _registry_control_descriptor(
                selection, args.activation, revision, args.descriptor
            )
            result = (
                human_capture_health(descriptor, location)
                if args.capture_health
                else human_capture_recovery(
                    descriptor, location, job_id=args.retry_capture
                )
            )
            print(json.dumps(result, ensure_ascii=True))
            return (
                0
                if result.get("status")
                in ("health", "listed", "applied", "already-applied")
                else 2
            )
        if args.control:
            descriptor = args.descriptor
            location = Path.cwd() if descriptor is None else None
            selection = load_selection(args.selection, location=location)
            mode, revision, grant = _approval(args.activation, selection)
            if descriptor is None:
                if mode != "capture" or grant is None or location is None:
                    raise ValueError("Explicit current descriptor required")
                grant.require_scope(
                    location=str(location),
                    destinations=grant.destinations[:1],
                    mode="work-plan",
                    day=datetime.now(ZoneInfo("Europe/Warsaw")).date(),
                )
                descriptor = _registry_control_descriptor(
                    selection, args.activation, revision, None
                )
            print(
                json.dumps(
                    human_control(descriptor, args.control, session_id=args.session)
                )
            )
            return 0
        if args.descriptor is not None or args.session is not None:
            raise ValueError("Control selectors cannot select startup state")
        for sig in (signal.SIGINT, signal.SIGTERM):
            handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, lambda _sig, _frame: stop.set())
        with start_pilot(
            args.selection,
            args.activation,
            inherited=dict(os.environ),
            resume_capture=args.capture,
            jira_approval=args.jira_lookup,
            work_marker=args.work,
        ) as (owner, client, run):
            started_day = datetime.now(UTC).astimezone(ZoneInfo("Europe/Warsaw")).date()
            while client.poll() is None and not stop.wait(0.1):
                if (
                    datetime.now(UTC).astimezone(ZoneInfo("Europe/Warsaw")).date()
                    != started_day
                ):
                    owner.control(owner.control_capability, "pause-all")
                    print(
                        "Memory capture paused at local-day boundary; "
                        "deliberate refresh required.",
                        file=sys.stderr,
                    )
                    # Keep recall/client and routing, but never silently rotate grants.
                    started_day = (
                        datetime.now(UTC).astimezone(ZoneInfo("Europe/Warsaw")).date()
                    )
        return 0
    except (OSError, ValueError, TimeoutError, http.client.HTTPException):
        print(
            "Work memory unavailable; check approved setup. Durable state retained.",
            file=sys.stderr,
        )
        return 2
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
