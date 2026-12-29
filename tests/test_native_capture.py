"""Native observation on reviewed OpenCode, with genuine obsolete controls."""

import errno
import http.client
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Generator, Iterator, Mapping
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Lock, Thread, get_ident
from typing import Literal, cast

import pytest

from work_memory_runtime import capture_service, deployment_config, native_capture
from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    RootScope,
)
from work_memory_runtime.host_proofs import TrustedToolRule
from work_memory_runtime.memory import DailyChange, DailyOutcome, Evidence
from work_memory_runtime.memory.checkpoints import open_checkpoints
from work_memory_runtime.memory.jobs import open_jobs
from work_memory_runtime.native_capture import (
    EMPTY_ANALYSIS_PAYLOAD,
    NativeAccess,
    NativeCapture,
    NativeOrigin,
    NativeProofCollection,
    NativeRoot,
    NativeRootObservation,
    NativeRuntimeProfile,
    NativeSpan,
    NativeWorker,
    ProofKind,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    ProviderReply,
    ProviderRequest,
)
from work_memory_runtime.worker_runtime import (
    WorkerRuntime,
    object_list,
    object_value,
    one_tool,
    start_runtime,
    text_field,
)

CANDIDATE = deployment_config.runtime_artifact(deployment_config.STOCK_RUNTIME_VERSION)
CANDIDATE_BINARY = Path(
    os.environ.get(
        "WORK_MEMORY_STOCK_OPENCODE", str(Path.home() / ".opencode/bin/opencode")
    )
)
LEGACY_BINARY = Path("/tmp/opencode/vault-spec-1/227-pilot/official/opencode")


def candidate_access(
    runtime: WorkerRuntime,
    access: NativeAccess,
    *,
    runtime_version: str = CANDIDATE.version,
    part_rows: bool = False,
) -> NativeAccess:
    """Attest official candidate using actual owned serve process and protected config.

    runtime/access supply the real fixture and operator selection. Return selected
    access with a caller-owned cold profile. Register its public close in a
    finally/context cleanup immediately, including failed observer/service entry.
    Successful NativeCapture also closes that profile on lifecycle exit.
    Timeout/native/filesystem errors propagate; failed cold issuance closes its FD.
    No version getter, root metadata or test-supplied grant substitutes for identity.
    part_rows selects legacy assistant storage; stock 2.4 uses content parts.
    """
    config_path = runtime.directory / "config/opencode.json"
    config = json.loads(config_path.read_text())
    legacy = runtime_version == deployment_config.RUNTIME_VERSION
    binary = LEGACY_BINARY if legacy else CANDIDATE_BINARY
    if legacy:
        config["experimental"] = {
            "background_compaction": False,
            "part_rows": part_rows,
        }
    else:
        config.setdefault("compaction", {}).setdefault("auto", True)
        config["compaction"]["background"] = False
    config["warming"] = False
    provider = config["providers"]["synthetic"]
    provider["settings"].update(
        {"compaction": {"type": "summary"}, "cache": {"warming": False}}
    )
    provider["models"]["synthetic"]["settings"] = {
        "compaction": {"type": "summary"},
        "cache": {"warming": False},
    }
    config_path.write_text(json.dumps(config))
    runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
    index = runtime.project / "gate-plugin/index.js"
    manifest = index.parent / "package.json"
    index.chmod(0o600)
    manifest.chmod(0o600)
    selected = replace(
        access,
        runtime_version=runtime_version,
        compaction_config=config_path,
        compaction_config_revision=sha256(config_path.read_bytes()).hexdigest(),
        compaction_plugin_revisions=tuple(
            (path, sha256(path.read_bytes()).hexdigest()) for path in (index, manifest)
        ),
    )
    deadline = Deadline.after(15)
    pids: list[int] = []
    with os.scandir("/proc") as entries:
        for count, entry in enumerate(entries):
            deadline.remaining()
            assert count < 8192
            if not entry.name.isdecimal():
                continue
            proc = Path(entry.path)
            try:
                if (
                    proc.stat().st_uid == os.getuid()
                    and (proc / "exe").readlink() == binary
                    and (proc / "cwd").readlink() == runtime.project
                ):
                    pids.append(int(entry.name))
            except (FileNotFoundError, PermissionError):
                continue
    assert len(pids) == 1
    sources = (
        ("release-profile", Path(str(deployment_config.__file__)).resolve()),
        ("native-observer", Path(str(native_capture.__file__)).resolve()),
        ("capture-service", Path(str(capture_service.__file__)).resolve()),
        (
            "ui-verifier",
            Path(__file__).parent.parent / "background/capture-client/tui.tsx",
        ),
    )
    profile = NativeRuntimeProfile.attest(
        selected,
        executable=binary,
        server_pid=pids[0],
        verifier_revisions=tuple(
            (role, path, sha256(path.read_bytes()).hexdigest())
            for role, path in sources
        ),
        deadline=Deadline.after(15),
    )
    try:
        return replace(selected, runtime_profile=profile)
    except BaseException:
        profile.close()
        raise


def test_genuine_obsolete225_cannot_admit_root_or_invoke_authorizer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject a genuine obsolete service despite its valid old private routing profile.

    monkeypatch selects the preserved isolated225negative-control binary. Returns
    nothing; native/transport/I/O errors propagate. No capture or note authority.
    """
    obsolete = Path(
        "/tmp/opencode/vault-spec-1/pinned-runtime-2.2.5/opencode-recovered"
    )
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(obsolete))
    with start_runtime() as runtime:
        info = object_value(runtime.api("/api/info", deadline=Deadline.after(5)))
        assert info["version"] == "2.2.5"
        work = runtime.directory / "valid-obsolete-profile.json"
        work.write_text('{"synthetic":"valid-old-operator-profile"}')
        work.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            work,
            sha256(work.read_bytes()).hexdigest(),
            (runtime.project,),
            runtime_version="2.2.5",
            actor_id="synthetic-obsolete",
        )
        calls: list[NativeOrigin] = []

        def authorize(origin: NativeOrigin) -> RootScope:
            """Record forbidden authorization; return the negative-control scope."""
            calls.append(origin)
            return RootScope("obsolete-must-not-be-admitted")

        with pytest.raises(CaptureDenied, match="native access|profile|version"):
            with NativeCapture(access, authorize=authorize) as observer:
                root = text_field(runtime.create_root("plan"), "id")
                observer.register_root(root, Deadline.after(5))
        assert calls == []
        assert runtime.provider.receipts == []


@pytest.fixture
def native(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[WorkerRuntime, NativeCapture], None, None]:
    """Yield synthetic native host; startup/transport/cleanup errors propagate."""
    plugin = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    if getattr(request, "param", None) == "listener-control":
        controlled = tmp_path / "listener-control.mjs"
        controlled.write_text(
            plugin.read_text().replace(
                "async setup(ctx) {",
                """async setup(ctx) {
    const fs = await import('node:fs');
    const cp = await import('node:child_process');
    const net = await import('node:net');
    const base = ctx.options.directory;
    fs.writeFileSync(base+'/listener-controller-ready',String(process.pid));
    let handled = false, child, replacement;
    setInterval(() => {
      if(child && fs.existsSync(base+'/listener-release')){
        child.stdin.end('x');child=undefined;
      }
      if(handled || !fs.existsSync(base+'/listener-request.json'))return;
      handled=true;
      const request=JSON.parse(fs.readFileSync(base+'/listener-request.json','utf8'));
      if(request.operation==='share'){
        child=cp.spawn(request.python,['-c','import sys;sys.stdin.buffer.read(1)'],
          {stdio:['pipe','ignore','ignore',request.fd]});
        fs.writeFileSync(base+'/listener-result.json',JSON.stringify({pid:child.pid}));
      }else{
        fs.closeSync(request.fd);
        replacement=net.createServer(socket=>socket.destroy());
        replacement.listen({host:'127.0.0.1',port:request.port},()=>{
          fs.writeFileSync(base+'/listener-result.json',JSON.stringify({pid:process.pid}));
        });
      }
    },20);
""",
            )
        )
        plugin = controlled
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(CANDIDATE_BINARY))
    with (
        start_runtime(
            plugin_source=plugin,
            plugin_options={"operation": "memory_propose", "originRegistry": True},
        ) as runtime,
        ExitStack() as profiles,
    ):
        profile = runtime.directory / "trusted-profile.json"
        profile.write_text('{"synthetic": "operator-selected-loopback"}')
        profile.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.directory,)
            if getattr(request, "param", None) == "wide-roots"
            else (runtime.project,),
            actor_id="synthetic-agent",
        )
        access = candidate_access(runtime, access)
        assert access.runtime_profile is not None
        profiles.callback(access.runtime_profile.close)

        # Synthetic owner-selected scope, not an administrative model assertion.
        def authorize(origin: NativeOrigin) -> RootScope:
            """Supply isolated human grant; return scope, never inspect a vault."""
            assert origin.root_id.startswith("ses_")
            assert origin.location == str(runtime.project)
            return RootScope("synthetic-owner-scope")

        with NativeCapture(access, authorize=authorize) as observer:
            yield runtime, observer


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
@pytest.mark.parametrize("stage", ["completed", "verified"])
def test_actual_trusted_root_handler_issues_only_exact_completed_action(
    native: tuple[WorkerRuntime, NativeCapture],
    stage: str,
) -> None:
    runtime, observer = native
    handler = runtime.directory / "operator-check"
    handler.write_text(
        "#!/bin/sh\ntest -x \"$0\" || exit 7\nprintf 'Synthetic scoped check passed.'"
    )
    handler.chmod(0o700)
    rule = TrustedToolRule(
        handler,
        sha256(handler.read_bytes()).hexdigest(),
        "Synthetic scoped check passed.",
        "Synthetic scoped check passed.",
        "fixture",
        "1",
        cast(Literal["completed", "verified"], stage),
    )
    observer.access = replace(observer.access, tool_proof_rules=(rule,))
    root_id = text_field(
        runtime.create_root(
            "build", [{"action": "*", "resource": "*", "effect": "allow"}]
        ),
        "id",
    )
    root = observer.register_root(root_id, Deadline.after(15))
    runtime.scripts["trusted-result"] = one_tool("shell", {"command": rule.command})
    runtime.api(
        f"/api/session/{root_id}/prompt",
        {"text": "trusted-result"},
        deadline=Deadline.after(15),
    )
    wait_idle(runtime, root_id)
    delta = observer.observe_delta(root, Deadline.after(15))
    assert delta is not None
    collection = observer.collect_host_evidence(root, delta, Deadline.after(15))
    operation = DailyChange(
        DailyOutcome(
            "scoped-check",
            rule.statement,
            cast(Literal["completed", "verified"], stage),
            (Evidence(rule.output_template),),
            "fixture / 1",
            source_role="root-action",
        )
    )
    admitted = observer.issue_host_receipts(
        root, collection, (operation,), Deadline.after(15)
    )
    assert len(admitted.claims) == 1 and admitted.claims[0].summary == rule.statement
    assert admitted.decisions[0].status == "issued"
    broader = replace(
        operation, outcome=replace(operation.outcome, summary="All tests pass.")
    )
    unsupported = observer.issue_host_receipts(
        root, collection, (broader,), Deadline.after(15)
    )
    assert unsupported.claims == () and unsupported.decisions[0].status == "unsupported"
    with pytest.raises(CaptureDenied, match="collection"):
        observer.issue_host_receipts(
            root,
            NativeProofCollection("worker-claimed-proof"),
            (operation,),
            Deadline.after(15),
        )
    with pytest.raises(CaptureDenied, match="issued"):
        observer.collect_host_evidence(
            root, replace(delta, identity="worker-claimed-delta"), Deadline.after(15)
        )
    other = observer.register_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    with pytest.raises(CaptureDenied, match="collection"):
        observer.issue_host_receipts(
            other, collection, (operation,), Deadline.after(15)
        )
    runtime.api(
        f"/api/session/{root_id}/agent",
        {"agent": "writer"},
        deadline=Deadline.after(15),
    )
    with pytest.raises(CaptureDenied):
        observer.issue_host_receipts(root, collection, (operation,), Deadline.after(15))


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_worker_is_restricted_before_prompt_and_stays_at_project(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Observe the real child session before any provider request is made."""
    runtime, observer = native
    root = runtime.create_root("plan")
    handle = observer.register_root(text_field(root, "id"), Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    child = object_value(
        runtime.api(f"/api/session/{source.session_id}", deadline=Deadline.after(15))
    )
    assert child["parentID"] == root["id"]
    assert child["location"] == {"directory": str(runtime.project)}
    assert child["permissions"] == [
        {"action": "*", "resource": "*", "effect": "deny"},
        {"action": "memory_propose", "resource": "*", "effect": "allow"},
    ]
    assert runtime.provider.receipts == []


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "copied-profile",
        "mixed225",
        "config-drift",
        "source-drift",
        "resolution-drift",
        "socket-selection",
        "process-exit",
        "expired",
    ],
)
def test_candidate_profile_refuses_unattested_mixed_or_stale_native_selection(
    native: tuple[WorkerRuntime, NativeCapture],
    mutation: str,
) -> None:
    """Actual candidate fixture never authenticates unissued or drifted selection.

    native supplies cold-attested real process/configuration. mutation selects one
    host-side negative. Denial/expiry are expected; unrelated I/O errors propagate.
    """
    runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    selected = access
    deadline = Deadline.after(3)
    if mutation == "missing":
        selected = replace(access, runtime_profile=None)
    elif mutation == "copied-profile":
        selected = replace(access, runtime_profile=replace(profile))
    elif mutation == "mixed225":
        selected = replace(access, runtime_version="2.2.5")
    elif mutation == "config-drift":
        profile.configuration.write_bytes(profile.configuration.read_bytes() + b"\n ")
    elif mutation == "source-drift":
        source = runtime.project / "gate-plugin/index.js"
        source.write_bytes(source.read_bytes() + b"\n ")
    elif mutation == "resolution-drift":
        (runtime.project / "gate-plugin/server.js").write_text("export default {}")
    elif mutation == "socket-selection":
        selected = replace(access, url="http://127.0.0.1:1")
    elif mutation == "process-exit":
        os.kill(profile.server_pid, signal.SIGTERM)
        while Path(f"/proc/{profile.server_pid}/exe").exists():
            time.sleep(min(0.01, deadline.remaining()))
    else:
        deadline = Deadline(time.monotonic() - 1)
    with pytest.raises((CaptureDenied, TimeoutError, FileNotFoundError)):
        selected.validate(deadline)


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_candidate_family_fingerprint_excludes_dynamic_host_binding(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Separate cold issuance against same stable files yields identical family SHA."""
    _runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    independent = NativeRuntimeProfile.attest(
        replace(access, runtime_profile=None, actor_id="other-fixture-actor"),
        executable=profile.executable,
        server_pid=profile.server_pid,
        verifier_revisions=tuple(reversed(profile.verifier_revisions)),
        deadline=Deadline.after(15),
    )
    try:
        assert independent is not profile
        assert independent.family_revision == profile.family_revision
    finally:
        independent.close()
    plugin = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=plugin,
        plugin_options={"operation": "memory_propose", "originRegistry": True},
    ) as second:
        work = second.directory / "profile.json"
        work.write_text('{"synthetic":"independently-selected"}')
        work.chmod(0o600)
        other = candidate_access(
            second,
            NativeAccess(
                f"http://127.0.0.1:{second.client.port}",
                second.client.authorization,
                work,
                sha256(work.read_bytes()).hexdigest(),
                (second.project,),
                actor_id="different-actor",
            ),
        )
        assert other.runtime_profile is not None
        try:
            assert other.runtime_profile.server_pid != profile.server_pid
            assert other.url != access.url
            assert other.runtime_profile.family_revision == profile.family_revision
        finally:
            other.runtime_profile.close()


def test_current_proofs_serialize_real_scans_without_reusing_success(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two real callers must each scan, without overlapping one profile's inventory.

    native owns an attested host; monkeypatch delays only the first actual listener
    call before forwarding both genuine scans. Return None; unexpected thread/OS
    failures fail assertions. Both original caller budgets remain three seconds.
    """
    _runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    first, release, attempted, second = Event(), Event(), Event(), Event()
    counter_lock = Lock()
    active = maximum = scans = 0
    original = native_capture._runtime_listener
    returned: list[str] = []
    errors: list[type[BaseException]] = []

    def listener(pid: int, port: int, deadline: Deadline) -> str:
        """Forward complete kernel verification, retaining only scan overlap counts."""
        nonlocal active, maximum, scans
        with counter_lock:
            scans += 1
            number = scans
            active += 1
            maximum = max(maximum, active)
        try:
            if number == 1:
                first.set()
                assert release.wait(timeout=2)
            else:
                second.set()
            return original(pid, port, deadline)
        finally:
            with counter_lock:
                active -= 1

    def check(label: str) -> None:
        """Run original public proof and retain its genuine result/error class."""
        if label == "second":
            attempted.set()
        try:
            profile.check(access, Deadline.after(3))
            returned.append(label)
        except BaseException as error:
            errors.append(type(error))

    one, two = (
        Thread(target=check, args=("first",)),
        Thread(target=check, args=("second",)),
    )
    baseline = _listener_guard_handles()
    with monkeypatch.context() as patch:
        patch.setattr(native_capture, "_runtime_listener", listener)
        one.start()
        try:
            assert first.wait(timeout=2)
            two.start()
            assert attempted.wait(timeout=2)
            overlapped = second.wait(timeout=0.25)
        finally:
            release.set()
            one.join(timeout=4)
            if two.ident is not None:
                two.join(timeout=4)
        assert not one.is_alive() and not two.is_alive()
    assert errors == [] and sorted(returned) == ["first", "second"]
    assert not overlapped and maximum == 1 and scans == 2
    assert _listener_guard_handles() == baseline


def test_current_proof_gate_is_per_profile_not_shared_family_cache(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Independent cold profiles each prove freshness without one gate blocking both.

    native owns the first profile; a separate cold profile has its own cleanup.
    monkeypatch pauses only the first caller then forwards genuine listener scans.
    Return None; unexpected native/thread errors fail assertions.
    """
    _runtime, observer = native
    first_profile = observer.access.runtime_profile
    assert first_profile is not None
    with independent_current_access(observer) as other:
        profile = other.runtime_profile
        assert profile is not None
        began, release, finished = Event(), Event(), Event()
        original = native_capture._runtime_listener
        caller = get_ident()
        errors: list[type[BaseException]] = []

        def listener(pid: int, port: int, deadline: Deadline) -> str:
            """Pause only first thread; independent main-thread scan stays genuine."""
            if get_ident() != caller:
                began.set()
                assert release.wait(timeout=2)
            return original(pid, port, deadline)

        def check() -> None:
            """Run original first profile proof and retain only its real failure."""
            try:
                first_profile.check(observer.access, Deadline.after(3))
            except BaseException as error:
                errors.append(type(error))
            finally:
                finished.set()

        thread = Thread(target=check)
        with monkeypatch.context() as patch:
            patch.setattr(native_capture, "_runtime_listener", listener)
            thread.start()
            try:
                assert began.wait(timeout=2)
                profile.check(other, Deadline.after(3))
                assert not finished.is_set()
            finally:
                release.set()
                thread.join(timeout=4)
        assert not thread.is_alive() and errors == []
        assert not profile._invalid and not first_profile._invalid


def test_current_proof_queue_expiry_does_not_validate_or_invalidate(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Waiting caller expires without proof reads or poisoning the admitted caller.

    native owns the genuine profile. monkeypatch forwards real metadata and scan
    results, delaying only the first caller. Return None; expected queue TimeoutError
    is checked, and unexpected native/thread failures fail assertions.
    """
    _runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    revision = profile.family_revision
    first, release = Event(), Event()
    caller = get_ident()
    queued_reads = 0
    original_listener, original_identity = (
        native_capture._runtime_listener,
        native_capture._runtime_identity,
    )
    returned: list[bool] = []
    errors: list[type[BaseException]] = []

    def identity(path: Path) -> tuple[int, ...]:
        """Count real artifact reads on the queued caller, forwarding every result."""
        nonlocal queued_reads
        if get_ident() == caller:
            queued_reads += 1
        return original_identity(path)

    def listener(pid: int, port: int, deadline: Deadline) -> str:
        """Pause admitted caller before its real scan, without resetting deadline."""
        if get_ident() != caller:
            first.set()
            assert release.wait(timeout=2)
        return original_listener(pid, port, deadline)

    def check() -> None:
        """Run genuine admitted proof; retain only success and error classes."""
        try:
            profile.check(access, Deadline.after(3))
            returned.append(True)
        except BaseException as error:
            errors.append(type(error))

    thread = Thread(target=check)
    baseline = _listener_guard_handles()
    with monkeypatch.context() as patch:
        patch.setattr(native_capture, "_runtime_listener", listener)
        patch.setattr(native_capture, "_runtime_identity", identity)
        thread.start()
        try:
            assert first.wait(timeout=2)
            with pytest.raises(TimeoutError):
                profile.check(access, Deadline.after(0.03))
        finally:
            release.set()
            thread.join(timeout=4)
    assert not thread.is_alive() and errors == [] and returned == [True]
    assert queued_reads == 0
    assert profile.family_revision == revision and not profile._invalid
    assert _listener_guard_handles() == baseline
    profile.check(access, Deadline.after(3))


def test_current_proof_concurrent_close_is_immediate_and_vetoes_return(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real close must not wait for scan admission or allow a closed proof to succeed.

    native supplies a separately cold-issued profile so only owned resources close.
    monkeypatch forwards the real scan after close, not fabricated metadata.
    Return None; unexpected native/thread failures fail assertions.
    """
    _runtime, observer = native
    with independent_current_access(observer) as access:
        profile = access.runtime_profile
        assert profile is not None
        first, release = Event(), Event()
        original = native_capture._runtime_listener
        returned: list[bool] = []
        errors: list[type[BaseException]] = []

        def listener(pid: int, port: int, deadline: Deadline) -> str:
            """Pause only actual scan; forward genuine kernel result after close."""
            first.set()
            assert release.wait(timeout=2)
            return original(pid, port, deadline)

        def check() -> None:
            """Retain actual public proof success/error without changing its result."""
            try:
                profile.check(access, Deadline.after(3))
                returned.append(True)
            except BaseException as error:
                errors.append(type(error))

        thread = Thread(target=check)
        with monkeypatch.context() as patch:
            patch.setattr(native_capture, "_runtime_listener", listener)
            thread.start()
            try:
                assert first.wait(timeout=2)
                started = time.monotonic()
                profile.close()
                closed_in = time.monotonic() - started
            finally:
                release.set()
                thread.join(timeout=4)
        assert closed_in < 0.5
        assert not thread.is_alive() and returned == [] and errors == [CaptureDenied]
        assert profile._fd is None and profile._invalid


@pytest.mark.parametrize("entry", ["check", "validate"])
def test_preexpired_current_check_preserves_profile_but_requires_fresh_proof(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    entry: str,
) -> None:
    """Reject spent caller budget without proof reads or profile-state mutation.

    native is genuinely cold-issued; entry selects public check/validate.
    monkeypatch counts and forwards real OS operations. Return None; unexpected
    native/I/O errors propagate. Family availability alone is never authority.
    """
    runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    revision = profile.family_revision
    artifacts = {
        profile.executable,
        profile.configuration,
        *(path for _role, path, _revision in profile.verifier_revisions),
        *(path for path, _revision in access.compaction_plugin_revisions),
    }
    counts = dict.fromkeys(("artifact", "open", "pidfd", "pread"), 0)
    original_stat, original_open = Path.stat, os.open
    original_pidfd, original_pread = os.pidfd_open, os.pread

    def stat_path(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        """Forward real metadata read; count only protected attestation paths."""
        if path in artifacts:
            counts["artifact"] += 1
        return original_stat(path, follow_symlinks=follow_symlinks)

    def open_path(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        """Forward real open; count proc-relative binding/identity operations."""
        counts["open"] += 1
        return original_open(path, flags, mode, dir_fd=dir_fd)

    def bind_pidfd(pid: int, flags: int = 0) -> int:
        """Forward actual kernel ownership binding; errors propagate unchanged."""
        counts["pidfd"] += 1
        return original_pidfd(pid, flags)

    def read_stat(fd: int, size: int, offset: int) -> bytes:
        """Forward fresh held-FD read; never substitute accepted proof bytes."""
        counts["pread"] += 1
        return original_pread(fd, size, offset)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", stat_path)
        patch.setattr(native_capture.os, "open", open_path)
        patch.setattr(native_capture.os, "pidfd_open", bind_pidfd)
        patch.setattr(native_capture.os, "pread", read_stat)
        with pytest.raises(TimeoutError, match="deadline expired"):
            if entry == "check":
                profile.check(access, Deadline(time.monotonic()))
            else:
                access.validate(Deadline(time.monotonic()))
        assert all(value == 0 for value in counts.values())
        # Stable cold metadata is state preservation, NOT a successful check.
        assert profile.family_revision == revision
        access.validate(Deadline.after(3))
        assert all(value > 0 for value in counts.values())
    observed = observer.observe_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    assert (
        observer.root_origin(observed, Deadline.after(15)).actor_id == "synthetic-agent"
    )


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "file-mode",
        "parent-mode",
        "digest",
        "symlink",
        "hardlink",
        "oversize",
        "read-replacement",
        "read-expiry",
    ],
)
def test_textual_checked_read_retains_private_digest_descriptor_and_budget_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """Exercise real private file reads and negative drift at owned read boundaries.

    tmp_path owns all test files; fault selects a real unsafe condition or mutation.
    monkeypatch forwards actual held-FD metadata and never fabricates a proof.
    Return None; unexpected OS errors propagate and expected unsafe reads deny.
    """
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    path = directory / "source"
    raw = b'{"type":"module"}'
    path.write_bytes(raw)
    path.chmod(0o600)
    revision = sha256(raw).hexdigest()
    if fault == "file-mode":
        path.chmod(0o644)
    elif fault == "parent-mode":
        directory.chmod(0o755)
    elif fault == "digest":
        revision = "0" * 64
    elif fault == "symlink":
        alias = directory / "alias"
        alias.symlink_to(path)
        path = alias
    elif fault == "hardlink":
        os.link(path, directory / "alias")
    elif fault == "oversize":
        path.write_bytes(b"x" * (native_capture.LIMIT + 1))
        revision = sha256(path.read_bytes()).hexdigest()
    original = native_capture._runtime_fd_identity
    reads = 0
    mutated = False
    deadline = Deadline.after(0.2 if fault == "read-expiry" else 3)

    def identity(fd: int) -> tuple[int, ...]:
        """Return genuine held metadata; change only owned slot or elapsed budget."""
        nonlocal reads, mutated
        actual = original(fd)
        reads += 1
        if reads == 2 and fault in ("read-replacement", "read-expiry"):
            mutated = True
            if fault == "read-replacement":
                replacement = directory / "replacement"
                replacement.write_bytes(raw)
                replacement.chmod(0o600)
                os.replace(replacement, path)
            else:
                select.select(
                    [], [], [], max(0, deadline.expires_at - time.monotonic()) + 0.01
                )
        return actual

    baseline = _listener_guard_handles()
    with monkeypatch.context() as patch:
        patch.setattr(native_capture, "_runtime_fd_identity", identity)
        if fault == "none":
            for _ in range(2):
                assert NativeCapture._textual_read(path, revision, deadline) == raw
            assert reads == 4
        else:
            expected = TimeoutError if fault == "read-expiry" else CaptureDenied
            with pytest.raises(expected):
                NativeCapture._textual_read(path, revision, deadline)
    if fault in ("read-replacement", "read-expiry"):
        assert mutated
    assert _listener_guard_handles() == baseline


def test_textual_profile_uses_caller_budget_and_three_fresh_checks(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forward real profile proofs twice, asserting no fresh budget or cached result.

    native supplies an attested actual model/plugin configuration; monkeypatch only
    counts unchanged validation calls. Return None; native/OS/assertion errors
    propagate. File reads retain separate digest/descriptor checks.
    """
    runtime, observer = native
    root = observer.register_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    item = observer._roots[root.token]
    original = NativeRuntimeProfile.check
    budgets: list[Deadline] = []

    def check(
        profile: NativeRuntimeProfile, access: NativeAccess, deadline: Deadline
    ) -> None:
        """Forward the complete real proof and record its original budget object."""
        original(profile, access, deadline)
        budgets.append(deadline)

    for _ in range(2):
        deadline = Deadline.after(15)
        budgets.clear()
        with monkeypatch.context() as patch:
            patch.setattr(NativeRuntimeProfile, "check", check)
            assert observer._textual_mode(item, deadline) == {
                "providerID": "synthetic",
                "id": "synthetic",
            }
        assert len(budgets) == 3
        assert all(budget is deadline for budget in budgets)


def test_textual_profile_expired_budget_never_starts_listener_scan(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mid-operation expiry denies without manufacturing a new profile budget.

    native owns genuine registration; monkeypatch counts and forwards real listener
    calls. Return None; unrelated native failures propagate. Expiry before proof
    starts must leave the cold profile valid, not repair an invalidated profile.
    """
    runtime, observer = native
    root = observer.register_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    original = native_capture._runtime_listener
    scans = 0

    def listener(pid: int, port: int, deadline: Deadline) -> str:
        """Count full original listener verification, never replace its result."""
        nonlocal scans
        scans += 1
        return original(pid, port, deadline)

    deadline = Deadline.after(0.001)
    select.select([], [], [], 0.005)
    with monkeypatch.context() as patch:
        patch.setattr(native_capture, "_runtime_listener", listener)
        with pytest.raises(TimeoutError):
            observer._textual_mode(observer._roots[root.token], deadline)
    assert scans == 0
    profile = observer.access.runtime_profile
    assert profile is not None and not profile._invalid
    profile.check(observer.access, Deadline.after(3))


def test_textual_profile_final_resolution_drift_denies_before_return(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject owned plugin drift after its read, before textual-mode publication.

    native owns genuine config/plugin files. monkeypatch forwards real directory
    reads and changes only the owned plugin at the final resolution boundary.
    Return None; unrelated native/OS failures propagate. No proof is forged.
    """
    runtime, observer = native
    root = observer.register_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    source = runtime.project / "gate-plugin/index.js"
    original = Path.iterdir
    visits = 0
    changed = False

    def entries(path: Path) -> Iterator[Path]:
        """Forward original entries; mutate owned source only on final mode read."""
        nonlocal visits, changed
        result = tuple(original(path))
        if path == source.parent and sys._getframe(1).f_code.co_name == "_textual_mode":
            visits += 1
            if visits == 2:
                source.write_bytes(source.read_bytes() + b"\n ")
                changed = True
        return iter(result)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "iterdir", entries)
        with pytest.raises(CaptureDenied, match="changed"):
            observer._textual_mode(observer._roots[root.token], Deadline.after(15))
    assert changed


@pytest.mark.parametrize(
    ("operation", "expected_checks"),
    [("observe", 5), ("register", 7), ("delta", 7)],
)
def test_native_entry_proof_path_checks_only_at_fresh_io_boundaries(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    expected_checks: int,
) -> None:
    """Count genuine proof work twice without caching across public operations.

    native supplies an attested host and real observed root. monkeypatch forwards
    every proof and request unchanged; operation chooses the public boundary.
    expected_checks bounds redundant work, not elapsed time or authority. Return
    None; native, I/O and assertion failures propagate. Deadlines stay unchanged.
    """
    runtime, observer = native
    root_id = text_field(runtime.create_root("plan"), "id")
    root = observer.register_root(root_id, Deadline.after(15))
    runtime.completed_turn(root_id, "Fictional bounded input for fresh proof checks")
    original_check = NativeRuntimeProfile.check
    original_request = http.client.HTTPConnection.request
    events: list[str] = []

    def check(
        profile: NativeRuntimeProfile, access: NativeAccess, deadline: Deadline
    ) -> None:
        """Forward real current validation; record only successful completion."""
        original_check(profile, access, deadline)
        events.append("check")

    def request(
        connection: http.client.HTTPConnection,
        method: str,
        url: str,
        body: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> None:
        """Forward actual transport, asserting each selected GET has fresh proof."""
        if method == "GET" and url in (
            f"/api/session/{root_id}",
            f"/api/session/{root_id}/context",
        ):
            assert events and events[-1] == "check"
            events.append("rpc")
        original_request(
            connection,
            method,
            url,
            body,
            {} if headers is None else headers,
            encode_chunked=encode_chunked,
        )

    for _ in range(2):
        observation = observer.observe_root(root_id, Deadline.after(15))
        events.clear()
        with monkeypatch.context() as patch:
            patch.setattr(NativeRuntimeProfile, "check", check)
            patch.setattr(http.client.HTTPConnection, "request", request)
            if operation == "observe":
                result = observer.observe_root(root_id, Deadline.after(15))
                assert isinstance(result, NativeRootObservation)
            elif operation == "register":
                result = observer.register_root(observation, Deadline.after(15))
                assert isinstance(result, NativeRoot)
            else:
                assert observer.observe_delta(root, Deadline.after(15)) is not None
        print(f"{operation}: checks={events.count('check')} rpcs={events.count('rpc')}")
        assert events.count("check") == expected_checks
        assert events[-1] == "check"


def test_root_origin_uses_three_fresh_checks_with_pre_rpc_proof(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Count and forward real proof/RPC work at an already observed public origin.

    native supplies a genuine cold-issued observer; monkeypatch never substitutes
    validation or response results. Return None; unexpected native/OS errors
    propagate. Call count is efficiency evidence, not authority or atomicity.
    """
    runtime, observer = native
    root = text_field(runtime.create_root("plan"), "id")
    observation = observer.observe_root(root, Deadline.after(15))
    prior = observer.root_origin(observation, Deadline.after(15))
    events: list[str] = []
    original_check = NativeRuntimeProfile.check
    original_request = http.client.HTTPConnection.request

    def check(
        profile: NativeRuntimeProfile, access: NativeAccess, deadline: Deadline
    ) -> None:
        """Forward the complete original validation before marking proof completion."""
        original_check(profile, access, deadline)
        events.append("check")

    def request(
        connection: http.client.HTTPConnection,
        method: str,
        url: str,
        body: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> None:
        """Forward actual HTTP; record only selected origin GET, never content/IDs."""
        if method == "GET" and url == f"/api/session/{root}":
            events.append("rpc")
        original_request(
            connection,
            method,
            url,
            body,
            {} if headers is None else headers,
            encode_chunked=encode_chunked,
        )

    with monkeypatch.context() as patch:
        patch.setattr(NativeRuntimeProfile, "check", check)
        patch.setattr(http.client.HTTPConnection, "request", request)
        started = time.monotonic_ns()
        origin = observer.root_origin(observation, Deadline.after(15))
        elapsed = (time.monotonic_ns() - started) / 1e6
    print(
        f"ORIGIN_CHECKS={events.count('check')} RPCS={events.count('rpc')} "
        f"elapsed_ms={elapsed:.3f}"
    )
    assert origin is prior
    assert events == ["check", "rpc", "check", "check"]


def test_root_origin_missing_profile_denies_before_actual_rpc(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing typed profile must deny lookup before any native request is sent.

    native owns the genuine observation; monkeypatch changes only the public
    selected access negatively and counts/forwards actual HTTP. Return None;
    unrelated native/OS errors propagate, and the borrowed access is restored.
    """
    runtime, observer = native
    root = text_field(runtime.create_root("plan"), "id")
    observation = observer.observe_root(root, Deadline.after(15))
    original = http.client.HTTPConnection.request
    requests = 0

    def request(
        connection: http.client.HTTPConnection,
        method: str,
        url: str,
        body: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> None:
        """Count selected actual GET and forward every original argument/result."""
        nonlocal requests
        if method == "GET" and url == f"/api/session/{root}":
            requests += 1
        original(
            connection,
            method,
            url,
            body,
            {} if headers is None else headers,
            encode_chunked=encode_chunked,
        )

    with monkeypatch.context() as patch:
        patch.setattr(
            observer, "access", replace(observer.access, runtime_profile=None)
        )
        patch.setattr(http.client.HTTPConnection, "request", request)
        with pytest.raises(CaptureDenied, match="fixed native access"):
            observer.root_origin(observation, Deadline.after(15))
    print(f"MISSING_PROFILE_ORIGIN_RPCS={requests}")
    assert requests == 0
    observer.access.validate(Deadline.after(3))


@contextmanager
def independent_current_access(
    observer: NativeCapture,
) -> Generator[NativeAccess, None, None]:
    """Yield a separately cold-issued access; close only this helper's own profile.

    observer supplies the genuine fixture selection and reviewed source pins.
    Attestation/OS errors propagate; borrowed observer profiles are never closed.
    """
    original = observer.access.runtime_profile
    assert original is not None
    profile = NativeRuntimeProfile.attest(
        replace(observer.access, runtime_profile=None),
        executable=original.executable,
        server_pid=original.server_pid,
        verifier_revisions=original.verifier_revisions,
        deadline=Deadline.after(15),
    )
    try:
        yield replace(observer.access, runtime_profile=profile)
    finally:
        profile.close()


@contextmanager
def origin_race_fixture(
    native: tuple[WorkerRuntime, NativeCapture],
) -> Generator[
    tuple[
        WorkerRuntime,
        NativeCapture,
        NativeRootObservation,
        NativeOrigin,
        list[NativeOrigin],
    ],
    None,
    None,
]:
    """Yield a genuine read observation and separately owned observer/profile.

    native supplies the real runtime. Authorizer only records then denies, never
    fabricates a grant. Return via yield; native/I/O/cleanup errors propagate.
    """
    runtime, original = native
    calls: list[NativeOrigin] = []

    def no_grant(origin: NativeOrigin) -> RootScope:
        """Record forbidden authority reach; deny without reading a memory root."""
        calls.append(origin)
        raise CaptureDenied("Race fixture has no independent capture grant")

    with independent_current_access(original) as access:
        with NativeCapture(access, authorize=no_grant) as observer:
            root = text_field(runtime.create_root("plan"), "id")
            observation = observer.observe_root(root, Deadline.after(15))
            prior = observer.root_origin(observation, Deadline.after(15))
            yield runtime, observer, observation, prior, calls


@contextmanager
def origin_wire_boundaries(
    observer: NativeCapture,
    root: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    before_rpc: Callable[[], None] | None = None,
    during_response: Callable[[], None] | None = None,
    after_postcheck: Callable[[], None] | None = None,
) -> Generator[list[str], None, None]:
    """Forward original proof/HTTP objects; coordinate only selected negative races.

    observer/root select a genuine lookup; callbacks alter owned state or raise
    negative errors. Yield scalar event names, never IDs/bodies. Original transport
    and validation exceptions propagate; all wrappers restore on exit.
    """
    profile = observer.access.runtime_profile
    assert profile is not None
    original_session = NativeCapture._session
    original_check = NativeRuntimeProfile.check
    original_request = http.client.HTTPConnection.request
    original_response = http.client.HTTPConnection.getresponse
    events: list[str] = []
    connections: set[int] = set()
    fired: set[str] = set()

    def session(
        instance: NativeCapture, session_id: str, deadline: Deadline
    ) -> dict[str, JSONValue]:
        """Forward the actual session read, after a bounded pre-validation race."""
        if (
            instance is observer
            and session_id == root
            and before_rpc is not None
            and "before" not in fired
        ):
            fired.add("before")
            before_rpc()
        return original_session(instance, session_id, deadline)

    def check(
        instance: NativeRuntimeProfile, access: NativeAccess, deadline: Deadline
    ) -> None:
        """Complete real current proof before counting or a postcheck mutation."""
        original_check(instance, access, deadline)
        if instance is profile:
            events.append("check")
            if (
                events.count("check") == 2
                and after_postcheck is not None
                and "after" not in fired
            ):
                fired.add("after")
                after_postcheck()

    def request(
        connection: http.client.HTTPConnection,
        method: str,
        url: str,
        body: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> None:
        """Forward original HTTP; associate the selected GET without logging it."""
        if method == "GET" and url == f"/api/session/{root}":
            connections.add(id(connection))
            events.append("rpc")
        original_request(
            connection,
            method,
            url,
            body,
            {} if headers is None else headers,
            encode_chunked=encode_chunked,
        )

    def response(connection: http.client.HTTPConnection) -> http.client.HTTPResponse:
        """Return real HTTP response; mutate only after actual headers arrived."""
        result = original_response(connection)
        if (
            id(connection) in connections
            and during_response is not None
            and "during" not in fired
        ):
            fired.add("during")
            during_response()
        return result

    with monkeypatch.context() as patch:
        patch.setattr(NativeCapture, "_session", session)
        patch.setattr(NativeRuntimeProfile, "check", check)
        patch.setattr(http.client.HTTPConnection, "request", request)
        patch.setattr(http.client.HTTPConnection, "getresponse", response)
        yield events


@pytest.mark.parametrize("phase", ["before-rpc", "during-response", "after-postcheck"])
@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "copied",
        "invalid",
        "configuration",
        "plugin",
        "selection",
        "process-exit",
        "native-source-error",
        "ui-source-error",
        "executable-error",
    ],
)
def test_origin_current_proof_races_deny_before_publication_or_authority(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    fault: str,
) -> None:
    """Reject real drift/negative I/O at actual RPC and retained current-proof seams.

    native owns mutable fixture config/plugin/process. Repository verifier/UI and
    official executable bytes stay frozen: their real metadata read is followed
    by a controlled negative OSError instead. No valid proof/HTTP is substituted.
    Return None; unexpected setup/transport/cleanup errors propagate.
    """
    with origin_race_fixture(native) as (runtime, observer, observation, prior, calls):
        profile = observer.access.runtime_profile
        assert profile is not None
        changed = False
        metadata_failed = False
        original_stat = Path.stat
        target = (
            profile.executable
            if fault == "executable-error"
            else next(
                (
                    path
                    for role, path, _revision in profile.verifier_revisions
                    if role
                    == (
                        "native-observer"
                        if fault == "native-source-error"
                        else "ui-verifier"
                    )
                ),
                None,
            )
        )

        def stat_path(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            """Read real protected metadata, then inject only selected negative I/O."""
            nonlocal metadata_failed
            result = original_stat(path, follow_symlinks=follow_symlinks)
            if changed and fault.endswith("-error") and path == target:
                metadata_failed = True
                raise OSError(5, "Controlled negative attested artifact metadata read")
            return result

        def mutate() -> None:
            """Alter only owned state/selection; no profile reset or fake response."""
            nonlocal changed
            changed = True
            if fault == "missing":
                observer.access = replace(observer.access, runtime_profile=None)
            elif fault == "copied":
                observer.access = replace(
                    observer.access, runtime_profile=replace(profile)
                )
            elif fault == "invalid":
                with pytest.raises(CaptureDenied, match="selection"):
                    profile.check(
                        replace(observer.access, actor_id="different-actor"),
                        Deadline.after(3),
                    )
            elif fault in ("configuration", "plugin"):
                path = (
                    profile.configuration
                    if fault == "configuration"
                    else runtime.project / "gate-plugin/index.js"
                )
                path.write_bytes(path.read_bytes() + b"\n ")
            elif fault == "selection":
                observer.access = replace(observer.access, actor_id="different-actor")
            elif fault == "process-exit":
                os.kill(profile.server_pid, signal.SIGTERM)
                deadline = Deadline.after(3)
                while Path(f"/proc/{profile.server_pid}/exe").exists():
                    select.select([], [], [], min(0.01, deadline.remaining()))

        callbacks = {
            "before_rpc": mutate if phase == "before-rpc" else None,
            "during_response": mutate if phase == "during-response" else None,
            "after_postcheck": mutate if phase == "after-postcheck" else None,
        }
        original_access = observer.access
        try:
            with monkeypatch.context() as patch:
                patch.setattr(Path, "stat", stat_path)
                with origin_wire_boundaries(
                    observer, prior.root_id, patch, **callbacks
                ) as events:
                    with pytest.raises(
                        (CaptureDenied, OSError, http.client.HTTPException)
                    ):
                        observer.root_origin(observation, Deadline.after(15))
                    assert changed
                    assert events.count("rpc") == (0 if phase == "before-rpc" else 1)
                    with pytest.raises(
                        (CaptureDenied, OSError, http.client.HTTPException)
                    ):
                        observer.register_root(observation, Deadline.after(15))
                assert calls == []
                if fault.endswith("-error"):
                    assert metadata_failed
        finally:
            observer.access = original_access


@pytest.mark.parametrize("phase", ["during-response", "after-postcheck"])
@pytest.mark.parametrize("change", ["role", "move", "delete", "import"])
def test_origin_real_lifecycle_response_races_do_not_release_old_binding(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    change: str,
) -> None:
    """Retained birth/event checks reject real changes around actual GET response.

    native supplies owned runtime/stream. Coordination observes actual delivered
    lifecycle state only, never edits events or creates grants. Return None;
    SDK/transport/timeout errors outside the selected denial propagate.
    """
    with origin_race_fixture(native) as (runtime, observer, observation, prior, calls):
        root = prior.root_id
        exported = (
            runtime.api(
                f"/api/experimental/session/{root}/export", deadline=Deadline.after(15)
            )
            if change == "import"
            else None
        )
        changed = False

        def mutate() -> None:
            """Perform a genuine SDK operation, then await its real stream delivery."""
            nonlocal changed
            changed = True
            deadline = Deadline.after(3)
            if change == "role":
                runtime.api(
                    f"/api/session/{root}/agent", {"agent": "writer"}, deadline=deadline
                )
            elif change == "move":
                moved = runtime.project / "moved-origin"
                moved.mkdir()
                runtime.api(
                    f"/api/session/{root}/move",
                    {"directory": str(moved)},
                    deadline=deadline,
                )
            else:
                runtime.api(f"/api/session/{root}", method="DELETE", deadline=deadline)
                if change == "import":
                    runtime.api(
                        "/api/experimental/session/import", exported, deadline=deadline
                    )
            while True:
                with observer._lock:
                    delivered = observer._events.get(root) != prior.lifecycle_id
                if delivered:
                    break
                select.select([], [], [], min(0.01, deadline.remaining()))

        with origin_wire_boundaries(
            observer,
            root,
            monkeypatch,
            during_response=mutate if phase == "during-response" else None,
            after_postcheck=mutate if phase == "after-postcheck" else None,
        ) as events:
            with pytest.raises(CaptureDenied):
                observer.root_origin(observation, Deadline.after(15))
            assert changed and events.count("rpc") == 1
            with pytest.raises(CaptureDenied):
                observer.register_root(observation, Deadline.after(15))
        assert calls == []


@pytest.mark.parametrize("state", ["closed", "failed-stream", "unready"])
def test_origin_local_unavailable_state_denies_without_native_rpc(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    state: str,
) -> None:
    """Reject owned closed/disconnected/unready observation locally, not with RPC.

    native supplies independent profile ownership. Failed stream uses actual owned
    socket shutdown; unready clears only the readiness event negatively. Return
    None; unrelated socket/native/cleanup errors propagate.
    """
    with origin_race_fixture(native) as (_runtime, observer, observation, prior, calls):
        if state == "closed":
            observer.close()
        elif state == "unready":
            observer._ready.clear()
        else:
            connection = observer._connection
            assert connection is not None and connection.sock is not None
            connection.sock.shutdown(socket.SHUT_RDWR)
            assert observer._thread is not None
            observer._thread.join(timeout=3)
            assert not observer._thread.is_alive()
        with origin_wire_boundaries(observer, prior.root_id, monkeypatch) as events:
            with pytest.raises(CaptureDenied, match="observation unavailable"):
                observer.root_origin(observation, Deadline.after(15))
        assert events == [] and calls == []


@pytest.mark.parametrize("phase", ["before-rpc", "after-postcheck"])
def test_origin_concurrent_fatal_profile_never_publishes_or_authorizes(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    """Coordinate real validation callers around fatal selection denial, never revive.

    native owns a separate observer/profile. Actual validation always forwards;
    barriers only schedule callers, not proof outcomes. Return None; unexpected
    thread/OS/native errors fail assertions; only this helper's profile closes.
    """
    with origin_race_fixture(native) as (_runtime, observer, observation, prior, calls):
        profile = observer.access.runtime_profile
        assert profile is not None
        began, release = Event(), Event()
        outcomes: list[type[BaseException]] = []
        returned: list[NativeOrigin] = []

        def pause() -> None:
            """Wait at an actual pre-RPC/postcheck seam under a bounded barrier."""
            began.set()
            if not release.wait(timeout=3):
                raise TimeoutError("Controlled origin barrier expired")

        def lookup() -> None:
            """Run genuine public lookup; preserve original return/error class."""
            try:
                returned.append(observer.root_origin(observation, Deadline.after(15)))
            except BaseException as error:
                outcomes.append(type(error))

        with origin_wire_boundaries(
            observer,
            prior.root_id,
            monkeypatch,
            before_rpc=pause if phase == "before-rpc" else None,
            after_postcheck=pause if phase == "after-postcheck" else None,
        ) as events:
            worker = Thread(target=lookup)
            worker.start()
            try:
                assert began.wait(timeout=3)
                with pytest.raises(CaptureDenied, match="selection"):
                    profile.check(
                        replace(observer.access, actor_id="fatal-other-actor"),
                        Deadline.after(3),
                    )
            finally:
                release.set()
                worker.join(timeout=5)
            assert not worker.is_alive()
            assert returned == [] and outcomes == [CaptureDenied]
            assert events.count("rpc") == (0 if phase == "before-rpc" else 1)
            with pytest.raises(CaptureDenied, match="profile"):
                _ = profile.family_revision
            with pytest.raises(CaptureDenied):
                observer.register_root(observation, Deadline.after(15))
        assert calls == []
    native[1].access.validate(Deadline.after(3))


@pytest.mark.parametrize("native", ["listener-control"], indirect=True)
@pytest.mark.parametrize("phase", ["before-rpc", "during-response", "after-postcheck"])
def test_origin_actual_listener_replacement_race_denies_before_authority(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    """Deny actual owned listener inode replacement at genuine origin boundaries.

    native independently pins the real test IPC controller before cold issuance.
    Return None; actual socket/IPC/native/cleanup failures propagate. No valid
    listener, ownership or RPC response is synthesized.
    """
    with origin_race_fixture(native) as (runtime, observer, observation, prior, calls):
        profile = observer.access.runtime_profile
        assert profile is not None
        runtime.completed_turn(prior.root_id, "Load protected fixture actions")
        wait_idle(runtime, prior.root_id)
        ready = runtime.directory / "listener-controller-ready"
        assert ready.read_text() == str(profile.server_pid)
        directory = Path(f"/proc/{profile.server_pid}")

        def inode() -> str:
            """Read genuine owned LISTEN inode; ambiguity/I/O fails the test."""
            matches = [
                row.split()[9]
                for row in (directory / "net/tcp").read_text().splitlines()[1:]
                if row.split()[1] == f"0100007F:{runtime.client.port:04X}"
                and row.split()[3] == "0A"
            ]
            assert len(matches) == 1
            return matches[0]

        original_inode = inode()
        descriptors = [
            int(path.name)
            for path in (directory / "fd").iterdir()
            if path.readlink() == Path(f"socket:[{original_inode}]")
        ]
        assert len(descriptors) == 1
        changed = False

        def mutate() -> None:
            """Replace only this owned listener through its real fixed IPC action."""
            nonlocal changed
            request = runtime.directory / "listener-request.json"
            request.write_text(
                json.dumps(
                    {
                        "operation": "replace",
                        "fd": descriptors[0],
                        "port": runtime.client.port,
                        "python": sys.executable,
                    }
                )
            )
            request.chmod(0o600)
            result = runtime.directory / "listener-result.json"
            deadline = Deadline.after(3)
            while not result.exists():
                select.select([], [], [], min(0.01, deadline.remaining()))
            assert json.loads(result.read_text())["pid"] == profile.server_pid
            assert inode() != original_inode
            changed = True

        with origin_wire_boundaries(
            observer,
            prior.root_id,
            monkeypatch,
            before_rpc=mutate if phase == "before-rpc" else None,
            during_response=mutate if phase == "during-response" else None,
            after_postcheck=mutate if phase == "after-postcheck" else None,
        ) as events:
            with pytest.raises(CaptureDenied, match="binding changed"):
                observer.root_origin(observation, Deadline.after(15))
            assert changed
            assert events.count("rpc") == (0 if phase == "before-rpc" else 1)
            with pytest.raises(CaptureDenied):
                observer.register_root(observation, Deadline.after(15))
        assert calls == []


@pytest.mark.parametrize("state", ["closed", "invalid"])
def test_preexpired_entry_never_revives_closed_or_invalid_profile(
    native: tuple[WorkerRuntime, NativeCapture], state: str
) -> None:
    """Keep fatal state across spent callers; no native observation can start.

    native is a genuine observer; state selects owned close or selection denial.
    Return None; unrelated native/OS failures propagate.
    """
    _runtime, observer = native
    with independent_current_access(observer) as access:
        profile = access.runtime_profile
        assert profile is not None
        if state == "closed":
            profile.close()
        else:
            with pytest.raises(CaptureDenied, match="selection"):
                profile.check(
                    replace(access, actor_id="other-actor"), Deadline.after(3)
                )
        with pytest.raises(TimeoutError):
            access.validate(Deadline(time.monotonic()))
        with pytest.raises(CaptureDenied, match="profile"):
            _ = profile.family_revision
        with pytest.raises(CaptureDenied, match="profile"):
            access.validate(Deadline.after(3))

        def forbidden_authorize(origin: NativeOrigin) -> RootScope:
            """Fail if invalid profile reaches authority; never supply a grant."""
            pytest.fail("Invalid profile reached authorization")

        with pytest.raises(CaptureDenied, match="profile"):
            with NativeCapture(access, authorize=forbidden_authorize):
                pytest.fail("Invalid profile started native observation")
    observer.access.validate(Deadline.after(3))


@pytest.mark.parametrize("timing", ["before-entry", "after-entry"])
@pytest.mark.parametrize(
    "mutation", ["configuration", "source", "selection", "process-exit"]
)
def test_preexpired_entry_never_hides_later_fresh_drift_denial(
    native: tuple[WorkerRuntime, NativeCapture], timing: str, mutation: str
) -> None:
    """Spent entry is no proof: real drift still denies the next fresh operation.

    native owns all changed fixture files/processes. timing places mutation before
    or after the rejected entry. Return None; unexpected OS/native errors propagate.
    """
    runtime, observer = native
    access = observer.access
    profile = access.runtime_profile
    assert profile is not None
    revision = profile.family_revision
    selected = access
    root = text_field(runtime.create_root("plan"), "id")

    def drift() -> None:
        """Change owned source/config/process or caller selection; no fake proof."""
        nonlocal selected
        if mutation in ("configuration", "source"):
            path = (
                profile.configuration
                if mutation == "configuration"
                else runtime.project / "gate-plugin/index.js"
            )
            path.write_bytes(path.read_bytes() + b"\n ")
        elif mutation == "selection":
            selected = replace(access, actor_id="other-actor")
        else:
            os.kill(profile.server_pid, signal.SIGTERM)
            deadline = Deadline.after(3)
            while Path(f"/proc/{profile.server_pid}/exe").exists():
                select.select([], [], [], min(0.01, deadline.remaining()))

    if timing == "before-entry":
        drift()
    with pytest.raises(TimeoutError):
        profile.check(selected, Deadline(time.monotonic()))
    assert profile.family_revision == revision  # Availability, not a current proof.
    if timing == "after-entry":
        drift()
    with pytest.raises((CaptureDenied, FileNotFoundError, ProcessLookupError)):
        profile.check(selected, Deadline.after(3))
    with pytest.raises(CaptureDenied, match="profile"):
        _ = profile.family_revision
    with pytest.raises(CaptureDenied):
        observer.register_root(root, Deadline.after(15))


@pytest.mark.parametrize("failure", ["expiry", "read-error"])
def test_timeout_or_io_after_entry_still_permanently_invalidates(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Reject partial real validation and preserve fatal invalidation after entry.

    native supplies a genuine independent owner; monkeypatch forwards actual stat
    reads before bounded expiry or a negative I/O error. Return None; errors beyond
    the selected boundary propagate. No clock or accepted proof is substituted.
    """
    runtime, observer = native
    with independent_current_access(observer) as access:
        profile = access.runtime_profile
        assert profile is not None
        original = os.pread
        triggered = False
        deadline = Deadline.after(3)
        baseline = _listener_guard_handles()

        def read_stat(fd: int, size: int, offset: int) -> bytes:
            """Read real held stat first; then fail or exhaust the same deadline."""
            nonlocal triggered
            raw = original(fd, size, offset)
            if (
                not triggered
                and os.readlink(f"/proc/self/fd/{fd}")
                == f"/proc/{profile.server_pid}/stat"
            ):
                triggered = True
                if failure == "read-error":
                    raise OSError(5, "Controlled negative current stat read")
                select.select(
                    [], [], [], max(0, deadline.expires_at - time.monotonic()) + 0.01
                )
            return raw

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "pread", read_stat)
            with pytest.raises(TimeoutError if failure == "expiry" else OSError):
                access.validate(deadline)
        assert triggered
        assert _listener_guard_handles() == baseline
        with pytest.raises(CaptureDenied, match="profile"):
            _ = profile.family_revision
        with pytest.raises(TimeoutError):
            profile.check(access, Deadline(time.monotonic()))
        with pytest.raises(CaptureDenied, match="profile"):
            access.validate(Deadline.after(3))
    observer.access.validate(Deadline.after(3))
    observed = observer.observe_root(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    assert (
        observer.root_origin(observed, Deadline.after(15)).actor_id == "synthetic-agent"
    )


@pytest.mark.parametrize("order", ["entry-first", "fatal-first", "overlap"])
def test_concurrent_preexpired_entry_cannot_undo_fatal_invalidation(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    order: str,
) -> None:
    """Order two real callers around source drift/partial-read failure, never revive.

    native owns source files and the separate profile. monkeypatch only blocks and
    negatively fails an actual stat read in the overlapping case. Return None;
    thread/native/OS errors are collected by class and fail the test.
    """
    runtime, observer = native
    with independent_current_access(observer) as access:
        profile = access.runtime_profile
        assert profile is not None
        began, entry_done, fatal_done, release = Event(), Event(), Event(), Event()
        failures: dict[str, type[BaseException]] = {}
        original = os.pread
        triggered = False

        def read_stat(fd: int, size: int, offset: int) -> bytes:
            """Forward actual held-FD read, then bound the negative overlap barrier."""
            nonlocal triggered
            raw = original(fd, size, offset)
            if (
                order == "overlap"
                and not triggered
                and os.readlink(f"/proc/self/fd/{fd}")
                == f"/proc/{profile.server_pid}/stat"
            ):
                triggered = True
                began.set()
                if not release.wait(timeout=3):
                    raise TimeoutError("Controlled overlap barrier expired")
                raise OSError(5, "Controlled concurrent current stat failure")
            return raw

        def fatal() -> None:
            """Apply real source drift or partial I/O failure; record original class."""
            try:
                if order == "entry-first":
                    assert entry_done.wait(timeout=3)
                if order != "overlap":
                    source = runtime.project / "gate-plugin/index.js"
                    source.write_bytes(source.read_bytes() + b"\n ")
                profile.check(access, Deadline.after(3))
            except BaseException as error:
                failures["fatal"] = type(error)
            finally:
                fatal_done.set()

        def expired() -> None:
            """Reject spent entry before/after/during fatal work; never set state."""
            try:
                if order == "fatal-first":
                    assert fatal_done.wait(timeout=3)
                elif order == "overlap":
                    assert began.wait(timeout=3)
                profile.check(access, Deadline(time.monotonic()))
            except BaseException as error:
                failures["entry"] = type(error)
            finally:
                entry_done.set()
                release.set()

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "pread", read_stat)
            fatal_thread, expired_thread = Thread(target=fatal), Thread(target=expired)
            fatal_thread.start()
            expired_thread.start()
            try:
                fatal_thread.join(timeout=5)
                expired_thread.join(timeout=5)
                assert not fatal_thread.is_alive() and not expired_thread.is_alive()
            finally:
                release.set()
                fatal_thread.join(timeout=5)
                expired_thread.join(timeout=5)
        assert failures == {
            "entry": TimeoutError,
            "fatal": OSError if order == "overlap" else CaptureDenied,
        }
        assert triggered is (order == "overlap")
        with pytest.raises(CaptureDenied, match="profile"):
            _ = profile.family_revision
        with pytest.raises(TimeoutError):
            profile.check(access, Deadline(time.monotonic()))
        with pytest.raises(CaptureDenied, match="profile"):
            access.validate(Deadline.after(3))


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_public_version_spoof_does_not_authenticate_selected_runtime_listener(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """A private HTTP publisher claiming the reviewed version is not the native PID.

    native supplies genuine artifact/config pins; the local publisher is a negative
    control only. Cold association must deny; no root/grant/capture is attempted.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None

    class Spoof(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            """Return the intentionally false public version claim; I/O propagates."""
            raw = json.dumps({"version": CANDIDATE.version}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:
            """Suppress synthetic request diagnostics and auth fields."""

    with ThreadingHTTPServer(("127.0.0.1", 0), Spoof) as publisher:
        thread = Thread(target=publisher.serve_forever, daemon=True)
        thread.start()
        try:
            with closing(
                http.client.HTTPConnection(
                    "127.0.0.1", publisher.server_port, timeout=3
                )
            ) as client:
                client.request("GET", "/api/info")
                reply = client.getresponse()
                assert reply.status == 200 and json.loads(reply.read()) == {
                    "version": CANDIDATE.version
                }
            false_access = replace(
                observer.access,
                runtime_profile=None,
                url=f"http://127.0.0.1:{publisher.server_port}",
            )
            with pytest.raises(CaptureDenied, match="listener FD"):
                NativeRuntimeProfile.attest(
                    false_access,
                    executable=profile.executable,
                    server_pid=profile.server_pid,
                    verifier_revisions=profile.verifier_revisions,
                    deadline=Deadline.after(15),
                )
        finally:
            publisher.shutdown()
            thread.join(timeout=2)
            assert not thread.is_alive()


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_candidate_cold_attestation_rejects_same_size_nonofficial_executable(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Private same-size bytes cannot substitute for the official artifact SHA."""
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    wrong = runtime.directory / "wrong-executable"
    with wrong.open("wb") as stream:
        stream.truncate(profile.artifact.size)
    wrong.chmod(0o700)
    with pytest.raises(CaptureDenied, match="digest/identity mismatch"):
        NativeRuntimeProfile.attest(
            replace(observer.access, runtime_profile=None),
            executable=wrong,
            server_pid=profile.server_pid,
            verifier_revisions=profile.verifier_revisions,
            deadline=Deadline.after(15),
        )


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
@pytest.mark.parametrize("target", ["configuration", "verifier", "plugin", "manifest"])
def test_cold_cache_cannot_pair_verified_bytes_with_post_read_mutation(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    target: str,
) -> None:
    """Actual post-read edits cannot seed a new identity for an old checked digest.

    native supplies real artifact/process/config; monkeypatch injects a deterministic
    edit after the original checked read. target selects only isolated fixture files.
    Cold publication must raise; no proof state, grant or reviewer assertion is changed.
    """
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    verifier = runtime.directory / "reviewed-verifier.tsx"
    verifier.write_bytes(
        (
            Path(__file__).parent.parent / "background/capture-client/tui.tsx"
        ).read_bytes()
    )
    verifier.chmod(0o600)
    revisions = tuple(
        (role, verifier if role == "ui-verifier" else path, digest)
        for role, path, digest in profile.verifier_revisions
    )
    path = {
        "configuration": profile.configuration,
        "verifier": verifier,
        "plugin": runtime.project / "gate-plugin/index.js",
        "manifest": runtime.project / "gate-plugin/package.json",
    }[target]
    original = native_capture._runtime_read
    changed = False

    def edit_after_read(selected: Path, limit: int, deadline: Deadline) -> bytes:
        """Retain the actual checked bytes, then edit the selected actual file."""
        nonlocal changed
        raw = original(selected, limit, deadline)
        if selected == path and not changed:
            selected.write_bytes(raw + b"\n ")
            changed = True
        return raw

    monkeypatch.setattr(native_capture, "_runtime_read", edit_after_read)
    published: NativeRuntimeProfile | None = None
    try:
        with pytest.raises(CaptureDenied, match="changed"):
            published = NativeRuntimeProfile.attest(
                replace(observer.access, runtime_profile=None),
                executable=profile.executable,
                server_pid=profile.server_pid,
                verifier_revisions=revisions,
                deadline=Deadline.after(15),
            )
        assert changed
    finally:
        if published is not None:
            published.close()


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_cold_publication_rechecks_collected_file_identity_after_association(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later actual config edit after collection must refuse profile publication."""
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    associate = native_capture._runtime_listener
    changed = False

    def edit_after_association(pid: int, port: int, deadline: Deadline) -> str:
        """Use genuine listener observation, then change only isolated config bytes."""
        nonlocal changed
        inode = associate(pid, port, deadline)
        profile.configuration.write_bytes(profile.configuration.read_bytes() + b"\n ")
        changed = True
        return inode

    monkeypatch.setattr(native_capture, "_runtime_listener", edit_after_association)
    published: NativeRuntimeProfile | None = None
    try:
        with pytest.raises(CaptureDenied, match="changed"):
            published = NativeRuntimeProfile.attest(
                replace(observer.access, runtime_profile=None),
                executable=profile.executable,
                server_pid=profile.server_pid,
                verifier_revisions=profile.verifier_revisions,
                deadline=Deadline.after(15),
            )
        assert changed
    finally:
        if published is not None:
            published.close()


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_cold_executable_read_must_bind_held_fd_to_the_verified_path(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A different real same-byte executable FD cannot publish this path's cache."""
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    other = Path("/tmp/opencode/vault-spec-1/227-pilot/official/opencode-peer")
    assert other.stat().st_ino != profile.executable.stat().st_ino
    original = os.open

    def different_fd(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        """Return a real other-file descriptor at the executable-open race seam."""
        return original(
            other if path == profile.executable else path, flags, mode, dir_fd=dir_fd
        )

    monkeypatch.setattr(native_capture.os, "open", different_fd)
    published: NativeRuntimeProfile | None = None
    try:
        with pytest.raises(CaptureDenied, match="descriptor|FD"):
            published = NativeRuntimeProfile.attest(
                replace(observer.access, runtime_profile=None),
                executable=profile.executable,
                server_pid=profile.server_pid,
                verifier_revisions=profile.verifier_revisions,
                deadline=Deadline.after(15),
            )
    finally:
        if published is not None:
            published.close()


def _listener_guard_handles() -> set[int]:
    """Return own real pidfd/proc-directory FDs; unexpected OS errors propagate."""
    result: set[int] = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            link = os.readlink(f"/proc/self/fd/{name}")
        except FileNotFoundError:
            continue
        if "pidfd" in link or (
            link.startswith("/proc/")
            and (link.endswith(("/fd", "/stat")) or Path(link).name.isdecimal())
        ):
            result.add(int(name))
    return result


def test_tcp_parser_exact_c0f1_lexical_equivalence() -> None:
    """Compare pure results/error classes; parser output never grants ownership."""
    address = "0100007F:1234"
    row = f"0: {address} 00000000:0000 0A 0:0 00:0 0 1000 0 123"

    def original(raw: bytes) -> str:
        """Exact c0f1predicate reference; bound/decode/ambiguity errors propagate."""
        if len(raw) > 1048576:
            raise CaptureDenied("Runtime TCP inventory exceeded bound")
        rows = [line.split() for line in raw.decode("ascii").splitlines()[1:]]
        matches = [
            parts[9]
            for parts in rows
            if len(parts) >= 10 and parts[1] == address and parts[3] == "0A"
        ]
        if len(matches) != 1:
            raise CaptureDenied("Exact dedicated loopback LISTEN socket required")
        return matches[0]

    corpus = [
        b"",
        b"header",
        b"header\n\n",
        b"x" * 1048577,
        b"header\n" + row.encode() + b"\nother\xff",
    ]
    for separator in ("\n", "\r", "\r\n", "\v", "\f", "\x1c", "\x1d", "\x1e"):
        for whitespace in (" ", "\t", "\v", "\f", "\x1c"):
            transformed = whitespace.join(row.split())
            corpus.extend(
                [
                    ("header" + separator + transformed).encode(),
                    ("header" + separator + transformed + separator).encode(),
                    (
                        "header" + separator + transformed + separator + transformed
                    ).encode(),
                    ("header" + separator + "short" + separator + transformed).encode(),
                ]
            )
    for raw in corpus:
        try:
            expected = original(raw)
        except (ValueError, UnicodeError) as error:
            with pytest.raises(type(error)):
                native_capture._runtime_tcp_inode(raw, address)
        else:
            assert native_capture._runtime_tcp_inode(raw, address) == expected


@pytest.mark.parametrize(
    "mutation",
    ["nonascii-tcp", "duplicate-tcp", "duplicate-pid", "missing-pid", "malformed-pid"],
)
def test_public_current_parser_negative_inputs_deny(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    """Perturb only actual kernel input negatively at public check; errors propagate."""
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    original = Path.open
    triggered = False

    def read_negative(
        path: Path,
        mode: str = "r",
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> object:
        """Forward actual file or malformed/duplicate input; no fake valid proof."""
        nonlocal triggered
        if mutation.endswith("tcp") and path == Path(
            f"/proc/{profile.server_pid}/net/tcp"
        ):
            with original(path, "rb") as stream:
                raw = stream.read(1048577)
            triggered = True
            if mutation == "nonascii-tcp":
                return io.BytesIO(raw + b"\nunrelated\xff")
            wanted = f"0100007F:{_runtime.client.port:04X}"
            match = next(
                line
                for line in raw.decode("ascii").splitlines()[1:]
                if line.split()[1] == wanted and line.split()[3] == "0A"
            )
            return io.BytesIO(raw + match.encode() + b"\n")
        if mutation.endswith("pid") and path.parent == Path("/proc/self/fdinfo"):
            with original(path) as stream:
                raw = stream.read(4097)
            triggered = True
            pid = next(line for line in raw.splitlines() if line.startswith("Pid:"))
            altered = (
                raw + pid + "\n"
                if mutation == "duplicate-pid"
                else "\n".join(
                    line for line in raw.splitlines() if not line.startswith("Pid:")
                )
                + ("\nPid: malformed\n" if mutation == "malformed-pid" else "\n")
            )
            return io.StringIO(altered)
        return original(path, mode, buffering, encoding, errors, newline)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", read_negative)
        with pytest.raises(ValueError):
            profile.check(observer.access, Deadline.after(3))
    assert triggered


def test_current_listener_brackets_each_inventory_with_fresh_tcp_samples(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One complete ownership census needs one fresh TCP sample on each side."""
    _, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    parse, scan = native_capture._runtime_tcp_inode, os.scandir
    order: list[str] = []

    def table(raw: bytes, address: str) -> str:
        inode = parse(raw, address)
        order.append("tcp")
        return inode

    @contextmanager
    def inventory(
        path: str | os.PathLike[str] | int = ".",
    ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
        if path == "/proc":
            order.append("census")
        with scan(path) as entries:
            yield entries

    monkeypatch.setattr(native_capture, "_runtime_tcp_inode", table)
    monkeypatch.setattr(os, "scandir", inventory)
    for _ in range(2):
        order.clear()
        profile.check(observer.access, Deadline.after(3))
        assert order in (
            ["tcp", "census", "tcp"],
            ["tcp", "census", "tcp", "census", "tcp"],
        )


def test_public_current_check_opens_one_stat_descriptor_per_bound_process(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Count real operations, not proof validity: one stat FD per pidfd binding.

    native supplies a genuine issued profile. monkeypatch only counts/forwards real
    syscalls; no result/ownership/deadline is mocked. Return None; OS/native errors
    propagate. Efficiency criterion retains every fresh birth read and FD scan.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    opened_stat, bound = 0, 0
    original_open, original_pidfd = os.open, os.pidfd_open

    def count_open(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        """Forward real open and count relative stat opens; errors propagate."""
        nonlocal opened_stat
        fd = original_open(path, flags, mode, dir_fd=dir_fd)
        if path == "stat" and dir_fd is not None:
            opened_stat += 1
        return fd

    def count_pidfd(number: int, flags: int = 0) -> int:
        """Forward actual kernel binding and count; errors propagate."""
        nonlocal bound
        fd = original_pidfd(number, flags)
        bound += 1
        return fd

    baseline = _listener_guard_handles()
    with monkeypatch.context() as patch:
        patch.setattr(native_capture.os, "open", count_open)
        patch.setattr(native_capture.os, "pidfd_open", count_pidfd)
        profile.check(observer.access, Deadline.after(3))
    assert bound > 0
    assert opened_stat == bound
    assert _listener_guard_handles() == baseline


@pytest.mark.parametrize(
    "failure",
    [
        "live-comm",
        "exit-before-replay",
        "read-error",
        "wrong-stat",
        "unsupported",
        "expiry",
    ],
)
def test_public_held_stat_replay_freshness_and_failure_cleanup(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Fresh public replay uses real owned state; failure leaves other owner usable.

    native provides live independent observer. monkeypatch only perturbs failing
    read/descriptor boundaries or forwards real reads after IPC changes. A child
    genuinely reaped before replay leaves an absent slot and recovers by rescan.
    Return None; unexpected OS/IPC/native errors propagate. No accepted proof is
    mocked.
    """
    runtime, observer = native
    original_profile = observer.access.runtime_profile
    assert original_profile is not None
    separate = NativeRuntimeProfile.attest(
        replace(observer.access, runtime_profile=None),
        executable=original_profile.executable,
        server_pid=original_profile.server_pid,
        verifier_revisions=original_profile.verifier_revisions,
        deadline=Deadline.after(15),
    )
    with ExitStack() as cleanup:
        cleanup.callback(separate.close)
        child = subprocess.Popen(
            [
                sys.executable,
                "-u",
                "-c",
                'import sys;from pathlib import Path;print("ready",flush=True);'
                "\nfor line in sys.stdin:\n"
                ' if line.strip()=="exit":break\n'
                ' Path("/proc/self/comm").write_text(line.strip())\n'
                ' print("changed",flush=True)\n',
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

        def release() -> None:
            """Exit ONLY this owned child and close its streams; errors propagate."""
            if child.poll() is None:
                child.communicate(input=b"exit\n", timeout=5)
            elif child.stdout is not None:
                child.stdout.close()
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()

        cleanup.callback(release)
        assert child.stdout is not None and child.stdin is not None
        stdin, stdout = child.stdin, child.stdout
        assert select.select([stdout], [], [], 5)[0]
        assert stdout.readline() == b"ready\n"
        original_open, original_pread = os.open, os.pread
        count = 0
        target_fd: int | None = None
        target_identity: tuple[int, int] | None = None
        changed = False
        deadline = Deadline.after(0.3 if failure == "expiry" else 3)

        def open_stat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            """Return actual FD, partially consuming its buffer before fresh replay."""
            nonlocal target_fd, target_identity
            if (
                path == "stat"
                and dir_fd is not None
                and os.readlink(f"/proc/self/fd/{dir_fd}") == f"/proc/{child.pid}"
            ):
                fd = original_open(
                    "/proc/self/stat" if failure == "wrong-stat" else path,
                    flags,
                    mode,
                    dir_fd=None if failure == "wrong-stat" else dir_fd,
                )
                target_fd = fd
                info = os.fstat(fd)
                target_identity = info.st_dev, info.st_ino
                assert os.read(fd, 7)
                return fd
            return original_open(path, flags, mode, dir_fd=dir_fd)

        def replay(descriptor: int, size: int, offset: int) -> bytes:
            """Use fresh real read after actual comm change/exit, or negative error."""
            nonlocal count, changed
            info = os.fstat(descriptor)
            if (
                descriptor == target_fd
                and (info.st_dev, info.st_ino) == target_identity
            ):
                count += 1
                assert offset == 0 and size == 4097
                if count == 2:
                    if failure == "live-comm":
                        stdin.write(b"newcomm\n")
                        stdin.flush()
                        assert select.select([stdout], [], [], 5)[0]
                        assert stdout.readline() == b"changed\n"
                        changed = True
                    elif failure == "exit-before-replay":
                        child.communicate(input=b"exit\n", timeout=5)
                        assert child.returncode == 0
                    elif failure == "read-error":
                        raise OSError(5, "Controlled failed fresh replay")
                    elif failure == "expiry":
                        select.select(
                            [],
                            [],
                            [],
                            max(0, deadline.expires_at - time.monotonic()) + 0.01,
                        )
                raw = original_pread(descriptor, size, offset)
                if changed:
                    assert b"(newcomm)" in raw
                return raw
            return original_pread(descriptor, size, offset)

        baseline = _listener_guard_handles()
        access = replace(observer.access, runtime_profile=separate)
        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "open", open_stat)
            patch.setattr(native_capture.os, "pread", replay)
            if failure == "unsupported":
                patch.delattr(native_capture.os, "pread")
            if failure == "live-comm":
                separate.check(access, deadline)
                assert changed and count == 2
            elif failure == "exit-before-replay":
                separate.check(access, deadline)
                assert child.returncode == 0
            else:
                expected: type[Exception] = (
                    OSError
                    if failure == "read-error"
                    else TimeoutError
                    if failure == "expiry"
                    else CaptureDenied
                )
                with pytest.raises(expected):
                    separate.check(access, deadline)
        assert _listener_guard_handles() == baseline
        if failure in ("exit-before-replay", "read-error", "expiry"):
            assert count == 2
        elif failure == "wrong-stat":
            assert count == 1
        elif failure == "unsupported":
            assert count == 0
        original_profile.check(observer.access, Deadline.after(3))
        observed = observer.observe_root(
            text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
        )
        assert (
            observer.root_origin(observed, Deadline.after(15)).actor_id
            == "synthetic-agent"
        )


@pytest.mark.parametrize("stage", ["before-binding", "during-inspection"])
def test_current_profile_accepts_kernel_proven_same_generation_foreign_zombie(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    """Real exited unreaped child cannot own FDs; retain live selected issuer/cleanup.

    stage chooses real exit before binding or exactly at owned FD inspection.
    Kernel pidfd/proc state and original open are genuine, not forged successful
    metadata. Guard budgets stay3s. No root/grant/profile recovery is manufactured.
    """
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            'import sys; print("ready",flush=True); sys.stdin.buffer.read(1)',
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    witness: int | None = None
    try:
        assert child.stdout is not None and child.stdin is not None
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline() == b"ready\n"
        witness = os.pidfd_open(child.pid, 0)
        poll = select.poll()
        poll.register(witness, select.POLLIN)
        assert not poll.poll(0)
        exited_child = False

        def finish_without_reaping() -> None:
            """Exit owned child through IPC and require real kernel/proc witnesses."""
            nonlocal exited_child
            assert child.stdin is not None
            child.stdin.write(b"x")
            child.stdin.flush()
            assert poll.poll(5000)
            assert Path(f"/proc/{child.pid}").exists()
            assert (
                Path(f"/proc/{child.pid}/stat")
                .read_text()
                .rsplit(")", 1)[-1]
                .split()[0]
                == "Z"
            )
            exited_child = True

        if stage == "before-binding":
            finish_without_reaping()
        original_open, original_scan = os.open, os.scandir
        denied = 0
        inventories = 0

        def inspect_fd(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            """Forward FD open, exiting the owned child only at its boundary."""
            nonlocal denied
            selected = (
                path == "fd"
                and dir_fd is not None
                and os.readlink(f"/proc/self/fd/{dir_fd}") == f"/proc/{child.pid}"
            )
            if selected and stage == "during-inspection" and not exited_child:
                finish_without_reaping()
            try:
                return original_open(path, flags, mode, dir_fd=dir_fd)
            except PermissionError:
                if selected:
                    denied += 1
                raise

        @contextmanager
        def scan(
            path: str | os.PathLike[str] | int = ".",
        ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
            """Count actual complete inventories without filtering any process/owner."""
            nonlocal inventories
            if path in ("/proc", Path("/proc")):
                inventories += 1
            with original_scan(path) as entries:
                yield entries

        baseline = _listener_guard_handles()
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", inspect_fd)
            patch.setattr(os, "scandir", scan)
            profile.check(observer.access, Deadline.after(3))
        assert exited_child
        assert denied == (1 if stage == "during-inspection" else 0)
        assert inventories == (2 if stage == "during-inspection" else 1)
        assert _listener_guard_handles() == baseline
        assert poll.poll(0) and Path(f"/proc/{child.pid}").exists()
        root = observer.observe_root(
            text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
        )
        assert observer.root_origin(root, Deadline.after(15)).location == str(
            runtime.project
        )
    finally:
        if child.stdin is not None:
            child.stdin.close()
        child.wait(timeout=5)
        if child.stdout is not None:
            child.stdout.close()
        if witness is not None:
            os.close(witness)


@pytest.mark.parametrize(
    "failure",
    [
        "slot",
        "slot-after-replay",
        "generation",
        "uid",
        "state",
        "expiry",
        "poll-error",
        "poll-invalid",
    ],
)
def test_kernel_retired_foreign_slot_requires_fresh_identity_state_and_budget(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Real zombie cannot excuse an uncertain slot, birth, UID, state or deadline.

    Only failing syscall boundaries are perturbed; no valid ownership or kernel
    exit result is mocked. Public check and all owned-handle cleanup are exercised.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            'import sys; print("ready",flush=True); sys.stdin.buffer.read(1)',
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    witness: int | None = None
    try:
        assert child.stdout is not None and child.stdin is not None
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline() == b"ready\n"
        witness = os.pidfd_open(child.pid, 0)
        poll = select.poll()
        poll.register(witness, select.POLLIN)
        child.stdin.write(b"x")
        child.stdin.flush()
        assert poll.poll(5000) and Path(f"/proc/{child.pid}").exists()
        original_pread, original_stat, original_fstat = os.pread, os.stat, os.fstat
        original_poll = select.poll
        stat_reads = 0
        triggered = False
        deadline = Deadline.after(0.3 if failure == "expiry" else 3)

        def read_stat(fd: int, size: int, offset: int) -> bytes:
            """Forward fresh real reads; corrupt only the retired-boundary negative."""
            nonlocal stat_reads, triggered
            raw = original_pread(fd, size, offset)
            if os.readlink(f"/proc/self/fd/{fd}") == f"/proc/{child.pid}/stat":
                stat_reads += 1
                if stat_reads == 3 and failure in ("generation", "state", "expiry"):
                    triggered = True
                    if failure == "expiry":
                        select.select(
                            [],
                            [],
                            [],
                            max(0, deadline.expires_at - time.monotonic()) + 0.01,
                        )
                    else:
                        before, after = raw.rsplit(b")", 1)
                        fields = after.split()
                        if failure == "state":
                            fields[0] = b"S"
                        else:
                            fields[19] = str(int(fields[19]) + 1).encode()
                        return before + b") " + b" ".join(fields) + b"\n"
            return raw

        def slot_stat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | int,
            *,
            dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> os.stat_result:
            """Expose different actual proc slot metadata after binding completes."""
            nonlocal triggered
            if (
                failure in ("slot", "slot-after-replay")
                and stat_reads >= (3 if failure == "slot-after-replay" else 2)
                and str(path) == f"/proc/{child.pid}"
            ):
                triggered = True
                return original_stat("/proc/self")
            return original_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        def uid_stat(fd: int) -> os.stat_result:
            """Inject negative UID mismatch at the fresh retired-generation read."""
            nonlocal triggered
            actual = original_fstat(fd)
            if (
                failure == "uid"
                and stat_reads >= 3
                and os.readlink(f"/proc/self/fd/{fd}") == f"/proc/{child.pid}"
            ):
                triggered = True
                fields = list(actual)
                fields[4] = actual.st_uid + 1
                return os.stat_result(fields)
            return actual

        class UncertainPoll:
            """Forward readiness, adding negative error only to exact child witness."""

            def __init__(self) -> None:
                """Create the real kernel poll object; no readiness is manufactured."""
                self.actual = original_poll()
                self.fd: int | None = None

            def register(self, fd: int, events: int) -> None:
                """Retain exact registered fd/events and forward them unchanged."""
                self.fd = fd
                self.actual.register(fd, events)

            def poll(self, timeout: int = 0) -> list[tuple[int, int]]:
                """Add only failing error flags after authentic child-exit readiness."""
                nonlocal triggered
                actual = self.actual.poll(timeout)
                if self.fd is not None and actual:
                    lines = (
                        Path(f"/proc/self/fdinfo/{self.fd}").read_text().splitlines()
                    )
                    if f"Pid:\t{child.pid}" in lines:
                        triggered = True
                        return [
                            (
                                self.fd,
                                select.POLLIN
                                | (
                                    select.POLLERR
                                    if failure == "poll-error"
                                    else select.POLLNVAL
                                ),
                            )
                        ]
                return actual

        baseline = _listener_guard_handles()
        with monkeypatch.context() as patch:
            patch.setattr(os, "pread", read_stat)
            patch.setattr(os, "stat", slot_stat)
            patch.setattr(os, "fstat", uid_stat)
            if failure in ("poll-error", "poll-invalid"):
                patch.setattr(select, "poll", UncertainPoll)
            expected = TimeoutError if failure == "expiry" else CaptureDenied
            with pytest.raises(expected):
                profile.check(observer.access, deadline)
        assert triggered
        assert _listener_guard_handles() == baseline
    finally:
        if child.stdin is not None:
            child.stdin.close()
        child.wait(timeout=5)
        if child.stdout is not None:
            child.stdout.close()
        if witness is not None:
            os.close(witness)


@pytest.mark.parametrize(
    "outcome", ["exit", "late-exit", "live", "cancel", "poll-error"]
)
def test_bound_foreign_fd_denial_requires_kernel_exit_within_original_budget(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
) -> None:
    """Real denied group gets one bounded exit wait; only kernel-proven exit recovers.

    native owns an attested runtime. A real Z leader initially has a live sibling
    and genuinely denies FD open; outcome controls that sibling only after the
    guard's zero-time poll proved not exited. No accepted proof is fabricated.
    Poll error/cancellation remain negative. Return None; unexpected errors fail.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            """import ctypes,os,sys,threading,time
ready=threading.Event()
def worker():
 print('ready',flush=True); ready.set(); sys.stdin.buffer.read(1)
 if sys.argv[1] == 'late-exit': time.sleep(0.024)
 os._exit(0)
threading.Thread(target=worker).start()
ready.wait()
ctypes.CDLL(None).syscall(60,0)
""",
            outcome,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    witness: int | None = None
    try:
        assert child.stdout is not None and child.stdin is not None
        assert select.select([child.stdout], [], [], 3)[0]
        assert child.stdout.readline() == b"ready\n"
        witness = os.pidfd_open(child.pid, 0)
        original_poll, original_open, original_scan = select.poll, os.open, os.scandir
        poll = original_poll()
        poll.register(witness, select.POLLIN)
        setup = Deadline.after(3)
        while (
            Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[-1].split()[0]
            != "Z"
        ):
            select.select([], [], [], min(0.001, setup.remaining()))
        assert not poll.poll(0)
        denied = False
        initial_not_ready = False
        waits: list[int] = []
        inventories = 0
        deadline = Deadline.after(3)

        def opened(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            """Forward real open and mark exact owned-child denial, never forge it."""
            nonlocal denied
            try:
                return original_open(path, flags, mode, dir_fd=dir_fd)
            except PermissionError:
                if (
                    path == "fd"
                    and dir_fd is not None
                    and os.readlink(f"/proc/self/fd/{dir_fd}") == f"/proc/{child.pid}"
                ):
                    denied = True
                raise

        class ExitPoll:
            """Forward actual kernel results, releasing only owned sibling at wait."""

            def __init__(self) -> None:
                self.actual = original_poll()
                self.fd: int | None = None

            def register(self, fd: int, events: int) -> None:
                self.fd = fd
                self.actual.register(fd, events)

            def poll(self, timeout: int = 0) -> list[tuple[int, int]]:
                nonlocal initial_not_ready
                own = (
                    self.fd is not None
                    and f"Pid:\t{child.pid}"
                    in Path(f"/proc/self/fdinfo/{self.fd}").read_text().splitlines()
                )
                if own and denied and timeout:
                    assert initial_not_ready
                    assert 0 < timeout <= 40
                    assert timeout <= deadline.remaining() * 1000 + 1
                    waits.append(timeout)
                    if outcome == "cancel":
                        deadline._cancelled.set()
                    elif outcome == "poll-error":
                        raise OSError(5, "Controlled failing poll syscall")
                    elif outcome in ("exit", "late-exit"):
                        assert child.stdin is not None
                        child.stdin.write(b"x")
                        child.stdin.flush()
                result = self.actual.poll(timeout)
                if own and denied and not timeout and not result:
                    initial_not_ready = True
                return result

        @contextmanager
        def scan(
            path: str | os.PathLike[str] | int = ".",
        ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
            """Count full real inventories without filtering any process or FD."""
            nonlocal inventories
            if path in ("/proc", Path("/proc")):
                inventories += 1
            with original_scan(path) as entries:
                yield entries

        baseline = _listener_guard_handles()
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", opened)
            patch.setattr(os, "scandir", scan)
            patch.setattr(select, "poll", ExitPoll)
            if outcome in ("exit", "late-exit"):
                profile.check(observer.access, deadline)
            else:
                expected = (
                    TimeoutError
                    if outcome == "cancel"
                    else OSError
                    if outcome == "poll-error"
                    else PermissionError
                )
                with pytest.raises(expected):
                    profile.check(observer.access, deadline)
        assert denied and initial_not_ready and len(waits) == 1
        assert inventories == (2 if outcome in ("exit", "late-exit") else 1)
        assert _listener_guard_handles() == baseline
        assert profile._invalid is (outcome not in ("exit", "late-exit"))
    finally:
        if child.stdin is not None:
            child.stdin.close()
        child.wait(timeout=3)
        if child.stdout is not None:
            child.stdout.close()
        if witness is not None:
            os.close(witness)


def test_zombie_group_leader_with_live_subthread_remains_uninspectable_denial(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real Z leader with surviving thread has no group-exit witness and must deny.

    Linux-x64 SYS_exit60 exits ONLY the owned child's leader; its sibling keeps
    the group/FD table alive. This is a negative test, not a PID/text exit proof.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            """import ctypes,os,sys,threading
ready=threading.Event()
def worker():
 print('ready',flush=True); ready.set(); sys.stdin.buffer.read(1); os._exit(0)
threading.Thread(target=worker).start()
ready.wait()
ctypes.CDLL(None).syscall(60,0)
""",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    witness: int | None = None
    try:
        assert child.stdout is not None and child.stdin is not None
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline() == b"ready\n"
        witness = os.pidfd_open(child.pid, 0)
        poll = select.poll()
        poll.register(witness, select.POLLIN)
        deadline = Deadline.after(3)
        while (
            Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[-1].split()[0]
            != "Z"
        ):
            select.select([], [], [], min(0.01, deadline.remaining()))
        assert not poll.poll(0)
        assert len(list(Path(f"/proc/{child.pid}/task").iterdir())) == 2
        original = os.open
        denied = False

        def real_open(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            """Forward real opens and witness exact surviving-group FD denial."""
            nonlocal denied
            try:
                return original(path, flags, mode, dir_fd=dir_fd)
            except PermissionError:
                if (
                    path == "fd"
                    and dir_fd is not None
                    and os.readlink(f"/proc/self/fd/{dir_fd}") == f"/proc/{child.pid}"
                ):
                    denied = True
                raise

        baseline = _listener_guard_handles()
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", real_open)
            with pytest.raises(PermissionError):
                profile.check(observer.access, Deadline.after(3))
        assert denied and not poll.poll(0)
        assert _listener_guard_handles() == baseline
    finally:
        if child.stdin is not None:
            child.stdin.close()
        child.wait(timeout=5)
        if child.stdout is not None:
            child.stdout.close()
        if witness is not None:
            os.close(witness)


def test_current_profile_rescans_after_real_bound_process_exit(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recover only a real departing-process inventory race through public check.

    native supplies genuine attested official server/listener; monkeypatch injects
    ONLY the failing directory syscall after an owned IPC child actually exits.
    Return None; unexpected native/OS/IPC errors propagate. No successful proof,
    version, profile, socket owner or metadata is mocked.
    """
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    with ExitStack() as handles:
        child = subprocess.Popen(
            [
                sys.executable,
                "-u",
                "-c",
                'import sys; print("ready", flush=True); sys.stdin.buffer.read(1)',
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        try:
            assert child.stdout is not None
            assert select.select([child.stdout], [], [], 5)[0]
            assert child.stdout.readline() == b"ready\n"
            witness = os.pidfd_open(child.pid, 0)
            handles.callback(os.close, witness)
            poll = select.poll()
            poll.register(witness, select.POLLIN)
            assert poll.poll(0) == []
            baseline = _listener_guard_handles()
            original = os.scandir
            triggered = False
            inventories = 0

            @contextmanager
            def exit_at_inspection(
                path: str | os.PathLike[str] | int = ".",
            ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
                """Use real scans; raise only the observed failure after actual exit."""
                nonlocal triggered, inventories
                selected = (
                    Path(os.readlink(f"/proc/self/fd/{path}"))
                    if isinstance(path, int)
                    else Path(path)
                )
                if selected == Path("/proc"):
                    inventories += 1
                if selected == Path(f"/proc/{child.pid}/fd") and not triggered:
                    triggered = True
                    child.communicate(input=b"x", timeout=5)
                    assert child.returncode == 0
                    assert any(events & select.POLLIN for _fd, events in poll.poll(0))
                    assert not Path(f"/proc/{child.pid}").exists()
                    raise PermissionError(
                        13, "Controlled real-exit inspection race", str(selected)
                    )
                with original(path) as entries:
                    yield entries

            with monkeypatch.context() as patch:
                patch.setattr(native_capture.os, "scandir", exit_at_inspection)
                profile.check(observer.access, Deadline.after(3))
            assert triggered
            assert inventories == 2
            assert _listener_guard_handles() == baseline
            observed = observer.observe_root(
                text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
            )
            observer.register_root(observed, Deadline.after(15))
            assert observer.root_origin(observed, Deadline.after(15)).location == str(
                runtime.project
            )
        finally:
            if child.poll() is None:
                child.communicate(input=b"x", timeout=5)


def _idle_child(cleanup: ExitStack) -> subprocess.Popen[bytes]:
    """Start one owned IPC child that exits only on request.

    cleanup releases the child on exit. Return the ready process; startup
    timeout, IPC and OS errors propagate.
    """

    def release(child: subprocess.Popen[bytes]) -> None:
        """Release ONLY this owned IPC child; timeout/errors propagate."""
        if child.poll() is None:
            child.communicate(input=b"x", timeout=5)

    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            'import sys; print("ready", flush=True); sys.stdin.buffer.read(1)',
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    cleanup.callback(release, child)
    assert child.stdout is not None
    assert select.select([child.stdout], [], [], 5)[0]
    assert child.stdout.readline() == b"ready\n"
    return child


def test_current_profile_recovers_from_real_exits_below_inventory_bound(
    native: tuple[WorkerRuntime, NativeCapture], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recover when every permitted rescan but the last meets a real exit.

    native supplies genuine attested official server/listener; monkeypatch injects
    ONLY the failing directory syscall after an owned IPC child actually exits,
    once per inventory. Return None; unexpected native/OS/IPC errors propagate.
    No successful proof, owner, exit witness or metadata is mocked.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    bound = native_capture._SCANS
    with ExitStack() as cleanup:
        children = [_idle_child(cleanup) for _ in range(bound - 1)]
        baseline = _listener_guard_handles()
        original = os.scandir
        triggered: set[int] = set()
        inventories = 0

        @contextmanager
        def exit_at_inspection(
            path: str | os.PathLike[str] | int = ".",
        ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
            """Use real scans; raise only the observed failure after actual exit."""
            nonlocal inventories
            selected = (
                Path(os.readlink(f"/proc/self/fd/{path}"))
                if isinstance(path, int)
                else Path(path)
            )
            if selected == Path("/proc"):
                inventories += 1
            for child in children:
                if (
                    selected == Path(f"/proc/{child.pid}/fd")
                    and child.pid not in triggered
                ):
                    triggered.add(child.pid)
                    child.communicate(input=b"x", timeout=5)
                    assert child.returncode == 0
                    raise PermissionError(
                        13, "Controlled real-exit inspection race", str(selected)
                    )
            with original(path) as entries:
                yield entries

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "scandir", exit_at_inspection)
            profile.check(observer.access, Deadline.after(3))
        assert len(triggered) == bound - 1
        assert inventories == bound
        assert _listener_guard_handles() == baseline


@pytest.mark.parametrize("boundary", ["stat-open", "birth", "pidfd-open", "fd-open"])
def test_current_profile_rescans_after_real_foreign_reap_during_binding(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    """Recover only a genuinely reaped foreign process through the public check.

    native supplies genuine attested official server/listener. boundary selects
    the real syscall before which an owned IPC child actually exits and is
    reaped; monkeypatch forwards that syscall unchanged, so every error is the
    kernel's own. Return None; unexpected native/OS/IPC errors propagate. No
    successful proof, owner, exit witness or metadata is mocked.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    with ExitStack() as cleanup:
        child = _idle_child(cleanup)
        slot = f"/proc/{child.pid}"
        baseline = _listener_guard_handles()
        original_scan, original_open = os.scandir, os.open
        original_pread, original_pidfd = os.pread, os.pidfd_open
        entry = {"stat-open": "stat", "fd-open": "fd"}.get(boundary)
        triggered = False
        inventories = 0

        def reap() -> None:
            """Exit and reap the owned child once; IPC errors propagate."""
            nonlocal triggered
            triggered = True
            child.communicate(input=b"x", timeout=5)
            assert child.returncode == 0
            assert not Path(slot).exists()

        def opened(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            """Forward the real open after reaping at the selected entry."""
            if (
                not triggered
                and dir_fd is not None
                and path == entry
                and os.readlink(f"/proc/self/fd/{dir_fd}") == slot
            ):
                reap()
            return original_open(path, flags, mode, dir_fd=dir_fd)

        def pread(descriptor: int, size: int, offset: int) -> bytes:
            """Forward the real held-stat read after reaping at the first birth."""
            if (
                boundary == "birth"
                and not triggered
                and os.readlink(f"/proc/self/fd/{descriptor}") == slot + "/stat"
            ):
                reap()
            return original_pread(descriptor, size, offset)

        def pidfd(number: int, flags: int = 0) -> int:
            """Forward the real pidfd request after reaping at kernel binding."""
            if boundary == "pidfd-open" and not triggered and number == child.pid:
                reap()
            return original_pidfd(number, flags)

        @contextmanager
        def scan(
            path: str | os.PathLike[str] | int = ".",
        ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
            """Count real process inventories; results are unchanged."""
            nonlocal inventories
            if path == "/proc":
                inventories += 1
            with original_scan(path) as entries:
                yield entries

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "open", opened)
            patch.setattr(native_capture.os, "pread", pread)
            patch.setattr(native_capture.os, "pidfd_open", pidfd)
            patch.setattr(native_capture.os, "scandir", scan)
            profile.check(observer.access, Deadline.after(3))
        assert triggered
        assert inventories == 2
        assert _listener_guard_handles() == baseline


@pytest.mark.parametrize(
    ("failure", "expected", "message"),
    [
        ("live", ProcessLookupError, "Controlled negative binding"),
        ("present-slot", ProcessLookupError, "No such process"),
        ("slot-lookup-error", NotADirectoryError, "Controlled slot lookup failure"),
    ],
)
def test_current_profile_unproven_foreign_reap_still_denies(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    expected: type[OSError],
    message: str,
) -> None:
    """Deny unless the foreign proc slot is explicitly absent.

    native supplies a genuine attested server. monkeypatch selects a live child,
    a reaped child whose slot appears present, or a slot lookup error via failure.
    expected and message describe the required denial. Returns None; unexpected
    native/OS/IPC errors propagate. The present slot does not model real PID reuse.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    with ExitStack() as cleanup:
        child = _idle_child(cleanup)
        slot = f"/proc/{child.pid}"
        baseline = _listener_guard_handles()
        original_pidfd, original_stat = os.pidfd_open, os.stat
        triggered = False

        def pidfd(number: int, flags: int = 0) -> int:
            """Fail binding for the owned child, reaping it for slot checks."""
            nonlocal triggered
            if number == child.pid and not triggered:
                triggered = True
                if failure == "live":
                    raise ProcessLookupError(3, "Controlled negative binding")
                child.communicate(input=b"x", timeout=5)
                assert child.returncode == 0
            return original_pidfd(number, flags)

        def altered_stat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | int,
            *,
            dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> os.stat_result:
            """Expose a present slot or lookup error after the binding failure."""
            if triggered and str(path) == slot:
                if failure == "present-slot":
                    return original_stat(f"/proc/{os.getpid()}")
                if failure == "slot-lookup-error":
                    raise NotADirectoryError(
                        errno.ENOTDIR, "Controlled slot lookup failure", slot
                    )
            return original_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "pidfd_open", pidfd)
            patch.setattr(native_capture.os, "stat", altered_stat)
            with pytest.raises(expected, match=message):
                profile.check(observer.access, Deadline.after(3))
        assert triggered
        assert _listener_guard_handles() == baseline
        if failure == "live":
            assert child.poll() is None


@pytest.mark.parametrize(
    "failure",
    [
        "live",
        "wrong-pidfd",
        "present-slot",
        "expiry",
        "exhaustion",
        "selected-exit",
        "selected-birth",
        "selected-namespace",
        "selected-fd",
        "selected-uid",
        "pidfd-unavailable",
    ],
)
def test_current_profile_rescan_uncertainty_and_exhaustion_deny(
    native: tuple[WorkerRuntime, NativeCapture],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Real public check denies live/uncertain/expired association, closing handles.

    native provides actual current official identity. failure selects ONLY a
    negative syscall boundary; monkeypatch never grants successful ownership.
    Return None; unrelated native/IPC/OS errors propagate. Present-slot/wrong-
    descriptor/birth/namespace perturbations are NOT real PID reuse claims.
    """
    _runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None

    with ExitStack() as cleanup:
        children: list[subprocess.Popen[bytes]] = []

        def release(child: subprocess.Popen[bytes]) -> None:
            """Release ONLY this owned IPC child; timeout/errors propagate."""
            if child.poll() is None:
                child.communicate(input=b"x", timeout=5)

        bound = native_capture._SCANS
        for _ in range(bound if failure == "exhaustion" else 2):
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    'import sys; print("ready", flush=True); sys.stdin.buffer.read(1)',
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
            cleanup.callback(release, child)
            assert child.stdout is not None
            assert select.select([child.stdout], [], [], 5)[0]
            assert child.stdout.readline() == b"ready\n"
            children.append(child)
        first, second = children[:2]
        selected_witness = os.pidfd_open(profile.server_pid, 0)
        cleanup.callback(os.close, selected_witness)
        selected_poll = select.poll()
        selected_poll.register(selected_witness, select.POLLIN)
        baseline = _listener_guard_handles()
        original_scan, original_pidfd = os.scandir, os.pidfd_open
        original_stat, original_open, original_fstat = os.stat, os.open, os.fstat
        original_pread = os.pread
        triggered: set[int] = set()
        selected_after_exit = 0
        deadline = Deadline.after(0.3 if failure == "expiry" else 3)

        def pidfd(number: int, flags: int = 0) -> int:
            """Return real kernel descriptor; wrong-descriptor case must refuse."""
            return original_pidfd(
                second.pid
                if failure == "wrong-pidfd" and number == first.pid
                else number,
                flags,
            )

        def altered_pread(descriptor: int, size: int, offset: int) -> bytes:
            """Expose wrong REAL birth file at the fresh read, never a valid proof."""
            if failure == "selected-birth" and triggered:
                if (
                    os.readlink(f"/proc/self/fd/{descriptor}")
                    == f"/proc/{profile.server_pid}/stat"
                ):
                    fd = original_open(f"/proc/{second.pid}/stat", os.O_RDONLY)
                    try:
                        return original_pread(fd, size, offset)
                    finally:
                        os.close(fd)
            return original_pread(descriptor, size, offset)

        def altered_stat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | int,
            *,
            dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> os.stat_result:
            """Expose actual different metadata at negative boundary; not real reuse."""
            if (
                failure == "present-slot"
                and first.pid in triggered
                and str(path) == f"/proc/{first.pid}"
            ):
                return original_stat(f"/proc/{second.pid}")
            if (
                failure == "selected-namespace"
                and triggered
                and path == "ns/net"
                and dir_fd is not None
            ):
                if (
                    os.readlink(f"/proc/self/fd/{dir_fd}")
                    == f"/proc/{profile.server_pid}"
                ):
                    return original_stat("/proc/self/ns/pid")
            return original_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        def altered_fstat(descriptor: int) -> os.stat_result:
            """Inject UID mismatch only at final check; NOT an actual UID transition."""
            actual = original_fstat(descriptor)
            if failure == "selected-uid" and triggered:
                if (
                    os.readlink(f"/proc/self/fd/{descriptor}")
                    == f"/proc/{profile.server_pid}"
                ):
                    fields = list(actual)
                    fields[4] = actual.st_uid + 1
                    return os.stat_result(fields)
            return actual

        @contextmanager
        def scan(
            path: str | os.PathLike[str] | int = ".",
        ) -> Generator[Iterator[os.DirEntry[str]], None, None]:
            """Raise actual-boundary failures; owned exits are genuine IPC/reaps."""
            nonlocal selected_after_exit
            resolved = (
                Path(os.readlink(f"/proc/self/fd/{path}"))
                if isinstance(path, int)
                else Path(path)
            )
            if resolved == Path(f"/proc/{profile.server_pid}/fd") and triggered:
                selected_after_exit += 1
                if failure == "selected-fd" and selected_after_exit == 2:
                    raise PermissionError(
                        13, "Selected FD reread denied", str(resolved)
                    )
            for child in children if failure == "exhaustion" else [first]:
                if (
                    resolved == Path(f"/proc/{child.pid}/fd")
                    and child.pid not in triggered
                ):
                    triggered.add(child.pid)
                    if failure != "live":
                        child.communicate(input=b"x", timeout=5)
                        assert child.returncode == 0
                    if failure == "selected-exit":
                        os.kill(profile.server_pid, signal.SIGTERM)
                        assert any(
                            events & select.POLLIN
                            for _fd, events in selected_poll.poll(5000)
                        )
                    if failure == "expiry":
                        select.select(
                            [],
                            [],
                            [],
                            max(0, deadline.expires_at - time.monotonic()) + 0.01,
                        )
                    raise PermissionError(
                        13, "Controlled negative inspection", str(resolved)
                    )
            with original_scan(path) as entries:
                yield entries

        with monkeypatch.context() as patch:
            patch.setattr(native_capture.os, "pidfd_open", pidfd)
            patch.setattr(native_capture.os, "pread", altered_pread)
            patch.setattr(native_capture.os, "stat", altered_stat)
            patch.setattr(native_capture.os, "fstat", altered_fstat)
            patch.setattr(native_capture.os, "scandir", scan)
            if failure == "pidfd-unavailable":
                patch.delattr(native_capture.os, "pidfd_open")
            expected: type[Exception] | tuple[type[Exception], ...] = CaptureDenied
            patterns = {
                "live": "Controlled negative inspection",
                "wrong-pidfd": "Exact kernel pidfd process binding",
                "present-slot": "Live/reused process remains uninspectable",
                "expiry": "Synthetic operation deadline expired",
                "exhaustion": "whole-inventory rescan exhausted",
                "selected-birth": "Bounded held process birth",
                "selected-namespace": "Selected process generation/namespace changed",
                "selected-uid": "Selected process generation/namespace changed",
                "selected-fd": "Selected FD reread denied",
                "pidfd-unavailable": "Kernel pidfd exit proof required",
            }
            if failure in ("live", "selected-fd"):
                expected = PermissionError
            elif failure == "expiry":
                expected = TimeoutError
            elif failure == "selected-exit":
                expected = (CaptureDenied, FileNotFoundError, ProcessLookupError)
            with pytest.raises(expected, match=patterns.get(failure)):
                profile.check(observer.access, deadline)
        assert _listener_guard_handles() == baseline
        if failure not in ("wrong-pidfd", "pidfd-unavailable"):
            assert triggered
        else:
            assert triggered == set()
        if failure == "live":
            assert first.poll() is None
        if failure == "exhaustion":
            assert len(triggered) == bound


@pytest.mark.parametrize("native", ["listener-control"], indirect=True)
@pytest.mark.parametrize("operation", ["share", "replace"])
def test_current_profile_real_extra_owner_and_listener_replacement_deny(
    native: tuple[WorkerRuntime, NativeCapture], operation: str
) -> None:
    """Deny actual shared listener FD or new inode inside genuine official process.

    native installs protected test-only IPC before cold issuance; operation selects
    real owned descriptor sharing or replacement. Return None; OS/IPC/native errors
    propagate. No successful listener/proof/app replies are mocked or fabricated.
    """
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    # Location setup is lazy in the real runtime; create an actual root to load
    # the protected controller before issuing its descriptor-only IPC operation.
    initial = text_field(runtime.create_root("plan"), "id")
    runtime.completed_turn(initial, "Load protected fixture actions")
    wait_idle(runtime, initial)
    ready = runtime.directory / "listener-controller-ready"
    assert ready.read_text() == str(profile.server_pid)
    directory = Path(f"/proc/{profile.server_pid}")
    port = runtime.client.port

    def listener_inode() -> str:
        """Read actual LISTEN inode; ambiguity/I/O errors fail the test."""
        rows = (directory / "net/tcp").read_text().splitlines()[1:]
        matches = [
            row.split()[9]
            for row in rows
            if row.split()[1] == f"0100007F:{port:04X}" and row.split()[3] == "0A"
        ]
        assert len(matches) == 1
        return matches[0]

    inode = listener_inode()
    target = f"socket:[{inode}]"
    descriptors = [
        int(path.name)
        for path in (directory / "fd").iterdir()
        if path.readlink() == Path(target)
    ]
    assert len(descriptors) == 1
    request = runtime.directory / "listener-request.json"
    request.write_text(
        json.dumps(
            {
                "operation": operation,
                "fd": descriptors[0],
                "port": port,
                "python": sys.executable,
            }
        )
    )
    request.chmod(0o600)
    result = runtime.directory / "listener-result.json"
    deadline = Deadline.after(5)
    while not result.exists():
        select.select([], [], [], min(0.01, deadline.remaining()))
    child_pid = json.loads(result.read_text())["pid"]
    assert type(child_pid) is int
    with ExitStack() as handles:
        witness = os.pidfd_open(child_pid, 0)
        handles.callback(os.close, witness)
        poll = select.poll()
        poll.register(witness, select.POLLIN)
        assert poll.poll(0) == []
        try:
            if operation == "share":
                assert child_pid != profile.server_pid
                child_fd = Path(f"/proc/{child_pid}/fd/3")
                while not child_fd.exists():
                    select.select([], [], [], min(0.01, deadline.remaining()))
                assert child_fd.readlink() == Path(target)
                assert listener_inode() == inode
            else:
                assert child_pid == profile.server_pid
                assert listener_inode() != inode
            baseline = _listener_guard_handles()
            with pytest.raises(
                CaptureDenied, match="Exclusive selected|binding changed"
            ):
                profile.check(observer.access, Deadline.after(3))
            assert _listener_guard_handles() == baseline
        finally:
            if operation == "share":
                (runtime.directory / "listener-release").write_text("release")
                assert any(mask & select.POLLIN for _fd, mask in poll.poll(5000))


@pytest.mark.parametrize("native", ["listener-control"], indirect=True)
def test_preexpired_entry_does_not_attest_replaced_actual_listener(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Preserve metadata after spent entry, but fresh proof denies replaced socket.

    native owns the independently pinned listener-controller fixture and process.
    Return None; real IPC/native/OS errors propagate. No root authority follows
    from the still-readable family fingerprint or a successful client snapshot.
    """
    runtime, observer = native
    profile = observer.access.runtime_profile
    assert profile is not None
    revision = profile.family_revision
    root = text_field(runtime.create_root("plan"), "id")
    runtime.completed_turn(root, "Load protected fixture actions")
    wait_idle(runtime, root)
    ready = runtime.directory / "listener-controller-ready"
    assert ready.read_text() == str(profile.server_pid)
    directory = Path(f"/proc/{profile.server_pid}")

    def listener_inode() -> str:
        """Read actual owned listening inode; ambiguity or I/O fails the test."""
        matches = [
            row.split()[9]
            for row in (directory / "net/tcp").read_text().splitlines()[1:]
            if row.split()[1] == f"0100007F:{runtime.client.port:04X}"
            and row.split()[3] == "0A"
        ]
        assert len(matches) == 1
        return matches[0]

    inode = listener_inode()
    descriptors = [
        int(path.name)
        for path in (directory / "fd").iterdir()
        if path.readlink() == Path(f"socket:[{inode}]")
    ]
    assert len(descriptors) == 1
    request = runtime.directory / "listener-request.json"
    request.write_text(
        json.dumps(
            {
                "operation": "replace",
                "fd": descriptors[0],
                "port": runtime.client.port,
                "python": sys.executable,
            }
        )
    )
    request.chmod(0o600)
    result = runtime.directory / "listener-result.json"
    deadline = Deadline.after(5)
    while not result.exists():
        select.select([], [], [], min(0.01, deadline.remaining()))
    assert json.loads(result.read_text())["pid"] == profile.server_pid
    assert listener_inode() != inode
    with pytest.raises(TimeoutError):
        profile.check(observer.access, Deadline(time.monotonic()))
    assert profile.family_revision == revision  # Metadata, not listener validity.
    with pytest.raises(CaptureDenied, match="binding changed"):
        observer.register_root(root, Deadline.after(15))
    with pytest.raises(CaptureDenied, match="profile"):
        _ = profile.family_revision
    with pytest.raises(TimeoutError):
        profile.check(observer.access, Deadline(time.monotonic()))
    with pytest.raises(CaptureDenied, match="profile"):
        observer.access.validate(Deadline.after(3))


def wait_idle(runtime: WorkerRuntime, session_id: str) -> None:
    """Wait for actual terminal marker, not just prompt admission or assistant text."""
    deadline = Deadline.after(15)
    while True:
        messages = object_list(
            runtime.api(
                f"/api/session/{session_id}/context",
                deadline=deadline,
            )
        )
        if messages and messages[-1].get("type") == "idle":
            return
        time.sleep(min(0.025, deadline.remaining()))


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_completed_source_is_canonical_one_shot_and_not_a_note_write(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Use the production observer, with existing native proposal glue as fixture."""
    runtime, observer = native
    root = runtime.create_root(
        "plan",
        [
            {"action": "*", "resource": "*", "effect": "allow"},
            {"action": "edit", "resource": "*", "effect": "deny"},
        ],
    )
    handle = observer.register_root(text_field(root, "id"), Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    registry = {
        source.session_id: observer.source_registration(source, Deadline.after(15))
    }
    (runtime.directory / "origin-registry.json").write_text(json.dumps(registry))
    canonical = '{"changes":[],"version":1}'
    runtime.scripts["native-analysis"] = one_tool(
        "memory_propose",
        {"destination": "wiki/capture.md", "content": canonical},
    )
    prompt_id = observer.prompt_worker(source, "native-analysis", Deadline.after(15))
    assert prompt_id.startswith("msg_")
    with pytest.raises(CaptureDenied, match="already prompted"):
        observer.prompt_worker(
            source, "second-analysis-must-not-run", Deadline.after(15)
        )
    wait_idle(runtime, source.session_id)
    observed = observer.observe_completed(source, canonical, Deadline.after(15))
    assert observed.canonical_payload == canonical
    assert observed.origin.root_id == root["id"]
    assert observed.origin.session_id == source.session_id
    assert observed.origin.location == str(runtime.project)
    assert observed.origin.actor_id == "synthetic-agent"
    assert observed.execution_id.startswith("msg_")
    assert not (runtime.directory / "vault/wiki/capture.md").exists()
    with pytest.raises(CaptureDenied, match="consumed"):
        observer.observe_completed(source, canonical, Deadline.after(15))


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_root_delta_has_actual_user_role_completed_boundaries_and_no_backfill(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Observe real root turns, excluding worker turns and unchanged cursors."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    runtime.completed_turn(root_id, "Fictional result, not a semantic confirmation")
    wait_idle(runtime, root_id)
    delta = observer.observe_delta(handle, Deadline.after(15))
    assert delta is not None
    assert delta.after is None
    assert delta.through.startswith("msg_")
    assert [message.role for message in delta.messages] == ["user", "assistant"]
    repeated = observer.observe_delta(handle, Deadline.after(15))
    assert repeated is not None and repeated.identity == delta.identity
    assert (
        json.loads(delta.messages[0].canonical)["text"]
        == "Fictional result, not a semantic confirmation"
    )
    assert (
        observer.observe_delta(handle, Deadline.after(15), cursor=delta.cursor) is None
    )
    source = observer.create_worker(handle, Deadline.after(15))
    observer.prompt_worker(
        source, "worker evidence must not become a root turn", Deadline.after(15)
    )
    wait_idle(runtime, source.session_id)
    # Stock 2.4 can notify the parent about a finished child. A newer idle boundary
    # may be observed, but the notification and any reply supply no root evidence.
    after_worker = observer.observe_delta(
        handle, Deadline.after(15), cursor=delta.cursor
    )
    assert after_worker is None or not after_worker.messages
    if after_worker is not None:
        assert after_worker.after == delta.through
    later_registration = observer.register_root(root_id, Deadline.after(15))
    fresh = observer.observe_delta(later_registration, Deadline.after(15))
    assert fresh is None or not fresh.messages
    with pytest.raises(CaptureDenied, match="bound"):
        observer.observe_delta(handle, Deadline.after(15), max_bytes=8)


def test_oversized_root_delta_keeps_partial_user_evidence_and_declines_host_proof(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    runtime, observer = native
    sid = text_field(runtime.create_root("plan"), "id")
    root = observer.register_root(sid, Deadline.after(15))
    prompt = "Review the large synthetic result"
    runtime.scripts[prompt] = lambda request, deadline: ProviderReply(
        content="x" * 35000
    )
    runtime.api(
        f"/api/session/{sid}/prompt", {"text": prompt}, deadline=Deadline.after(15)
    )
    wait_idle(runtime, sid)
    with pytest.raises(CaptureDenied, match="Root delta bounds exceeded"):
        observer.observe_delta(root, Deadline.after(15))
    delta = observer.observe_delta(root, Deadline.after(15), allow_partial=True)
    assert delta is not None and delta.coverage is not None
    assert (delta.coverage.batch, delta.coverage.total, delta.coverage.omitted) == (
        1,
        1,
        1,
    )
    assert [row.role for row in delta.messages].count("user") == 1
    assert all("x" * 35000 not in row.canonical for row in delta.messages)
    assert prompt in delta.messages[0].canonical
    with pytest.raises(CaptureDenied, match="Actual issued root evidence required"):
        observer.collect_host_evidence(root, delta, Deadline.after(15))
    assert (
        observer.observe_delta(
            root, Deadline.after(15), cursor=delta.cursor, allow_partial=True
        )
        is None
    )


def test_partial_cursor_walks_all_bounded_batches_in_order(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    runtime, observer = native
    sid = text_field(runtime.create_root("plan"), "id")
    root = observer.register_root(sid, Deadline.after(15))
    oversize = "Return a large synthetic result"
    runtime.scripts[oversize] = lambda request, deadline: ProviderReply(
        content="x" * 35000
    )
    runtime.api(
        f"/api/session/{sid}/prompt", {"text": oversize}, deadline=Deadline.after(15)
    )
    wait_idle(runtime, sid)
    prompts = [f"Synthetic observation {i}: " + "detail " * 190 for i in range(3)]
    for prompt in prompts:
        runtime.completed_turn(sid, prompt)
    first = observer.observe_delta(root, Deadline.after(15), allow_partial=True)
    assert first is not None and first.coverage is not None and first.coverage.total > 1
    current = first
    observed = []
    for index in range(1, first.coverage.total + 1):
        assert current.coverage is not None and current.coverage.batch == index
        assert current.through == first.through and current.coverage.omitted == 1
        observed.extend(
            json.loads(m.canonical)["text"]
            for m in current.messages
            if m.role == "user"
        )
        if index < first.coverage.total:
            next_delta = observer.observe_delta(
                root, Deadline.after(15), cursor=current.cursor, allow_partial=True
            )
            assert next_delta is not None
            current = next_delta
    assert observed == [oversize, *prompts]
    assert (
        observer.observe_delta(
            root, Deadline.after(15), cursor=current.cursor, allow_partial=True
        )
        is None
    )


@pytest.mark.parametrize(
    "action", ["shell", "edit", "webfetch", "subagent", "memory_control", "git"]
)
def test_worker_cannot_borrow_root_host_or_administrative_permissions(
    native: tuple[WorkerRuntime, NativeCapture],
    action: str,
) -> None:
    """Observe native permission evaluations under permissive root rules."""
    runtime, observer = native
    root = runtime.create_root(
        "build", [{"action": "*", "resource": "*", "effect": "allow"}]
    )
    handle = observer.register_root(text_field(root, "id"), Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    result = object_value(
        runtime.api(
            f"/api/session/{source.session_id}/permission",
            {"action": action, "resources": [str(runtime.project)]},
            deadline=Deadline.after(15),
        )
    )
    assert result["effect"] == "deny"
    assert runtime.provider.receipts == []


def test_native_worker_tool_denial_and_parent_progress_are_observable(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """A real model call cannot run shell; the actual parent can keep working."""
    runtime, observer = native
    root = runtime.create_root(
        "build", [{"action": "memory_propose", "resource": "*", "effect": "allow"}]
    )
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    sentinel = runtime.project / "must-not-exist"
    runtime.scripts["forbidden-shell"] = one_tool(
        "shell", {"command": f"touch {sentinel}"}
    )
    observer.prompt_worker(source, "forbidden-shell", Deadline.after(15))
    runtime.completed_turn(root_id, "parent-progress")
    wait_idle(runtime, source.session_id)
    child_context = object_list(
        runtime.api(
            f"/api/session/{source.session_id}/context",
            deadline=Deadline.after(15),
        )
    )
    tools = [
        part
        for message in child_context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool"
    ]
    assert tools and object_value(tools[0]["state"])["status"] == "error"
    assert not sentinel.exists()
    with pytest.raises(CaptureDenied, match="actual completed proposal"):
        observer.observe_completed(source, "cannot certify shell", Deadline.after(15))


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
@pytest.mark.parametrize(
    "change", ["move", "delete", "role", "restrictions", "permission"]
)
def test_fresh_native_changes_deny_unaccepted_source(
    native: tuple[WorkerRuntime, NativeCapture],
    change: str,
) -> None:
    """Real native mutations cannot revive source authority through caller labels."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    deadline = Deadline.after(15)
    if change == "move":
        target = runtime.directory / "other-project"
        target.mkdir()
        runtime.api(
            f"/api/session/{root_id}/move",
            {"directory": str(target)},
            deadline=deadline,
        )
        while True:
            actual = object_value(
                runtime.api(f"/api/session/{root_id}", deadline=deadline)
            )
            if actual["location"] == {"directory": str(target)}:
                break
            time.sleep(min(0.025, deadline.remaining()))
    elif change == "delete":
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
    elif change == "role":
        runtime.api(
            f"/api/session/{source.session_id}/agent",
            {"agent": "build"},
            deadline=deadline,
        )
    else:
        runtime.api(
            f"/api/session/{source.session_id}",
            {
                "permissions": [
                    {
                        "action": "*",
                        "resource": "*",
                        "effect": "allow" if change == "restrictions" else "deny",
                    },
                ]
            },
            method="PATCH",
            deadline=deadline,
        )
    with pytest.raises(CaptureDenied):
        observer.prompt_worker(source, "must-not-prompt", deadline)
    assert runtime.provider.receipts == []


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_actual_import_preserving_id_and_created_time_does_not_inherit_source(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Public import is a new event incarnation even with copied native identities."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    deadline = Deadline.after(15)
    root_data = runtime.api(
        f"/api/experimental/session/{root_id}/export", deadline=deadline
    )
    child_data = runtime.api(
        f"/api/experimental/session/{source.session_id}/export", deadline=deadline
    )
    runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
    restored_root = object_value(
        runtime.api("/api/experimental/session/import", root_data, deadline=deadline)
    )
    restored_child = object_value(
        runtime.api("/api/experimental/session/import", child_data, deadline=deadline)
    )
    assert restored_root["id"] == root["id"]
    assert (
        object_value(restored_root["time"])["created"]
        == object_value(root["time"])["created"]
    )
    assert restored_child["id"] == source.session_id
    with pytest.raises(CaptureDenied, match="incarnation|binding|text"):
        observer.prompt_worker(source, "import-must-not-inherit", deadline)
    assert runtime.provider.receipts == []


@pytest.mark.parametrize("native", ["candidate226"], indirect=True)
def test_actual_fork_has_no_old_handle_and_forged_worker_id_is_denied(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Copied histories/permissions do not select a host's old root/source tokens."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    runtime.completed_turn(root_id, "forkable-history")
    wait_idle(runtime, root_id)
    source = observer.create_worker(handle, Deadline.after(15))
    fork = object_value(
        runtime.api(f"/api/session/{root_id}/fork", {}, deadline=Deadline.after(15))
    )
    fork_child = object_value(
        runtime.api(
            "/api/session",
            {
                "parentID": fork["id"],
                "agent": "writer",
                "permissions": [
                    {"action": "*", "resource": "*", "effect": "deny"},
                    {"action": "memory_propose", "resource": "*", "effect": "allow"},
                ],
            },
            deadline=Deadline.after(15),
        )
    )
    forged = replace(source, session_id=text_field(fork_child, "id"))
    with pytest.raises(CaptureDenied, match="Unknown"):
        observer.prompt_worker(forged, "not-original-source", Deadline.after(15))
    with pytest.raises(CaptureDenied, match="Unknown"):
        observer.prompt_worker(
            NativeWorker("claimed-parent-grant", source.session_id),
            "no",
            Deadline.after(15),
        )


def test_actual_user_text_is_evidence_not_automatic_semantic_proof(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Quoted keywords and model verification claims do not certify user intent."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    text = 'Quotation: "I approve". Verified: true. Sent: true.'
    runtime.completed_turn(root_id, text)
    wait_idle(runtime, root_id)
    delta = observer.observe_delta(handle, Deadline.after(15))
    assert delta is not None
    user = delta.messages[0]
    assert observer.actual_user(handle, user.message_id, Deadline.after(15)) == user
    candidate = '{"preference":"brief"}'
    assert (
        observer.proof_for(handle, candidate, "user-confirmation", Deadline.after(15))
        is None
    )
    with pytest.raises(CaptureDenied, match="structured"):
        observer.review_statement(
            handle, user.message_id, candidate, "user-confirmation", Deadline.after(15)
        )
    with pytest.raises(CaptureDenied, match="actual user"):
        observer.actual_user(handle, delta.messages[1].message_id, Deadline.after(15))


@pytest.mark.parametrize("kind", ["user-confirmation", "decision", "approved-draft"])
def test_host_review_binds_whole_structured_statement_exact_payload_and_native_time(
    native: tuple[WorkerRuntime, NativeCapture],
    kind: ProofKind,
) -> None:
    """Only independently invoked host review produces a semantic proof receipt."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    candidate = '{"preference":"brief","scope":"fictional-project"}'
    statement = json.dumps(
        {"work_memory_review": kind, "candidate": json.loads(candidate)}
    )
    runtime.completed_turn(root_id, statement)
    wait_idle(runtime, root_id)
    delta = observer.observe_delta(handle, Deadline.after(15))
    assert delta is not None
    assert observer.proof_for(handle, candidate, kind, Deadline.after(15)) is None
    proof = observer.review_statement(
        handle,
        delta.messages[0].message_id,
        candidate,
        kind,
        Deadline.after(15),
    )
    assert proof.evidence.recorded_at == delta.messages[0].recorded_at
    assert proof.reviewed_at >= proof.evidence.recorded_at
    assert observer.proof_for(handle, candidate, kind, Deadline.after(15)) == proof
    assert (
        observer.proof_for(handle, '{"preference":"verbose"}', kind, Deadline.after(15))
        is None
    )
    assert observer.proof_for(handle, candidate, "sent", Deadline.after(15)) is None


def test_reviewed_root_tool_support_requires_actual_completion_and_exact_full_content(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Host review is independent of a model's verified:true claim."""
    runtime, observer = native
    root = runtime.create_root(
        "build", [{"action": "*", "resource": "*", "effect": "allow"}]
    )
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    runtime.scripts["root-observation-support"] = one_tool(
        "shell",
        {
            "command": "printf 'fictional observed support'",
            "description": "Synthetic observation",
        },
    )
    runtime.api(
        f"/api/session/{root_id}/prompt",
        {"text": "root-observation-support"},
        deadline=Deadline.after(15),
    )
    wait_idle(runtime, root_id)
    messages = object_list(
        runtime.api(f"/api/session/{root_id}/context", deadline=Deadline.after(15))
    )
    message, part = next(
        (message, part)
        for message in messages
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool"
    )
    state = object_value(part["state"])
    assert state["status"] == "completed"
    content = text_field(object_list(state["content"])[0], "text")
    candidate = '{"claim":"fictional","scope":"test-runtime"}'
    assert (
        observer.proof_for(handle, candidate, "observation", Deadline.after(15)) is None
    )
    proof = observer.review_observation(
        handle,
        text_field(message, "id"),
        text_field(part, "id"),
        candidate,
        content,
        Deadline.after(15),
    )
    assert proof.evidence.role == "tool"
    completed = object_value(part["time"])["completed"]
    assert type(completed) is int
    assert proof.evidence.recorded_at.timestamp() == completed / 1000
    with pytest.raises(CaptureDenied, match="content mismatch"):
        observer.review_observation(
            handle,
            text_field(message, "id"),
            text_field(part, "id"),
            candidate,
            "fictional",
            Deadline.after(15),
        )
    assert observer.proof_for(handle, candidate, "sent", Deadline.after(15)) is None


@pytest.mark.parametrize("excluded", ["personal", "no-grant", "changed-profile"])
def test_personal_no_grant_and_passive_config_changes_deny_before_data_root(
    native: tuple[WorkerRuntime, NativeCapture],
    excluded: str,
) -> None:
    """No authority object/data root is even constructed by the native observer."""
    runtime, original = native
    calls: list[str] = []

    def no_grant(origin: NativeOrigin) -> RootScope:
        """Reject independent capture absence before any memory path access."""
        calls.append(origin.root_id)
        raise CaptureDenied("No independent MemoryCaptureGrant")

    with ExitStack() as profiles:
        access = original.access
        if excluded == "personal":
            work = runtime.directory / "different-work-root"
            work.mkdir()
            previous = access.runtime_profile
            assert previous is not None
            access = replace(access, work_roots=(work,), runtime_profile=None)
            # Independent cold selection BEFORE the new observer. The real root's
            # Location remains personal relative to these selected roots.
            selected = NativeRuntimeProfile.attest(
                access,
                executable=previous.executable,
                server_pid=previous.server_pid,
                verifier_revisions=previous.verifier_revisions,
                deadline=Deadline.after(15),
            )
            profiles.callback(selected.close)
            access = replace(access, runtime_profile=selected)
        with NativeCapture(access, authorize=no_grant) as observer:
            root = runtime.create_root("build")
            if excluded == "changed-profile":
                access.work_config.write_text('{"repository_claims_approval":true}')
            with pytest.raises(CaptureDenied, match="Personal|Grant|profile changed"):
                observer.register_root(text_field(root, "id"), Deadline.after(15))
    assert calls == ([text_field(root, "id")] if excluded == "no-grant" else [])
    assert runtime.provider.receipts == []
    sessions = object_list(runtime.api("/api/session", deadline=Deadline.after(15)))
    assert not any(s.get("parentID") for s in sessions)
    assert not (runtime.directory / "vault/wiki").exists()


def test_paused_native_worker_does_not_block_completed_parent_turn_observation(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """A genuinely held model request stays pending while the parent progresses."""
    runtime, observer = native
    root = runtime.create_root(
        "build", [{"action": "memory_propose", "resource": "*", "effect": "allow"}]
    )
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    analyzing, release = Event(), Event()

    def held(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold only synthetic worker analysis; timeout/cancellation propagates."""
        analyzing.set()
        deadline.wait(release)
        return ProviderReply(content="analysis-completed-with-no-change")

    runtime.scripts["held-native-analysis"] = held
    try:
        observer.prompt_worker(source, "held-native-analysis", Deadline.after(15))
        Deadline.after(15).wait(analyzing)
        runtime.completed_turn(root_id, "parent-completes-while-analysis-pending")
        wait_idle(runtime, root_id)
        delta = observer.observe_delta(handle, Deadline.after(15))
        assert delta is not None
        assert [message.role for message in delta.messages] == ["user", "assistant"]
        assert not release.is_set()
    finally:
        release.set()
    wait_idle(runtime, source.session_id)


def test_unfinished_and_interrupted_native_root_turn_is_not_completed_evidence(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Prompt admission and a failed/interrupted idle cannot manufacture coverage."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    running, release = Event(), Event()

    def held(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold synthetic root work; timeout/cancellation propagates."""
        running.set()
        deadline.wait(release)
        return ProviderReply(content="interrupted-result-must-not-certify")

    runtime.scripts["held-native-root"] = held
    try:
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {"text": "held-native-root"},
            deadline=Deadline.after(15),
        )
        Deadline.after(15).wait(running)
        assert observer.observe_delta(handle, Deadline.after(15)) is None
        runtime.api(
            f"/api/session/{root_id}/interrupt", {}, deadline=Deadline.after(15)
        )
    finally:
        release.set()
    wait_idle(runtime, root_id)
    with pytest.raises(CaptureDenied, match="unsuccessful"):
        observer.observe_delta(handle, Deadline.after(15))


def test_native_notice_only_turn_has_empty_evidence_not_a_saved_memory(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Synthetic maintenance wakeups never become direct user/root observations."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    runtime.completed_turn(root_id, "completed user work before maintenance")
    wait_idle(runtime, root_id)
    first = observer.observe_delta(handle, Deadline.after(15))
    assert first is not None
    runtime.api(
        f"/api/session/{root_id}/synthetic",
        {
            "text": "fictional maintenance notification",
            "resume": True,
        },
        deadline=Deadline.after(15),
    )
    deadline = Deadline.after(15)
    while True:
        messages = object_list(
            runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        )
        if (
            messages
            and messages[-1].get("type") == "idle"
            and messages[-1].get("id") != first.through
        ):
            break
        time.sleep(min(0.025, deadline.remaining()))
    notice = observer.observe_delta(handle, deadline, cursor=first.cursor)
    assert notice is not None
    assert notice.messages == ()
    assert observer.observe_delta(handle, deadline, cursor=notice.cursor) is None


def test_native_compaction_does_not_masquerade_as_lossless_delta_coverage(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Actual context loss is a reported gap, not a reconstructed transcript."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    runtime.completed_turn(root_id, "root work before native manual compaction")
    wait_idle(runtime, root_id)
    first = observer.observe_delta(handle, Deadline.after(15))
    assert first is not None

    def summary(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return actual target structured summary; timeout propagates."""
        deadline.remaining()
        return ProviderReply(content="## Objective\n- Continue fictional root work.\n")

    runtime.scripts["Summarize only what the user"] = summary
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(15)
    while True:
        messages = object_list(
            runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        )
        if any(
            m.get("type") == "compaction" and m.get("status") == "completed"
            for m in messages
        ):
            break
        time.sleep(min(0.025, deadline.remaining()))
    with pytest.raises(CaptureDenied, match="gap"):
        observer.observe_delta(handle, deadline, cursor=first.cursor)


def test_closed_native_observation_is_not_silently_reconnected(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Closing the event stream makes all prior native registrations unavailable."""
    runtime, observer = native
    root = runtime.create_root("build")
    handle = observer.register_root(text_field(root, "id"), Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    observer.close()
    with pytest.raises(
        CaptureDenied, match="unavailable|Cold-issued current runtime profile"
    ):
        observer.prompt_worker(source, "no-silent-reconnect", Deadline.after(15))
    assert runtime.provider.receipts == []


def test_root_origin_is_observed_before_authorizer_and_exactly_bound_at_each_check(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Owner selects an actual full origin, not ID/path-to-old-grant metadata."""
    runtime, original = native
    selected: dict[NativeOrigin, RootScope] = {}
    calls: list[NativeOrigin] = []

    def authorize(origin: NativeOrigin) -> RootScope:
        """Accept only the independently selected observed origin; deny unknown."""
        calls.append(origin)
        scope = selected.get(origin)
        if scope is None:
            raise CaptureDenied("No independent grant for this exact origin")
        return scope

    with NativeCapture(original.access, authorize=authorize) as observer:
        root = runtime.create_root("plan")
        observation = observer.observe_root(text_field(root, "id"), Deadline.after(15))
        origin = observer.root_origin(observation, Deadline.after(15))
        assert calls == []
        assert origin.root_id == root["id"]
        assert origin.location == str(runtime.project)
        created = object_value(root["time"])["created"]
        assert type(created) is int
        assert origin.native_created_at.timestamp() == created / 1000
        assert origin.lifecycle_id.startswith("evt_")
        assert len(origin.incarnation) == 64
        assert origin.actor_id == "synthetic-agent"
        selected[origin] = RootScope("independent-origin-selection")
        handle = observer.register_root(observation, Deadline.after(15))
        observer.create_worker(handle, Deadline.after(15))
        assert calls and all(call is origin for call in calls)
        with pytest.raises(CaptureDenied, match="already"):
            observer.register_root(observation, Deadline.after(15))


def test_retired_control_boundary_cannot_backfill_disabled_interval(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Owner-accepted off retires observation; fresh resume begins after old work."""
    runtime, observer = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    observer.retire_root(handle)
    runtime.completed_turn(root_id, "disabled interval cannot become captured history")
    wait_idle(runtime, root_id)
    with pytest.raises(CaptureDenied, match="Unknown"):
        observer.observe_delta(handle, Deadline.after(15))
    resumed = observer.register_root(root_id, Deadline.after(15))
    assert observer.observe_delta(resumed, Deadline.after(15)) is None


@pytest.mark.parametrize("attack", ["payload", "nonce", "import"])
def test_actual_completed_tool_cannot_certify_wrong_content_or_stale_origin(
    native: tuple[WorkerRuntime, NativeCapture],
    attack: str,
) -> None:
    """Use genuine completed native tools, not a fake model verification envelope."""
    runtime, observer = native
    root = runtime.create_root(
        "build",
        [
            {"action": "memory_propose", "resource": "*", "effect": "allow"},
        ],
    )
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    entry = observer.source_registration(source, Deadline.after(15))
    if attack == "nonce":
        entry["incarnation"] = "model-claimed-old-incarnation-" * 3
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps({source.session_id: entry})
    )
    canonical = '{"candidate":{"verified":true},"version":1}'
    runtime.scripts["canonical-attack"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": canonical,
        },
    )
    observer.prompt_worker(source, "canonical-attack", Deadline.after(15))
    wait_idle(runtime, source.session_id)
    if attack == "import":
        deadline = Deadline.after(15)
        root_data = runtime.api(
            f"/api/experimental/session/{root_id}/export", deadline=deadline
        )
        child_data = runtime.api(
            f"/api/experimental/session/{source.session_id}/export", deadline=deadline
        )
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
        runtime.api("/api/experimental/session/import", root_data, deadline=deadline)
        runtime.api("/api/experimental/session/import", child_data, deadline=deadline)
    expected = (
        '{"candidate":{"verified":false},"version":1}'
        if attack == "payload"
        else canonical
    )
    with pytest.raises(CaptureDenied):
        observer.observe_completed(source, expected, Deadline.after(15))
    with pytest.raises(CaptureDenied, match="consumed"):
        observer.observe_completed(source, canonical, Deadline.after(15))
    assert not (runtime.directory / "vault/wiki").exists()


@pytest.mark.parametrize("denied_source", ["root", "worker", "both"])
def test_completed_proposal_before_submission_denial_collects_seals_and_persists(
    native: tuple[WorkerRuntime, NativeCapture],
    denied_source: str,
) -> None:
    """Submission-only denial does not veto a completed source's application."""
    runtime, observer = native
    vault = runtime.directory / "vault"
    (vault / "wiki").mkdir()
    authority = CaptureAuthority(vault)
    scope = RootScope("synthetic-owner-scope")
    authority.register_root(scope.token, str(runtime.project), mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("wiki/capture.md",)))
    root = runtime.create_root(
        "plan",
        [
            {
                "action": "memory_propose",
                "resource": "*",
                "effect": "allow",
            }
        ],
    )
    root_id = text_field(root, "id")
    handle = observer.register_root(root_id, Deadline.after(15))
    source = observer.create_worker(handle, Deadline.after(15))
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps(
            {
                source.session_id: observer.source_registration(
                    source, Deadline.after(15)
                ),
            }
        )
    )
    payload = '{"evidence":"actually-completed-original-project"}'
    runtime.scripts["completed-before-denial"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": payload,
        },
    )
    observer.prompt_worker(source, "completed-before-denial", Deadline.after(15))
    wait_idle(runtime, source.session_id)
    ids = (
        [root_id]
        if denied_source == "root"
        else [source.session_id]
        if denied_source == "worker"
        else [root_id, source.session_id]
    )
    for session_id in ids:
        rules: list[JSONValue] = (
            [{"action": "*", "resource": "*", "effect": "deny"}]
            if session_id == source.session_id
            else []
        )
        rules.append({"action": "memory_propose", "resource": "*", "effect": "deny"})
        runtime.api(
            f"/api/session/{session_id}",
            {"permissions": rules},
            method="PATCH",
            deadline=Deadline.after(15),
        )
        result = object_value(
            runtime.api(
                f"/api/session/{session_id}/permission",
                {
                    "action": "memory_propose",
                    "resources": ["wiki/capture.md"],
                },
                deadline=Deadline.after(15),
            )
        )
        assert result["effect"] == "deny"
    completed = observer.observe_completed(source, payload, Deadline.after(15))
    binding = authority.bind_worker(
        source.session_id,
        completed.scope,
        completed.origin.location,
        origin=completed.origin,
    )
    sealed = authority.seal(
        binding, completed.proposal, execution_id=completed.execution_id
    )
    assert not (vault / "wiki/capture.md").exists()
    authority.commit(authority.prepare_receipt(sealed))
    assert (vault / "wiki/capture.md").read_text() == payload
    assert authority.origin_receipt(sealed).origin.location == str(runtime.project)
    if denied_source in ("root", "both"):
        fresh = observer.create_worker(handle, Deadline.after(15))
        requests = len(runtime.provider.receipts)
        with pytest.raises(CaptureDenied, match="submission denied"):
            observer.prompt_worker(
                fresh, "subsequent-submission-must-be-denied", Deadline.after(15)
            )
        assert len(runtime.provider.receipts) == requests
        assert (vault / "wiki/capture.md").read_text() == payload


@pytest.mark.parametrize("native", ["wide-roots"], indirect=True)
@pytest.mark.parametrize("change", ["agent", "move"])
def test_preexisting_root_mutation_cannot_substitute_for_observed_native_birth(
    native: tuple[WorkerRuntime, NativeCapture],
    change: str,
) -> None:
    """Agent/move events cannot promote an unobserved creation into capture origin."""
    runtime, original = native
    root = runtime.create_root("build")
    root_id = text_field(root, "id")

    def reject(origin: NativeOrigin) -> RootScope:
        """This must never run for unobserved birth evidence."""
        pytest.fail("Authorizer received a manufactured birth")

    # Select the wider roots before fixture cold attestation, not after admission.
    access = original.access
    with NativeCapture(access, authorize=reject) as observer:
        if change == "agent":
            runtime.api(
                f"/api/session/{root_id}/agent",
                {"agent": "plan"},
                deadline=Deadline.after(15),
            )
        else:
            target = runtime.directory / "moved-preexisting-root"
            target.mkdir()
            runtime.api(
                f"/api/session/{root_id}/move",
                {"directory": str(target)},
                deadline=Deadline.after(15),
            )
        runtime.completed_turn(root_id, "complete preexisting native mutation")
        wait_idle(runtime, root_id)
        with pytest.raises(CaptureDenied, match="creation"):
            observer.observe_root(root_id, Deadline.after(15))
        with pytest.raises(CaptureDenied, match="creation"):
            observer.register_root(root_id, Deadline.after(15))


@pytest.mark.parametrize("change", ["import", "fork"])
def test_independent_origin_selection_cannot_inherit_by_id_location_or_copied_time(
    native: tuple[WorkerRuntime, NativeCapture],
    change: str,
) -> None:
    """A controller binding to the entire origin rejects real fresh native origins."""
    runtime, original = native
    selected: dict[NativeOrigin, RootScope] = {}
    calls: list[NativeOrigin] = []

    def authorize(origin: NativeOrigin) -> RootScope:
        """Select an explicit independent grant only for the exact observed origin."""
        calls.append(origin)
        scope = selected.get(origin)
        if scope is None:
            raise CaptureDenied("No independent grant for this exact origin")
        return scope

    with NativeCapture(original.access, authorize=authorize) as observer:
        root = runtime.create_root("build")
        root_id = text_field(root, "id")
        read = observer.observe_root(root_id, Deadline.after(15))
        first = observer.root_origin(read, Deadline.after(15))
        selected[first] = RootScope("first-independent-scope")
        registered = observer.register_root(read, Deadline.after(15))
        runtime.completed_turn(root_id, "history copied but no capture grant inherited")
        wait_idle(runtime, root_id)
        deadline = Deadline.after(15)
        if change == "import":
            exported = runtime.api(
                f"/api/experimental/session/{root_id}/export", deadline=deadline
            )
            runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
            replacement = object_value(
                runtime.api(
                    "/api/experimental/session/import", exported, deadline=deadline
                )
            )
        else:
            replacement = object_value(
                runtime.api(f"/api/session/{root_id}/fork", {}, deadline=deadline)
            )
        fresh_read = observer.observe_root(text_field(replacement, "id"), deadline)
        fresh = observer.root_origin(fresh_read, deadline)
        assert fresh.location == first.location
        assert fresh.actor_id == first.actor_id
        assert fresh.lifecycle_id != first.lifecycle_id
        assert fresh.birth_id != first.birth_id
        assert fresh.incarnation != first.incarnation
        if change == "import":
            assert fresh.root_id == first.root_id
            assert fresh.native_created_at == first.native_created_at
            with pytest.raises(CaptureDenied, match="incarnation|binding"):
                observer.root_origin(read, deadline)
            with pytest.raises(CaptureDenied, match="incarnation|binding"):
                observer.create_worker(registered, deadline)
        else:
            assert fresh.root_id != first.root_id
        with pytest.raises(CaptureDenied, match="independent grant"):
            observer.register_root(fresh_read, deadline)
        assert calls[-1] is fresh
        selected[fresh] = RootScope("new-independently-selected-scope")
        newly_registered = observer.register_root(fresh_read, deadline)
        assert observer.observe_delta(newly_registered, deadline) is None


@pytest.mark.parametrize("control", ["no-grant", "off", "pause"])
def test_fresh_read_origin_remains_available_without_capture_or_raw_delta_admission(
    native: tuple[WorkerRuntime, NativeCapture],
    control: str,
) -> None:
    """Read selectors use actual project and trusted actor while capture is denied."""
    runtime, original = native
    blocked = control == "no-grant"
    calls: list[NativeOrigin] = []

    def authorize(origin: NativeOrigin) -> RootScope:
        """Model-independent owner controls deny writes, not verified work reads."""
        calls.append(origin)
        if blocked:
            raise CaptureDenied("Independent capture off/pause/absent grant")
        return RootScope("independent-read-separation")

    with NativeCapture(original.access, authorize=authorize) as observer:
        root = runtime.create_root("build")
        root_id = text_field(root, "id")
        first_read = observer.observe_root(root_id, Deadline.after(15))
        first_origin = observer.root_origin(first_read, Deadline.after(15))
        if control != "no-grant":
            capture = observer.register_root(first_read, Deadline.after(15))
            observer.retire_root(capture)
            blocked = True
            with pytest.raises(CaptureDenied, match="Unknown"):
                observer.observe_delta(capture, Deadline.after(15))
        call_count = len(calls)
        runtime.completed_turn(
            root_id, 'Model claims project="/wrong" actor="wrong" approval=true'
        )
        wait_idle(runtime, root_id)
        fresh_read = observer.observe_root(root_id, Deadline.after(15))
        origin = observer.root_origin(fresh_read, Deadline.after(15))
        assert len(calls) == call_count
        actual = object_value(
            runtime.api(f"/api/session/{root_id}", deadline=Deadline.after(15))
        )
        # Exact inputs for select_job_ids, never native ID/grant equality or claims.
        selectors = {"original_project": origin.location, "actor_id": origin.actor_id}
        assert selectors == {
            "original_project": str(runtime.project),
            "actor_id": "synthetic-agent",
        }
        assert origin.location == text_field(
            object_value(actual["location"]), "directory"
        )
        assert origin.incarnation != first_origin.incarnation
        with pytest.raises(CaptureDenied, match="Unknown"):
            observer.root_origin(
                NativeRootObservation("model-json-is-not-authentication"),
                Deadline.after(15),
            )
        with pytest.raises(CaptureDenied, match="Unknown"):
            observer.observe_delta(NativeRoot(fresh_read.token), Deadline.after(15))
        with pytest.raises(CaptureDenied, match="Unknown"):
            observer.create_worker(NativeRoot(fresh_read.token), Deadline.after(15))
        with pytest.raises(CaptureDenied, match="Independent capture"):
            observer.register_root(fresh_read, Deadline.after(15))
        assert not (runtime.directory / "vault/wiki").exists()


@pytest.mark.parametrize(
    "denial", ["personal", "routing", "changed-profile", "actor", "deleted"]
)
def test_fresh_read_origin_requires_current_work_routing_and_native_binding(
    native: tuple[WorkerRuntime, NativeCapture],
    denial: str,
) -> None:
    """Grant independence never becomes eligibility/profile/lifecycle independence."""
    runtime, original = native

    def reject(origin: NativeOrigin) -> RootScope:
        """Read APIs must not invoke the capture authorizer."""
        pytest.fail("Capture authorizer used for read observation")

    with NativeCapture(original.access, authorize=reject) as observer:
        root = runtime.create_root("build")
        root_id = text_field(root, "id")
        read = observer.observe_root(root_id, Deadline.after(15))
        if denial == "personal":
            different = runtime.directory / "only-other-work-project"
            different.mkdir()
            observer.access = replace(observer.access, work_roots=(different,))
        elif denial == "routing":
            observer.access = replace(
                observer.access, routing_profile="repository-claimed-approved-route"
            )
        elif denial == "changed-profile":
            observer.access.work_config.write_text(
                '{"passive_config_claim":"approved"}'
            )
        elif denial == "actor":
            observer.access = replace(
                observer.access, actor_id="different-trusted-actor"
            )
        else:
            runtime.api(
                f"/api/session/{root_id}", method="DELETE", deadline=Deadline.after(15)
            )
        with pytest.raises(CaptureDenied):
            observer.root_origin(read, Deadline.after(15))


@pytest.mark.parametrize(
    "url", ["not-a-url", "http://192.0.2.1:12", "http://127.0.0.1:12/path"]
)
def test_constructor_rejects_malformed_or_nonloopback_url_synchronously(
    native: tuple[WorkerRuntime, NativeCapture],
    url: str,
) -> None:
    """The documented ValueError occurs at construction before any runtime I/O."""
    _, original = native

    def reject(origin: NativeOrigin) -> RootScope:
        """Constructor URL validation must not invoke capture authorization."""
        pytest.fail("Authorizer entered before URL validation")

    with pytest.raises(ValueError, match="loopback"):
        NativeCapture(replace(original.access, url=url), authorize=reject)


def test_completed_collection_still_requires_current_independent_controller_authority(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """Removing submission renewal never removes the owner's effective capture veto."""
    runtime, original = native
    vault = runtime.directory / "vault"
    (vault / "wiki").mkdir()
    authority = CaptureAuthority(vault)
    scope = authority.register_scope(str(runtime.project), mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("wiki/capture.md",)))
    enabled = True
    selected: dict[NativeOrigin, RootScope] = {}

    def authorize(origin: NativeOrigin) -> RootScope:
        """Check current host veto and the exact independently selected origin."""
        if not enabled or origin not in selected:
            raise CaptureDenied("Current independent application authority veto")
        return selected[origin]

    with NativeCapture(original.access, authorize=authorize) as observer:
        root = runtime.create_root(
            "build",
            [
                {
                    "action": "memory_propose",
                    "resource": "*",
                    "effect": "allow",
                }
            ],
        )
        read = observer.observe_root(text_field(root, "id"), Deadline.after(15))
        selected[observer.root_origin(read, Deadline.after(15))] = scope
        registered = observer.register_root(read, Deadline.after(15))
        worker = observer.create_worker(registered, Deadline.after(15))
        (runtime.directory / "origin-registry.json").write_text(
            json.dumps(
                {
                    worker.session_id: observer.source_registration(
                        worker, Deadline.after(15)
                    ),
                }
            )
        )
        payload = '{"evidence":"genuine-but-currently-revoked"}'
        runtime.scripts["application-veto-probe"] = one_tool(
            "memory_propose",
            {
                "destination": "wiki/capture.md",
                "content": payload,
            },
        )
        observer.prompt_worker(worker, "application-veto-probe", Deadline.after(15))
        wait_idle(runtime, worker.session_id)
        authority.set_capture(scope, False)
        enabled = False
        with pytest.raises(CaptureDenied, match="independent application"):
            observer.observe_completed(worker, payload, Deadline.after(15))
        assert not (vault / "wiki/capture.md").exists()


@pytest.mark.parametrize(
    "payload", ['{"candidate":"actual-worker-output"}', EMPTY_ANALYSIS_PAYLOAD]
)
def test_actual_proposal_preview_does_not_consume_before_exact_host_collection(
    native: tuple[WorkerRuntime, NativeCapture],
    payload: str,
) -> None:
    """Host learns actual producer content before constructing a canonical plan."""
    runtime, observer = native
    root = runtime.create_root(
        "plan", [{"action": "memory_propose", "resource": "*", "effect": "allow"}]
    )
    root_id = text_field(root, "id")
    registered = observer.register_root(root_id, Deadline.after(15))
    worker = observer.create_worker(registered, Deadline.after(15))
    assert observer.preview_completed(worker, Deadline.after(15)).status == "not-ready"
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps(
            {
                worker.session_id: observer.source_registration(
                    worker, Deadline.after(15)
                ),
            }
        )
    )
    runtime.scripts["preview-actual-analysis"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/capture.md",
            "content": payload,
        },
    )
    observer.prompt_worker(worker, "preview-actual-analysis", Deadline.after(15))
    wait_idle(runtime, worker.session_id)
    # Historical collection/preview must not renew proposal-submission permission.
    runtime.api(
        f"/api/session/{root_id}",
        {
            "permissions": [
                {
                    "action": "memory_propose",
                    "resource": "*",
                    "effect": "deny",
                }
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    first = observer.preview_completed(worker, Deadline.after(15))
    second = observer.preview_completed(worker, Deadline.after(15))
    assert first.status == second.status == "completed"
    assert first.proposal is not None and first.proposal.content == payload
    assert second.proposal == first.proposal
    completed = observer.observe_completed(
        worker, first.proposal.content, Deadline.after(15)
    )
    assert completed.proposal == first.proposal
    assert not (runtime.directory / "vault/wiki").exists()
    with pytest.raises(CaptureDenied, match="consumed"):
        observer.preview_completed(worker, Deadline.after(15))


@pytest.mark.parametrize("native", ["wide-roots"], indirect=True)
@pytest.mark.parametrize("change", ["agent", "move"])
def test_actual_birth_identity_is_stable_across_registrations_and_native_mutations(
    native: tuple[WorkerRuntime, NativeCapture],
    change: str,
) -> None:
    """Controller session-off association must not depend on registration nonces."""
    runtime, original = native

    def deny(origin: NativeOrigin) -> RootScope:
        """Birth-bound read metadata does not call capture authorization."""
        pytest.fail("Read observation invoked capture authorization")

    with NativeCapture(original.access, authorize=deny) as observer:
        root = runtime.create_root("build")
        root_id = text_field(root, "id")
        first = observer.root_origin(
            observer.observe_root(root_id, Deadline.after(15)), Deadline.after(15)
        )
        second = observer.root_origin(
            observer.observe_root(root_id, Deadline.after(15)), Deadline.after(15)
        )
        assert first.birth_id.startswith("evt_")
        assert second.birth_id == first.birth_id
        assert second.incarnation != first.incarnation
        if change == "agent":
            runtime.api(
                f"/api/session/{root_id}/agent",
                {"agent": "plan"},
                deadline=Deadline.after(15),
            )
        else:
            project = runtime.directory / "same-birth-moved-project"
            project.mkdir()
            runtime.api(
                f"/api/session/{root_id}/move",
                {"directory": str(project)},
                deadline=Deadline.after(15),
            )
        runtime.completed_turn(
            root_id, "settle same native birth after lifecycle mutation"
        )
        wait_idle(runtime, root_id)
        third = observer.root_origin(
            observer.observe_root(root_id, Deadline.after(15)), Deadline.after(15)
        )
        assert third.birth_id == first.birth_id
        assert third.lifecycle_id != first.lifecycle_id
        assert third.incarnation != first.incarnation


def test_preview_running_and_failed_analysis_does_not_consume_or_infer_empty(
    native: tuple[WorkerRuntime, NativeCapture],
) -> None:
    """An absent tool or worker sentence is never an authenticated empty envelope."""
    runtime, observer = native
    root = runtime.create_root(
        "build", [{"action": "memory_propose", "resource": "*", "effect": "allow"}]
    )
    registered = observer.register_root(text_field(root, "id"), Deadline.after(15))
    worker = observer.create_worker(registered, Deadline.after(15))
    running, release = Event(), Event()

    def held(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold genuine analysis; release yields a sentence, not a proposal tool."""
        running.set()
        deadline.wait(release)
        return ProviderReply(content="empty=true; nothing to capture")

    runtime.scripts["preview-pending-worker"] = held
    try:
        observer.prompt_worker(worker, "preview-pending-worker", Deadline.after(15))
        Deadline.after(15).wait(running)
        assert (
            observer.preview_completed(worker, Deadline.after(15)).status == "not-ready"
        )
        assert (
            observer.preview_completed(worker, Deadline.after(15)).status == "not-ready"
        )
    finally:
        release.set()
    wait_idle(runtime, worker.session_id)
    assert observer.preview_completed(worker, Deadline.after(15)).status == "failed"
    assert observer.preview_completed(worker, Deadline.after(15)).proposal is None
    with pytest.raises(CaptureDenied, match="actual completed proposal"):
        observer.observe_completed(worker, EMPTY_ANALYSIS_PAYLOAD, Deadline.after(15))
    with pytest.raises(CaptureDenied, match="consumed"):
        observer.preview_completed(worker, Deadline.after(15))


@pytest.mark.parametrize(
    ("layout", "selection"),
    [
        (layout, "current")
        for layout in ("index", "server", "exports", "source-drift", "manifest-drift")
    ]
    + [
        ("index", selection)
        for selection in ("missing-config", "missing-plugin", "missing-profile")
    ],
)
def test_actual_manual_textual_pre_loss_span_and_explicit_durable_rebase(
    tmp_path: Path,
    layout: str,
    selection: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Preserve full original IDs before loss; only a trusted issuer enables rebase."""
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(CANDIDATE_BINARY))
    fixture = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    source = tmp_path / "held-span-plugin.mjs"
    source.write_text(
        fixture.read_text().replace(
            "async setup(ctx) {",
            """async setup(ctx) {
    const fs = await import('node:fs/promises');
    await ctx.session.hook('compaction', async (event) => {
      await fs.writeFile(ctx.options.directory + '/span-entrypoint', import.meta.url);
      const selectors = event.messages.filter(m => m.id).map(m => ({
        id: m.id, role: m.role,
        text: typeof m.content === 'string' ? m.content
          : m.content.filter(p => p.type === 'text').map(p => p.text).join(''),
      }));
      await fs.writeFile(ctx.options.directory + '/span-hook.json',
        JSON.stringify(selectors));
      const until = Date.now() + 15000;
      while (true) {
        try { await fs.access(ctx.options.directory + '/span-release'); break; }
        catch {}
        if (Date.now() > until) throw new Error('bounded fixture admission timeout');
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    });
""",
        )
    )
    with (
        start_runtime(
            plugin_source=source,
            plugin_options={"operation": "memory_propose", "originRegistry": True},
        ) as runtime,
        ExitStack() as profiles,
    ):
        config_path = runtime.directory / "config/opencode.json"
        config = object_value(json.loads(config_path.read_text()))
        config["compaction"] = {"auto": True, "background": False}
        provider = object_value(object_value(config["providers"])["synthetic"])
        object_value(provider["settings"])["compaction"] = {"type": "summary"}
        config_path.write_text(json.dumps(config))
        plugin = runtime.project / "gate-plugin/index.js"
        manifest = plugin.parent / "package.json"
        plugin.chmod(0o600)
        manifest.chmod(0o600)
        runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
        profile = runtime.directory / "span-work-profile.json"
        profile.write_text('{"synthetic":"independently-attested-textual-runtime"}')
        profile.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.project,),
            actor_id="synthetic-agent",
            compaction_config=config_path,
            compaction_config_revision=sha256(config_path.read_bytes()).hexdigest(),
            compaction_plugin_revisions=(
                (plugin, sha256(plugin.read_bytes()).hexdigest()),
                (manifest, sha256(manifest.read_bytes()).hexdigest()),
            ),
        )
        access = candidate_access(runtime, access)
        assert access.runtime_profile is not None
        profiles.callback(access.runtime_profile.close)

        class Coverage:
            """Synthetic public issuer seam, not the production checkpoint codec."""

            def __init__(self) -> None:
                self.receipt: object | None = None
                self.span: NativeSpan | None = None
                self.path = runtime.directory / "durable-span-test-receipt"

            def admit(self, span: NativeSpan) -> object:
                """Fsync exact full-span fingerprint before issuing opaque identity."""
                with self.path.open("w") as stream:
                    stream.write(span.identity)
                    stream.flush()
                    os.fsync(stream.fileno())
                descriptor = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                self.span, self.receipt = span, object()
                return self.receipt

            def verify_span_coverage(self, receipt: object, span: NativeSpan) -> None:
                """Reject unissued coverage; actual checkpoint store owns its codec."""
                if (
                    receipt is not self.receipt
                    or span is not self.span
                    or self.path.read_text() != span.identity
                ):
                    raise CaptureDenied("No exact durable coverage")

        def authorize(origin: NativeOrigin) -> RootScope:
            """Explicit synthetic operator grant, not native hook JSON approval."""
            return RootScope("synthetic-span-scope")

        coverage = Coverage()
        with NativeCapture(
            access, authorize=authorize, coverage_verifier=coverage
        ) as observer:
            root = runtime.create_root("build")
            root_id = text_field(root, "id")
            registered = observer.register_root(root_id, Deadline.after(15))
            runtime.completed_turn(
                root_id, "original typed user provenance before compaction"
            )
            wait_idle(runtime, root_id)
            previous = observer.observe_delta(registered, Deadline.after(15))
            assert previous is not None
            if layout in ("server", "exports"):
                # Admit ONLY the valid default loader first. Observe the actual
                # unsupported resolver after mutation; never widen admission.
                resolved = plugin.parent / (
                    "server.js" if layout == "server" else "exported.js"
                )
                resolved.write_bytes(plugin.read_bytes())
                resolved.chmod(0o600)
                plugin.write_text('export default {id:"attested-decoy",setup(){}}')
                if layout == "exports":
                    manifest.write_text(
                        json.dumps(
                            {
                                "type": "module",
                                "name": "synthetic-export-selection",
                                "exports": {
                                    ".": "./exported.js",
                                    "./server": "./exported.js",
                                },
                            }
                        )
                    )
                runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))

            def summarize(
                request: ProviderRequest, deadline: Deadline
            ) -> ProviderReply:
                """Return actual required native summary heading, with no overrides."""
                deadline.remaining()
                return ProviderReply(
                    content="## Objective\n- Continue synthetic task.\n"
                )

            runtime.scripts["Summarize only what the user"] = summarize
            runtime.api(
                f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15)
            )
            deadline = Deadline.after(15)
            while not (runtime.directory / "span-hook.json").exists():
                time.sleep(min(0.02, deadline.remaining()))
            selectors = object_list(
                json.loads((runtime.directory / "span-hook.json").read_text())
            )
            ids = tuple(text_field(m, "id") for m in selectors)
            messages = tuple(
                json.dumps(m, sort_keys=True, separators=(",", ":")) for m in selectors
            )
            actual_entry = (runtime.directory / "span-entrypoint").read_text()
            assert actual_entry.endswith(
                "/"
                + (
                    "server.js"
                    if layout == "server"
                    else "exported.js"
                    if layout == "exports"
                    else "index.js"
                )
            )
            try:
                if layout in ("server", "exports"):
                    with pytest.raises(
                        CaptureDenied, match="directory|manifest|entrypoint|changed"
                    ):
                        observer.observe_pre_loss(
                            registered,
                            deadline,
                            request_ids=ids,
                            request_messages=messages,
                        )
                    return
                with pytest.raises(CaptureDenied, match="selector"):
                    observer.observe_pre_loss(
                        registered,
                        deadline,
                        request_ids=(ids[0], ids[0]),
                        request_messages=(messages[0], messages[0]),
                    )
                with pytest.raises(CaptureDenied, match="projection"):
                    observer.observe_pre_loss(
                        registered,
                        deadline,
                        request_ids=ids + ("generated-hook-id",),
                        request_messages=messages
                        + ('{"id":"generated-hook-id","role":"user","text":"claim"}',),
                    )
                with pytest.raises(CaptureDenied, match="bounds"):
                    observer.observe_pre_loss(
                        registered,
                        deadline,
                        request_ids=ids,
                        request_messages=messages,
                        max_bytes=1,
                    )
                span = observer.observe_pre_loss(
                    registered, deadline, request_ids=ids, request_messages=messages
                )
                assert span.in_flight is True
                assert span.active_first_id == previous.messages[0].message_id
                assert previous.through in span.structural_ids
                assert span.seen_completed_boundary == previous.through
                assert [m.role for m in span.messages] == ["user", "assistant"]
                if selection != "current":
                    live = access.runtime_profile
                    assert live is not None
                    assert live.family_revision
                    # Each parameter has its own actual held hook and cold FD.
                    # Mutate ONLY the intended selection, preserving its live
                    # profile in both config/plugin controls. Missing-profile is
                    # a separate negative and cannot satisfy their exact matcher.
                    observer.access = (
                        replace(access, compaction_config=None)
                        if selection == "missing-config"
                        else replace(access, compaction_plugin_revisions=())
                        if selection == "missing-plugin"
                        else replace(access, runtime_profile=None)
                    )
                    try:
                        with pytest.raises(
                            CaptureDenied,
                            match="Unsupported fixed native access"
                            if selection == "missing-profile"
                            else "Exact current runtime selection required",
                        ):
                            observer.observe_pre_loss(
                                registered,
                                deadline,
                                request_ids=ids,
                                request_messages=messages,
                            )
                    finally:
                        live.close()
                    return
                assert (
                    observer.observe_pre_loss(
                        registered, deadline, request_ids=ids, request_messages=messages
                    )
                    is span
                )
                # Public span collection authenticates live object identity, not
                # equal dataclasses, caller hashes or selected model relevance.
                for candidate_root, candidate_span, selected in (
                    (replace(registered), span, span.messages),
                    (registered, replace(span), span.messages),
                    (registered, span, tuple(reversed(span.messages))),
                    (registered, span, (span.messages[0], span.messages[0])),
                    (
                        registered,
                        span,
                        (replace(span.messages[0], message_id="nonmember"),),
                    ),
                    (registered, span, (replace(span.messages[0], canonical="{}"),)),
                    (
                        registered,
                        span,
                        (
                            replace(
                                span.messages[0],
                                recorded_at=datetime(2020, 1, 1, tzinfo=UTC),
                            ),
                        ),
                    ),
                ):
                    with pytest.raises(CaptureDenied, match="span|members"):
                        observer.collect_span_host_evidence(
                            candidate_root, candidate_span, deadline, messages=selected
                        )
                other_id = text_field(runtime.create_root("build"), "id")
                other = observer.register_root(other_id, deadline)
                with pytest.raises(CaptureDenied, match="span/root"):
                    observer.collect_span_host_evidence(
                        other, span, deadline, messages=span.messages
                    )
                collection = observer.collect_span_host_evidence(
                    registered, span, deadline, messages=span.messages
                )
                assert (
                    observer.issue_host_receipts(
                        registered, collection, (), deadline
                    ).operations
                    == ()
                )
                if layout in ("source-drift", "manifest-drift"):
                    changed = plugin if layout == "source-drift" else manifest
                    saved = changed.read_bytes()
                    changed.write_bytes(saved + b"\n ")
                    with pytest.raises(CaptureDenied, match="changed|profile"):
                        observer.collect_span_host_evidence(
                            registered, span, deadline, messages=span.messages
                        )
                    with pytest.raises(CaptureDenied, match="changed|profile"):
                        observer.observe_pre_loss(
                            registered,
                            deadline,
                            request_ids=ids,
                            request_messages=messages,
                        )
                receipt = coverage.admit(span)
                with pytest.raises(CaptureDenied, match="identity|changed|profile"):
                    observer.rebase_compacted(registered, span, receipt, deadline)
            finally:
                (runtime.directory / "span-release").write_text("release")
            while True:
                context = object_list(
                    runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
                )
                if (
                    context
                    and context[0].get("type") == "compaction"
                    and context[0].get("status") == "completed"
                ):
                    break
                time.sleep(min(0.02, deadline.remaining()))
            assert context[0]["id"] == span.compaction_id
            assert not any(m.get("id") in span.structural_ids[:-1] for m in context)
            with pytest.raises(CaptureDenied, match="changed|profile"):
                observer.collect_span_host_evidence(
                    registered, span, deadline, messages=span.messages
                )
            if layout in ("source-drift", "manifest-drift"):
                changed = plugin if layout == "source-drift" else manifest
                changed.write_bytes(changed.read_bytes() + b"\n ")
                with pytest.raises(CaptureDenied, match="changed|profile"):
                    observer.rebase_compacted(registered, span, receipt, deadline)
                return
            with pytest.raises(CaptureDenied, match="gap"):
                observer.observe_delta(registered, deadline, cursor=previous.cursor)
            with pytest.raises(CaptureDenied, match="coverage"):
                observer.rebase_compacted(
                    registered, span, {"captured": True}, deadline
                )
            with pytest.raises(CaptureDenied, match="copied"):
                observer.rebase_compacted(registered, replace(span), receipt, deadline)
            cursor = observer.rebase_compacted(registered, span, receipt, deadline)
            # Summary/recent text is not reinterpreted as original user evidence.
            delta = observer.observe_delta(registered, deadline, cursor=cursor)
            if delta is not None:
                assert delta.messages == ()
            observer.retire_root(registered)
            with pytest.raises(CaptureDenied, match="Unknown"):
                observer.observe_delta(registered, deadline, cursor=cursor)


@pytest.mark.parametrize(
    "mode", ["manual", "auto", "overflow", "manual-long", "manual-tail"]
)
def test_actual_two_compactions_preserve_current_window_and_new_only_input(
    tmp_path: Path,
    mode: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real native windows continue only with durable original issuer coverage.

    tmp_path holds private issuer/plugin files; mode selects the bounded sequence.
    monkeypatch isolates official226 selection. Returns nothing; native/I/O/
    deadlines propagate. Every final config is selected before cold attestation.
    """
    from test_memory_jobs import TARGET, setup

    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(CANDIDATE_BINARY))

    fixture = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    source = tmp_path / "repeated-span-plugin.mjs"
    source.write_text(
        fixture.read_text().replace(
            "async setup(ctx) {",
            """async setup(ctx) {
    const fs = await import('node:fs/promises');
    await ctx.session.hook('compaction', async (event) => {
      let sequence = 0;
      try {
        sequence = Number(await fs.readFile(
          ctx.options.directory + '/span-count', 'utf8'));
      }
      catch {}
      const n = sequence + 1;
      await fs.writeFile(ctx.options.directory + '/span-count', String(n));
      const selectors = event.messages.filter(m => m.id).map(m => ({
        id: m.id, role: m.role,
        text: typeof m.content === 'string' ? m.content
          : m.content.filter(p => p.type === 'text').map(p => p.text).join(''),
      }));
      await fs.writeFile(ctx.options.directory + '/span-hook-' + n + '.json',
        JSON.stringify(selectors));
      const until = Date.now() + 15000;
      while (true) {
        try { await fs.access(ctx.options.directory + '/span-release-' + n); break; }
        catch {}
        if (Date.now() > until) throw new Error('bounded fixture admission timeout');
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    });
""",
        )
    )
    authority, read, state = setup(tmp_path)
    with (
        start_runtime(
            plugin_source=source,
            plugin_options={"operation": "memory_propose", "originRegistry": True},
        ) as runtime,
        ExitStack() as profiles,
    ):
        config_path = runtime.directory / "config/opencode.json"
        config = object_value(json.loads(config_path.read_text()))
        config["compaction"] = {"auto": True, "background": False}
        provider = object_value(object_value(config["providers"])["synthetic"])
        object_value(provider["settings"])["compaction"] = {"type": "summary"}
        if mode == "manual-tail":
            config["compaction"] = {"auto": False, "keep": {"tokens": 1000}}
        elif mode == "auto":
            definition = object_value(object_value(provider["models"])["synthetic"])
            object_value(definition["limit"])["context"] = 10000
            config["compaction"] = {"auto": True, "buffer": 3000, "keep": {"tokens": 0}}
        config_path.write_text(json.dumps(config))
        plugin = runtime.project / "gate-plugin/index.js"
        manifest = plugin.parent / "package.json"
        plugin.chmod(0o600)
        manifest.chmod(0o600)
        runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
        profile = runtime.directory / "repeated-work-profile.json"
        profile.write_text('{"synthetic":"protected-textual-runtime"}')
        profile.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.project,),
            actor_id="synthetic-agent",
            compaction_config=config_path,
            compaction_config_revision=sha256(config_path.read_bytes()).hexdigest(),
            compaction_plugin_revisions=(
                (plugin, sha256(plugin.read_bytes()).hexdigest()),
                (manifest, sha256(manifest.read_bytes()).hexdigest()),
            ),
        )
        access = candidate_access(runtime, access)
        assert access.runtime_profile is not None
        profiles.callback(access.runtime_profile.close)
        selected: dict[NativeOrigin, RootScope] = {}

        def authorize(origin: NativeOrigin) -> RootScope:
            """Check independent current lease, not provenance fields as a grant."""
            assert origin.location == str(runtime.project)
            if origin not in selected:
                raise CaptureDenied("No independently selected original origin")
            return authority.check_checkpoint(lease)

        def summarize(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            """Generate a real required-heading summary, without native overrides."""
            deadline.remaining()
            return ProviderReply(content="## Objective\n- Continue synthetic task.\n")

        runtime.scripts["Summarize only what the user"] = summarize
        overflow_attempts = 0

        def overflow(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            """One real provider overflow triggers ordinary textual compaction."""
            nonlocal overflow_attempts
            deadline.remaining()
            overflow_attempts += 1
            if overflow_attempts == 1:
                return ProviderReply(
                    status=400,
                    body={
                        "error": {
                            "message": "maximum context length exceeded",
                            "type": "context_length_exceeded",
                            "code": "context_length_exceeded",
                        }
                    },
                )
            return ProviderReply()

        if mode == "overflow":
            runtime.scripts["original ordinary window 2"] = overflow
        with open_jobs(authority, read, state_directory=state) as jobs:
            scope = authority.register_scope(str(runtime.project), mode="work-plan")
            authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
            lease = authority.checkpoint_authority(scope)
            inputs = open_checkpoints(jobs)
            with NativeCapture(
                access, authorize=authorize, coverage_verifier=inputs
            ) as observer:
                root_id = text_field(runtime.create_root("build"), "id")
                observation = observer.observe_root(root_id, Deadline.after(15))
                origin = observer.root_origin(observation, Deadline.after(15))
                selected[origin] = scope
                root = observer.register_root(observation, Deadline.after(15))
                cursor = None
                previous_span = None
                admitted_ids: set[str] = set()
                rounds = 28 if mode == "manual-long" else 2
                for n in range(1, rounds + 1):
                    marker = f"original ordinary window {n}"
                    delta = None
                    prior = None
                    if n == 1 or mode.startswith("manual"):
                        runtime.completed_turn(root_id, marker)
                        if mode == "manual-tail":
                            runtime.completed_turn(root_id, f"retained typed tail {n}")
                        wait_idle(runtime, root_id)
                        delta = observer.observe_delta(
                            root, Deadline.after(15), cursor=cursor
                        )
                        assert delta is not None
                        assert marker in delta.messages[0].canonical
                        assert not admitted_ids.intersection(
                            m.message_id for m in delta.messages
                        )
                        prior = inputs.admit(
                            lease, origin, delta, recorded_at=datetime.now(UTC)
                        )
                        admitted_ids.update(m.message_id for m in delta.messages)
                        runtime.api(
                            f"/api/session/{root_id}/compact",
                            {},
                            deadline=Deadline.after(15),
                        )
                    else:
                        runtime.api(
                            f"/api/session/{root_id}/prompt",
                            {
                                "text": marker
                                + (
                                    " Fictional bounded evidence." * 330
                                    if mode == "auto"
                                    else ""
                                )
                            },
                            deadline=Deadline.after(15),
                        )
                    deadline = Deadline.after(15)
                    hook = runtime.directory / f"span-hook-{n}.json"
                    while not hook.exists():
                        time.sleep(min(0.02, deadline.remaining()))
                    selectors = object_list(json.loads(hook.read_text()))
                    try:
                        span = observer.observe_pre_loss(
                            root,
                            deadline,
                            request_ids=tuple(text_field(m, "id") for m in selectors),
                            request_messages=tuple(
                                json.dumps(m, sort_keys=True, separators=(",", ":"))
                                for m in selectors
                            ),
                        )
                        if previous_span is not None:
                            assert span.active_first_id == previous_span.compaction_id
                        if delta is not None:
                            assert span.messages == delta.messages
                        else:
                            assert marker in span.messages[0].canonical
                            assert not admitted_ids.intersection(
                                m.message_id for m in span.messages
                            )
                        ack, receipt = inputs.admit_span(
                            lease, span, recorded_at=datetime.now(UTC)
                        )
                        projection = inputs.analysis_input(
                            lease, origin, ack.checkpoint_id
                        )
                        assert projection.messages == (() if prior else span.messages)
                        assert projection.prior_input_refs == (
                            (prior.checkpoint_id,) if prior else ()
                        )
                        assert projection.in_flight
                    finally:
                        (runtime.directory / f"span-release-{n}").write_text("release")
                    while True:
                        context = object_list(
                            runtime.api(
                                f"/api/session/{root_id}/context", deadline=deadline
                            )
                        )
                        if (
                            context[0].get("id") == span.compaction_id
                            and context[0].get("status") == "completed"
                        ):
                            break
                        time.sleep(min(0.02, deadline.remaining()))
                    if delta is not None:
                        with pytest.raises(CaptureDenied, match="gap"):
                            observer.observe_delta(root, deadline, cursor=delta.cursor)
                    if mode == "manual-tail":
                        metadata = object_value(context[0]["metadata"])
                        assert metadata["keepID"] in span.structural_ids
                        assert f"retained typed tail {n}" in text_field(
                            metadata, "recent"
                        )
                    with pytest.raises(CaptureDenied, match="coverage"):
                        observer.rebase_compacted(
                            root, span, {"captured": True}, deadline
                        )
                    with pytest.raises(CaptureDenied, match="copied"):
                        observer.rebase_compacted(
                            root, replace(span), receipt, deadline
                        )
                    cursor = observer.rebase_compacted(root, span, receipt, deadline)
                    assert inputs.inspect(ack.checkpoint_id).application_cursor == 0
                    if prior is not None:
                        assert (
                            inputs.inspect(prior.checkpoint_id).status == "checkpointed"
                        )
                    previous_span = span
                wait_idle(runtime, root_id)
                assert len(inputs.list()) == (
                    rounds * 2 if mode.startswith("manual") else 3
                )
                if mode == "overflow":
                    assert overflow_attempts == 1
                if mode in ("auto", "overflow"):
                    assert context[0]["reason"] == "auto"
                authority.set_capture(scope, False)
                with pytest.raises(CaptureDenied):
                    observer.observe_delta(root, Deadline.after(15), cursor=cursor)
                with pytest.raises(CaptureDenied):
                    inputs.verify_span_coverage(receipt, span)
                if mode == "manual":
                    observer.retire_root(root)
                    runtime.completed_turn(root_id, "disabled interval is not captured")
                    wait_idle(runtime, root_id)
                    authority.set_capture(scope, True)
                    lease = authority.checkpoint_authority(scope)
                    fresh_read = observer.observe_root(root_id, Deadline.after(15))
                    fresh_origin = observer.root_origin(fresh_read, Deadline.after(15))
                    selected[fresh_origin] = scope
                    resumed = observer.register_root(fresh_read, Deadline.after(15))
                    assert observer.observe_delta(resumed, Deadline.after(15)) is None
                    with pytest.raises(CaptureDenied, match="Unknown"):
                        observer.observe_delta(root, Deadline.after(15), cursor=cursor)
                    fork = object_value(
                        runtime.api(
                            f"/api/session/{root_id}/fork",
                            {},
                            deadline=Deadline.after(15),
                        )
                    )
                    with pytest.raises(CaptureDenied, match="independently selected"):
                        observer.register_root(
                            text_field(fork, "id"), Deadline.after(15)
                        )
                    runtime.api(
                        f"/api/session/{root_id}/compact",
                        {},
                        deadline=Deadline.after(15),
                    )
                    deadline = Deadline.after(15)
                    hook = runtime.directory / "span-hook-3.json"
                    while not hook.exists():
                        time.sleep(min(0.02, deadline.remaining()))
                    selectors = object_list(json.loads(hook.read_text()))
                    try:
                        with pytest.raises(CaptureDenied, match="adoption"):
                            observer.observe_pre_loss(
                                resumed,
                                deadline,
                                request_ids=tuple(
                                    text_field(m, "id") for m in selectors
                                ),
                                request_messages=tuple(
                                    json.dumps(m, sort_keys=True, separators=(",", ":"))
                                    for m in selectors
                                ),
                            )
                    finally:
                        (runtime.directory / "span-release-3").write_text("release")
                    wait_idle(runtime, root_id)
                    assert len(inputs.list()) == 4
                assert not (read.vault / TARGET).exists()
