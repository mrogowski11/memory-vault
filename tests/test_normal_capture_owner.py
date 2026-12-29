"""Exercise the existing durable owner against an ordinary native service."""

import json
import os
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from time import sleep

import pytest
from test_normal_recall import _add_git_worktree, _init_git_repo, ordinary_mcp

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
)
from work_memory_runtime.capture_policy import (
    AutomaticCapturePolicy,
    registry_capture_grant,
)
from work_memory_runtime.capture_recovery import recovery_command
from work_memory_runtime.capture_service import CaptureService
from work_memory_runtime.deployment_config import private_bytes, write_private
from work_memory_runtime.memory import (
    DailyChange,
    DailyOutcome,
    Evidence,
    JobPlan,
    ReadAccess,
    canonical_job_payload,
)
from work_memory_runtime.memory.jobs import inspect_job
from work_memory_runtime.native_capture import NativeOrigin
from work_memory_runtime.normal_capture import load_approval
from work_memory_runtime.normal_native import NormalNativeAccess, attach_normal_service
from work_memory_runtime.project_registry import (
    ProjectRegistryAccess,
    RegistrySelection,
)
from work_memory_runtime.provider_runtime import (
    ProviderRuntime,
    ResponseState,
    object_value,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)
from work_memory_runtime.worker_runtime import tool_reply, tool_reply_count

ANALYSIS = "Analyze the fictional completed turn."
USER_TURN = "I started the fictional queue check."
PROTECTED_PROCESS = """
import ctypes
from threading import Event

assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
print('protected', flush=True)
Event().wait()
"""


def test_load_approval_supports_optional_iana_timezone(tmp_path: Path) -> None:
    """load_approval accepts a valid IANA timezone and rejects unknown names."""
    from hashlib import sha256
    from zoneinfo import ZoneInfo

    vault = tmp_path / "vault"
    work = tmp_path / "work"
    state = tmp_path / "ledger"
    cfg = tmp_path / "config"
    for folder in (vault, work, state, cfg):
        folder.mkdir(mode=0o700)
    for note in ("dev/projects/Alpha.md", "wiki/concepts/Alpha Findings.md"):
        target = vault / note
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# Fixture\n")
    registry = cfg / "registry.json"
    write_private(
        registry,
        {
            "version": 1,
            "purpose": "work-memory-project-registry",
            "vault": str(vault),
            "projects": {
                "alpha": {
                    "roots": [str(work)],
                    "memory": {
                        "routers": [
                            {
                                "path": "dev/projects/Alpha.md",
                                "selector": "",
                                "role": "subject",
                                "key": "alpha",
                            }
                        ],
                        "project_state": "dev/projects/Alpha.md",
                        "findings": "wiki/concepts/Alpha Findings.md",
                        "recall_notes": [],
                    },
                }
            },
        },
    )
    recall = cfg / "normal-recall.json"
    write_private(
        recall,
        {
            "version": 1,
            "python": sys.executable,
            "vault": str(vault),
            "registry": str(registry),
            "environment": "fixture",
            "standalone_root": None,
        },
    )
    approval = cfg / "normal-capture.json"
    bad_approval = cfg / "bad-capture.json"
    base: dict[str, JSONValue] = {
        "version": 1,
        "recall_revision": sha256(private_bytes(recall)).hexdigest(),
        "state": str(state),
        "service": str(cfg / "service.json"),
        "actor_id": "fixture-operator",
        "registry_capture": {
            "project": "alpha",
            "registry_revision": sha256(private_bytes(registry)).hexdigest(),
        },
    }
    write_private(approval, {**base, "timezone": "America/New_York"})
    write_private(bad_approval, {**base, "timezone": "Invalid/Timezone"})
    if not sys.flags.isolated:
        # load_approval requires isolated mode (-I); exercise it in a subprocess.
        import subprocess

        root_dir = str(Path(__file__).resolve().parents[1])
        res = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                f"import sys; sys.path.insert(0, {root_dir!r}); "
                "from pathlib import Path; "
                "from work_memory_runtime.normal_capture import load_approval; "
                f"print(load_approval(Path({str(approval)!r})).timezone.key)",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert res.stdout.strip() == "America/New_York"
        bad = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                f"import sys; sys.path.insert(0, {root_dir!r}); "
                "from pathlib import Path; "
                "from work_memory_runtime.normal_capture import load_approval; "
                f"load_approval(Path({str(bad_approval)!r}))",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0
    else:
        assert load_approval(approval).timezone == ZoneInfo("America/New_York")
        with pytest.raises(ValueError, match="Valid IANA timezone"):
            load_approval(bad_approval)


def test_denied_peer_receives_no_private_request_bytes() -> None:
    """An unverified acceptor gets only the first public HTTP method byte."""

    def deny(_connection: socket.socket, _deadline: Deadline) -> None:
        raise CaptureDenied("Unexpected acceptor")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]
        client = LoopbackClient(
            f"http://127.0.0.1:{port}", "fixture-password", check_peer=deny
        )
        with pytest.raises(CaptureDenied, match="Unexpected acceptor"):
            client.request("/api/session", {"text": "fictional private data"})
        accepted, _ = listener.accept()
        with accepted, accepted.makefile("rb") as stream:
            accepted.settimeout(2)
            assert stream.read(256) == b"P"


@pytest.mark.parametrize(
    "registration_boundary",
    ["ordinary", "boundary", "timeout", "paused-timeout", "revoked-timeout"],
)
def test_ordinary_service_accepts_and_recovers_a_job_under_current_authority(
    registration_boundary: str,
) -> None:
    """Attach to stock OpenCode and recover through the real durable broker."""
    binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
    if not binary:
        pytest.skip("Supply a stock OpenCode executable")
    day = datetime.now(UTC).date().isoformat()
    daily = f"dev/daily/{day}.md"
    plan = JobPlan(
        "synthetic-ordinary-capture",
        (
            DailyChange(
                DailyOutcome(
                    "queue-check-started",
                    "Started the fictional queue check.",
                    "attempted",
                    (Evidence(USER_TURN),),
                    "fixture-queue",
                    source_role="worker-analysis",
                )
            ),
        ),
    )

    held_prompt = "Hold this fictional turn at the provider."
    entered, release = Event(), Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Make one real native tool call for the selected synthetic analysis."""
        deadline.remaining()
        if registration_boundary == "boundary" and held_prompt in request.text:
            entered.set()
            deadline.wait(release)
        if ANALYSIS in request.text and not tool_reply_count(request):
            return tool_reply(
                "memory_propose",
                {"destination": daily, "content": canonical_job_payload(plan)},
            )
        return ProviderReply(content="Fictional turn completed.")

    with (
        isolated_environment(project_discovery=True, claude_discovery=False) as state,
        synthetic_provider(respond) as endpoint,
    ):
        work, personal, vault, plugin, ledger, control, recovery = (
            state.root / name
            for name in (
                "work",
                "personal",
                "vault",
                "plugin",
                "ledger",
                "control",
                "recovery",
            )
        )
        for path in (work, personal, vault, plugin, ledger, control, recovery):
            path.mkdir(mode=0o700)
        path = vault / daily
        path.parent.mkdir(parents=True)
        original = b"# Daily\n\nA fictional human entry.\n"
        path.write_bytes(original)
        approval = control / "work-approval.json"
        write_private(approval, {"scope": "fictional approved checkout"})
        read = ReadAccess(
            vault,
            "verified-work",
            "trusted-compatible-text-http-explicit-key",
            lexical_roots=("dev/daily",),
        )
        source_registry = control / "sources.json"
        fixture = (
            Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
        )
        (plugin / "index.js").write_bytes(fixture.read_bytes())
        (plugin / "package.json").write_text('{"type":"module"}')
        runtime = ProviderRuntime(
            state.root,
            work,
            work,
            personal,
            work,
            LoopbackClient(endpoint.url, state.password),
            endpoint,
            ResponseState(),
            "",
            "openai-compatible",
            32000,
        )
        runtime.write_config(
            state.root / "config/opencode",
            {
                "update": "disable",
                "model": "chosen/fixture",
                "providers": {"chosen": runtime.provider("normal")},
                "agents": {"writer": {"mode": "subagent"}, "title": {"disabled": True}},
                "permissions": [
                    {"action": "memory_propose", "resource": "*", "effect": "allow"}
                ],
                "mcp": ordinary_mcp(state.root, sys.executable),
                "compaction": {"auto": False, "background": False},
                "plugins": [
                    {
                        "package": str(plugin),
                        "options": {
                            "operation": "memory_propose",
                            "originRegistry": True,
                            "originRegistryPath": str(source_registry),
                        },
                    }
                ],
            },
        )
        verify_debug_paths(state, binary=binary)
        with (
            owned_process(
                [sys.executable, "-I", "-c", PROTECTED_PROCESS], state, cwd=work
            ) as protected,
            owned_process(
                [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"],
                state,
                cwd=work,
            ) as child,
        ):
            ready = Deadline.after(5)
            while "protected" not in protected.text():
                sleep(min(0.01, ready.remaining()))
            with pytest.raises(PermissionError):
                os.readlink(f"/proc/{protected.pid}/fd/0")
            url = child.wait_url()
            runtime.client = LoopbackClient(url, state.password)
            info = object_value(runtime.api("/api/info").data)
            service_state = state.root / "state/opencode"
            service_state.mkdir(mode=0o755, exist_ok=True)
            registration = service_state / "service.json"
            record = {
                "id": "fixture-service",
                "url": url,
                "pid": child.pid,
                "version": info["version"],
                "password": state.password,
            }
            fd = os.open(registration, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                json.dump(record, stream)

            def bind(pid: int) -> NormalNativeAccess:
                """Return the managed native-service binding for a host-observed PID."""
                return attach_normal_service(
                    registration,
                    expected_pid=pid,
                    work_config=approval,
                    work_roots=(work,),
                    actor_id="fictional-owner",
                    deadline=Deadline.after(6),
                )

            with pytest.raises(CaptureDenied, match="registration"):
                bind(os.getpid())
            registration.write_text(json.dumps({**record, "url": endpoint.url}))
            with pytest.raises(
                CaptureDenied, match="Selected runtime listener FD required"
            ):
                bind(child.pid)
            assert not endpoint.receipts
            registration.write_text(json.dumps(record))
            access = bind(child.pid)
            assert access.runtime_version == info["version"]

            def selected(origin: NativeOrigin) -> ReadAccess:
                """Return only the approved checkout and logical actor's read access."""
                if origin.location != str(work) or origin.actor_id != "fictional-owner":
                    raise CaptureDenied("Fictional scope denied")
                return read

            def owner(
                directory: Path, *, ordinary_controls: bool = False
            ) -> CaptureService:
                """Build a real capture owner for the already-running program."""
                return CaptureService(
                    CaptureAuthority(vault, daily_directory="dev/daily"),
                    read,
                    access,
                    state_directory=ledger,
                    control_directory=directory,
                    select_read=selected,
                    ordinary_controls=ordinary_controls,
                )

            budget = Deadline.after(25)
            with owner(control) as live:
                root = runtime.session(provider_id="chosen", extra={"agent": "plan"})
                context = live.observe(root, budget)
                live.control(live.control_capability, "confirm-policy")
                live.enable(
                    live.control_capability,
                    context,
                    destinations=(daily,),
                    mode="work-plan",
                    deadline=budget,
                )
                if registration_boundary == "boundary":
                    try:
                        assert (
                            runtime.api(
                                f"/api/session/{root}/prompt", {"text": held_prompt}
                            ).status
                            == 200
                        )
                        assert entered.wait(5)
                        fresh = live.observe(root, Deadline.after(5))
                        with pytest.raises(
                            CaptureDenied, match="empty or completed native boundary"
                        ):
                            live.enable(
                                live.control_capability,
                                fresh,
                                destinations=(daily,),
                                mode="work-plan",
                                deadline=Deadline.after(5),
                            )
                    finally:
                        release.set()
                    runtime.wait(root, deadline=Deadline.after(15))
                    fresh = live.observe(root, Deadline.after(5))
                    live.enable(
                        live.control_capability,
                        fresh,
                        destinations=(daily,),
                        mode="work-plan",
                        deadline=Deadline.after(5),
                    )
                    assert live.checkpoint(fresh, Deadline.after(5)) is None
                    return
                assert runtime.turn(root, USER_TURN)["outcome"] == "succeeded"
                checkpoint = live.checkpoint(context, budget)
                assert checkpoint is not None
                analysis = live.create_analysis(
                    context, checkpoint.checkpoint_id, budget
                )
                source = live.source_registration(analysis, budget)
                write_private(source_registry, {analysis.session_id: source})
                live.prompt_analysis(analysis, ANALYSIS, budget)
                if registration_boundary.endswith("timeout"):
                    if registration_boundary == "paused-timeout":
                        live.control(live.control_capability, "pause-all")
                    elif registration_boundary == "revoked-timeout":
                        live.control(live.control_capability, "revoke", context=context)
                    with pytest.raises(CaptureDenied, match="association"):
                        live.expire_analysis(live.observe(root, budget), analysis)
                    assert live.expire_analysis(context, analysis).status == "timed-out"
                    assert live.expire_analysis(context, analysis).status == "timed-out"
                    assert live.status(context, budget)["capture_result"] == {
                        "status": "pending",
                        "reason": "timed-out",
                    }
                    runtime.wait(analysis.session_id, deadline=budget)
                    with pytest.raises(CaptureDenied, match="expired"):
                        live.complete_analysis(analysis, budget)
                    with pytest.raises(CaptureDenied, match="expired"):
                        live.remember(analysis, plan, budget)
                    assert path.read_bytes() == original
                    if registration_boundary != "timeout":
                        return
                    assert (
                        runtime.turn(root, "A later fictional work result.")["outcome"]
                        == "succeeded"
                    )
                    assert live.checkpoint(context, budget) is not None
                    return
                runtime.wait(analysis.session_id, deadline=budget)
                accepted = live.remember(analysis, plan, budget)
                assert live.expire_analysis(context, analysis).job == accepted
                assert accepted.accepted and accepted.job_id and accepted.cursor == 0
                job_file = ledger / "jobs" / f"{accepted.job_id}.json"
                envelope = json.loads(private_bytes(job_file))["data"]["envelope"]
                assert envelope["origin"] == {
                    "session_id": analysis.session_id,
                    "root_id": root,
                    "location": str(work),
                    "incarnation": source["incarnation"],
                    "actor_id": "fictional-owner",
                }
                assert path.read_bytes() == original
                registration.chmod(0o644)
                with pytest.raises(
                    CaptureDenied, match="Private OpenCode service registration"
                ):
                    live.apply(context, accepted.job_id)
                registration.chmod(0o600)
                approval.chmod(0o644)
                with pytest.raises(ValueError, match="Bounded private source required"):
                    live.apply(context, accepted.job_id)
                assert path.read_bytes() == original
                approval.chmod(0o600)
                chat = live._chat_key(live._context(context).origin)
                live.control(live.control_capability, "pause-all")

            model_calls = len(endpoint.receipts)
            with owner(recovery, ordinary_controls=True) as restored:
                assert inspect_job(restored.jobs, accepted.job_id).cursor == 0
                assert restored.jobs._controller["manual_pause"] is True
                assert (
                    restored.inputs.inspect(checkpoint.checkpoint_id).job_id
                    == accepted.job_id
                )
                scope = restored.authority.register_scope(str(work), mode="work-plan")
                restored.authority.register_grant(MemoryCaptureGrant(scope, (daily,)))
                with pytest.raises(CaptureDenied):
                    restored.retry(
                        restored.control_capability,
                        accepted.job_id,
                        current_scope=scope,
                    )
                restored.control(restored.control_capability, "confirm-policy")
                restored.control(restored.control_capability, "resume-all")
                assert restored.jobs._chats()[chat]["controls"] == [
                    envelope["control_id"]
                ]
                with restored.authority._lock:
                    restored.jobs.set_chat_off(chat, off=True)
                with pytest.raises(
                    CaptureDenied, match="Original controller capture veto"
                ):
                    restored.retry(
                        restored.control_capability,
                        accepted.job_id,
                        current_scope=scope,
                    )
                with restored.authority._lock:
                    restored.jobs.set_chat_off(chat, off=False)
                outcome = restored.retry(
                    restored.control_capability, accepted.job_id, current_scope=scope
                )
                assert outcome.status == "applied" and outcome.cursor == 1
                assert (
                    json.loads(private_bytes(job_file))["data"]["envelope"] == envelope
                )
                assert path.read_bytes().startswith(original)
                assert path.read_text().count("Started the fictional queue check.") == 1
                assert len(endpoint.receipts) == model_calls


def test_deleted_worktree_pending_job_recovers_from_parent_checkout() -> None:
    """A job accepted in a temporary linked git worktree recovers after deletion."""
    binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
    if not binary:
        pytest.skip("Supply a stock OpenCode executable")
    import shutil
    from hashlib import sha256
    from zoneinfo import ZoneInfo

    zone = ZoneInfo("Europe/Warsaw")
    day = datetime.now(zone).date().isoformat()
    daily = f"dev/daily/{day}.md"
    project_note = "dev/projects/Queue.md"
    findings_note = "wiki/concepts/Queue Findings.md"
    plan = JobPlan(
        "synthetic-worktree-recovery",
        (
            DailyChange(
                DailyOutcome(
                    "worktree-bug-fix",
                    "Verified the fictional worktree bug fix.",
                    "attempted",
                    (Evidence(USER_TURN),),
                    "fixture-queue",
                    source_role="worker-analysis",
                )
            ),
        ),
    )

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return one proposal tool call for the worktree analysis worker."""
        deadline.remaining()
        if ANALYSIS in request.text and not tool_reply_count(request):
            return tool_reply(
                "memory_propose",
                {"destination": daily, "content": canonical_job_payload(plan)},
            )
        return ProviderReply(content="Fictional worktree turn completed.")

    with (
        isolated_environment(project_discovery=True, claude_discovery=False) as state,
        synthetic_provider(respond) as endpoint,
    ):
        work, personal, vault, plugin, ledger, control, recovery = (
            state.root / name
            for name in (
                "work",
                "personal",
                "vault",
                "plugin",
                "ledger",
                "control",
                "recovery",
            )
        )
        for folder in (work, personal, vault, plugin, ledger, control, recovery):
            folder.mkdir(mode=0o700)
        _init_git_repo(work)
        bug_wt = state.root / "ephemeral-bug-wt"
        _add_git_worktree(work, bug_wt, "fix/ephemeral-wt")
        for note in (daily, project_note, findings_note):
            target = vault / note
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("# Daily\n\nA fictional human entry.\n")
        original = (vault / daily).read_bytes()
        registry_path = state.root / "registry.json"
        write_private(
            registry_path,
            {
                "version": 1,
                "purpose": "work-memory-project-registry",
                "vault": str(vault),
                "projects": {
                    "queue": {
                        "roots": [str(work)],
                        "memory": {
                            "routers": [
                                {
                                    "path": project_note,
                                    "selector": "",
                                    "role": "subject",
                                    "key": "queue",
                                }
                            ],
                            "project_state": project_note,
                            "findings": findings_note,
                            "recall_notes": [],
                        },
                    }
                },
            },
        )
        approval = control / "work-approval.json"
        write_private(approval, {"scope": "fictional approved checkout"})
        purpose = state.root / "purpose.json"
        write_private(
            purpose,
            {
                "version": 1,
                "purpose": "evidenced-memory",
                "mode": "work-plan",
                "targets": [
                    {"kind": "daily", "destination": daily},
                    {"kind": "project-v1", "destination": project_note},
                    {"kind": "observation-v1", "destination": findings_note},
                ],
            },
        )
        policy = AutomaticCapturePolicy(
            purpose, sha256(private_bytes(purpose)).hexdigest()
        )
        selection = RegistrySelection(
            vault, registry_path, (ledger,), "fictional-owner", "fixture"
        )
        grant = registry_capture_grant(
            selection,
            {
                "project": "queue",
                "registry_revision": sha256(private_bytes(registry_path)).hexdigest(),
            },
        )
        source_registry = control / "sources.json"
        fixture = (
            Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
        )
        (plugin / "index.js").write_bytes(fixture.read_bytes())
        (plugin / "package.json").write_text('{"type":"module"}')
        runtime = ProviderRuntime(
            state.root,
            work,
            work,
            personal,
            work,
            LoopbackClient(endpoint.url, state.password),
            endpoint,
            ResponseState(),
            "",
            "openai-compatible",
            32000,
        )
        runtime.write_config(
            state.root / "config/opencode",
            {
                "update": "disable",
                "model": "chosen/fixture",
                "providers": {"chosen": runtime.provider("normal")},
                "agents": {"writer": {"mode": "subagent"}, "title": {"disabled": True}},
                "permissions": [
                    {"action": "memory_propose", "resource": "*", "effect": "allow"}
                ],
                "mcp": ordinary_mcp(state.root, sys.executable),
                "compaction": {"auto": False, "background": False},
                "plugins": [
                    {
                        "package": str(plugin),
                        "options": {
                            "operation": "memory_propose",
                            "originRegistry": True,
                            "originRegistryPath": str(source_registry),
                        },
                    }
                ],
            },
        )
        verify_debug_paths(state, binary=binary)
        with owned_process(
            [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"], state, cwd=work
        ) as child:
            url = child.wait_url()
            runtime.client = LoopbackClient(url, state.password)
            info = object_value(runtime.api("/api/info").data)
            service_state = state.root / "state/opencode"
            service_state.mkdir(mode=0o755, exist_ok=True)
            registration = service_state / "service.json"
            record = {
                "id": "fixture-service",
                "url": url,
                "pid": child.pid,
                "version": info["version"],
                "password": state.password,
            }
            fd = os.open(registration, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                json.dump(record, stream)
            access = attach_normal_service(
                registration,
                expected_pid=child.pid,
                work_config=approval,
                work_roots=(work,),
                actor_id="fictional-owner",
                deadline=Deadline.after(6),
            )

            def build_owner(directory: Path) -> CaptureService:
                registry = ProjectRegistryAccess(
                    selection, grant.require_current, grant, allow_worktrees=True
                )
                return CaptureService(
                    CaptureAuthority(
                        vault,
                        daily_directory="dev/daily",
                        publication_destinations=(project_note,),
                    ),
                    registry._read_access(grant.project),
                    access,
                    state_directory=ledger,
                    control_directory=directory,
                    select_read=registry.capture_read,
                    timezone=zone,
                    automatic_policy=policy,
                    registry=registry,
                    ordinary_controls=True,
                )

            budget = Deadline.after(25)
            with build_owner(control) as live:
                root = runtime.session(
                    provider_id="chosen", location=bug_wt, extra={"agent": "plan"}
                )
                context = live.observe(root, budget)
                live.control(live.control_capability, "confirm-policy")
                live.enable(
                    live.control_capability,
                    context,
                    destinations=(daily, project_note, findings_note),
                    mode="work-plan",
                    deadline=budget,
                )
                assert runtime.turn(root, USER_TURN, bug_wt)["outcome"] == "succeeded"
                checkpoint = live.checkpoint(context, budget)
                assert checkpoint is not None
                analysis = live.create_analysis(
                    context, checkpoint.checkpoint_id, budget
                )
                source = live.source_registration(analysis, budget)
                write_private(source_registry, {analysis.session_id: source})
                live.prompt_analysis(analysis, ANALYSIS, budget)
                runtime.wait(analysis.session_id, deadline=budget)
                accepted = live.remember(analysis, plan, budget)
                assert accepted.accepted and accepted.job_id and accepted.cursor == 0
                live.control(live.control_capability, "pause-all")

            # Remove the temporary worktree before retrying from the main checkout.
            shutil.rmtree(bug_wt)
            assert not bug_wt.exists()
            model_calls = len(endpoint.receipts)
            with build_owner(recovery) as restored:
                restored.control(restored.control_capability, "confirm-policy")
                restored.control(restored.control_capability, "resume-all")
                listed = recovery_command(
                    restored, {"command": "pending-captures", "location": str(work)}
                )
                assert listed == {
                    "status": "listed",
                    "paused": False,
                    "jobs": [
                        {
                            "job_id": accepted.job_id,
                            "saved": [],
                            "remaining": [daily],
                        }
                    ],
                }
                retried = recovery_command(
                    restored,
                    {
                        "command": "retry-capture",
                        "location": str(work),
                        "job_id": accepted.job_id,
                    },
                )
                assert isinstance(retried, dict) and retried["status"] == "applied"
                assert (vault / daily).read_bytes().startswith(original)
                assert (vault / daily).read_text().count(
                    "Verified the fictional worktree bug fix."
                ) == 1
                assert len(endpoint.receipts) == model_calls
