"""Ordinary OpenCode capture with the actual plugin, scheduler, and durable owner."""

import fcntl
import http.client
import json
import os
import pty
import re
import select
import socket
import struct
import subprocess
import sys
import termios
import time
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from threading import Event
from typing import Literal
from zoneinfo import ZoneInfo

import pytest
from test_background import actual_prompt
from test_normal_recall import _add_git_worktree, _init_git_repo, ordinary_mcp

from work_memory_runtime.capture_service import EMPTY_ANALYSIS_PAYLOAD
from work_memory_runtime.deployment_config import private_bytes, write_private
from work_memory_runtime.memory import (
    DailyChange,
    DailyOutcome,
    Evidence,
    JobPlan,
    NoteRef,
    PreferenceChange,
    PreferenceOperation,
    TaskFacts,
    canonical_job_payload,
)
from work_memory_runtime.memory.jobs import PublicationChange
from work_memory_runtime.memory.publication import Publication
from work_memory_runtime.provider_runtime import (
    ProviderRuntime,
    ResponseState,
    object_value,
    string_value,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    OwnedProcess,
    ProviderReply,
    ProviderRequest,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)
from work_memory_runtime.worker_runtime import (
    object_list,
    tool_reply,
    tool_reply_count,
    user_text,
)

ISSUE_URL = "https://issues.example.test/browse/FIXTURE-42"
UNRELATED_URL = "https://issues.example.test/browse/OTHER-9"
QUERY_URL = "https://issues.example.test/browse/QUERY-17?view=details"
CONFLICT_URLS = (
    "https://issues.example.test/browse/CONFLICT-5",
    "https://other.example.test/browse/CONFLICT-5",
)
ASSISTANT_URL = "https://assistant.example.test/browse/MADEUP-12"
ISSUE_LINE = f"- Referenced issue: [FIXTURE-42]({ISSUE_URL})"
PREFERENCE = "wiki/concepts/Fixture writing preference.md"
PREFERENCE_STATEMENTS = (
    "Open the fixture draft with the result.",
    "Put the unresolved fixture blocker first.",
)
TURN = (
    "Please save this daily work update: I started the fictional queue check. "
    f"See [FIXTURE-42]({ISSUE_URL}). Context: <{UNRELATED_URL}>, {QUERY_URL}, "
    f"<{CONFLICT_URLS[0]}> and <{CONFLICT_URLS[1]}>. "
    "Do not use tools in the foreground."
)
SUMMARY = "Started the fictional queue check."
RESUMED_TURN = "I finished the fictional queue check."
RESUMED_SUMMARY = "Finished the fictional queue check."
NO_CHANGE_TURN = "What is two plus two?"
TOOL_TURN = "I started the fictional queue check. Run the ordinary read-only check."
TOOL_RESULT = "Fictional MCP result payload. " * 440
TOOL_FOLLOWUP = "Fictional main work proceeds normally." + " More visible detail." * 105
ARTICLE_TITLE = "Fixture Bundle Modes"
ARTICLE_DIRECTORY = "wiki/concepts/queue"
ARTICLE = f"{ARTICLE_DIRECTORY}/{ARTICLE_TITLE}.md"
ARTICLE_LINK = "https://docs.example.test/fixture-bundle-v2"
ARTICLE_TURNS = (
    "Investigate the fixture bundle installation modes.",
    "How do the fixture media tests change the setup?",
    "Can you infer a rule that the reference does not support?",
)
ARTICLE_FACTS = (
    "The fixture bundle is sufficient for non-media tests. "
    f"See the [fixture reference]({ARTICLE_LINK}).",
    "The fixture media tests require a separate recorder setup.",
    "This fixture statement is absent from the actual response.",
)
MULTILINE_EVIDENCE = "Fictional source excerpt.\n# Quoted heading\n```quoted-fence"
ROLLOVER_CLOCK = """
import sys
from datetime import datetime, timedelta
from pathlib import Path

from work_memory_runtime import normal_capture

rollover = Path(sys.argv.pop(1))

class FixtureClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + timedelta(days=int(rollover.exists()))

normal_capture.datetime = FixtureClock
raise SystemExit(normal_capture.main())
"""
INTERRUPT = """
import os
import signal
import sys
from types import CodeType

from work_memory_runtime.normal_capture import main

def interrupt(code: CodeType, offset: int, result: object) -> None:
    if code.co_name == 'link_job' and code.co_filename.endswith('/checkpoints.py'):
        sys.monitoring.set_events(5, 0)
        os.kill(os.getpid(), signal.SIGTERM)
        raise OSError('Synthetic interruption after accepting a job')

sys.monitoring.use_tool_id(5, 'synthetic-owner-interruption')
sys.monitoring.register_callback(5, sys.monitoring.events.PY_RETURN, interrupt)
sys.monitoring.set_events(5, sys.monitoring.events.PY_RETURN)
raise SystemExit(main())
"""
REGISTRATION_FAILURE = """
import sys
from types import CodeType

from work_memory_runtime.capture_authority import CaptureDenied
from work_memory_runtime.native_capture import NativeCapture
from work_memory_runtime.normal_capture import main

kind = sys.argv.pop(1)
exception = CaptureDenied if kind == 'registration-denied' else TimeoutError
target = NativeCapture.register_root.__code__

def fail(code: CodeType, offset: int) -> None:
    sys.monitoring.set_local_events(5, target, 0)
    raise exception('private fixture registration detail')

sys.monitoring.use_tool_id(5, 'synthetic-registration-failure')
sys.monitoring.register_callback(5, sys.monitoring.events.PY_START, fail)
sys.monitoring.set_local_events(5, target, sys.monitoring.events.PY_START)
raise SystemExit(main())
"""
TRANSIENT_BINDING_FAILURE = """
import sys
from pathlib import Path
from threading import current_thread, main_thread
from types import CodeType

from work_memory_runtime.capture_authority import CaptureDenied
from work_memory_runtime.normal_capture import main
from work_memory_runtime.normal_native import NormalNativeAccess

trigger = Path(sys.argv.pop(1))
target = NormalNativeAccess.validate.__code__

def fail_once(code: CodeType, offset: int) -> None:
    if trigger.is_file() and current_thread() is main_thread():
        sys.monitoring.set_local_events(5, target, 0)
        raise CaptureDenied('Synthetic transient listener verification failure')

sys.monitoring.use_tool_id(5, 'synthetic-transient-native-binding')
sys.monitoring.register_callback(5, sys.monitoring.events.PY_START, fail_once)
sys.monitoring.set_local_events(5, target, sys.monitoring.events.PY_START)
raise SystemExit(main())
"""
LOST_CAPTURE_RESPONSE = """
import sys
import time
from types import CodeType

from work_memory_runtime.capture_service import CaptureService
from work_memory_runtime.normal_capture import main

target = getattr(CaptureService, sys.argv.pop(1)).__code__

def delay_response(code: CodeType, offset: int, result: object) -> None:
    sys.monitoring.set_local_events(5, target, 0)
    time.sleep(3.4)

sys.monitoring.use_tool_id(5, 'synthetic-capture-response-loss')
sys.monitoring.register_callback(5, sys.monitoring.events.PY_RETURN, delay_response)
sys.monitoring.set_local_events(5, target, sys.monitoring.events.PY_RETURN)
raise SystemExit(main())
"""
LOST_NOT_READY_RESPONSE = """
import sys
import time
from pathlib import Path
from types import CodeType

from work_memory_runtime.native_capture import NativeCapture
from work_memory_runtime.normal_capture import main

release = Path(sys.argv.pop(1))
target = NativeCapture.collect_completed.__code__

def delay_not_ready(code: CodeType, offset: int, result: object) -> None:
    if result == 'not-ready':
        sys.monitoring.set_local_events(5, target, 0)
        release.touch()
        time.sleep(3.4)

sys.monitoring.use_tool_id(5, 'synthetic-not-ready-response-loss')
sys.monitoring.register_callback(5, sys.monitoring.events.PY_RETURN, delay_not_ready)
sys.monitoring.set_local_events(5, target, sys.monitoring.events.PY_RETURN)
raise SystemExit(main())
"""


def assert_tui_review(
    binary: str,
    url: str,
    session: str,
    cwd: Path,
    env: dict[str, str],
    job: str | None,
    path: str,
    *,
    coverage: bytes | None = None,
    change_capture: Callable[[str], dict[str, object]] | None = None,
) -> None:
    """Verify a saved outcome or inspect a pending job in the ordinary TUI."""
    master, slave = pty.openpty()
    client: subprocess.Popen[bytes] | None = None
    output = bytearray()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 144, 0, 0))
        client = subprocess.Popen(
            [binary, "--server", url, "--session", session],
            cwd=cwd,
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
        )

        def wait_for(needle: bytes) -> None:
            """Read terminal output until the requested label is rendered."""
            deadline = Deadline.after(25)
            while needle not in output:
                assert client is not None and client.poll() is None, bytes(
                    output[-5000:]
                )
                try:
                    timeout = min(0.05, deadline.remaining())
                except TimeoutError as error:
                    raise AssertionError(bytes(output[-5000:])) from error
                if select.select([master], [], [], timeout)[0]:
                    data = os.read(master, 65536)
                    output.extend(data)
                    if b"\x1b[6n" in data:
                        os.write(master, b"\x1b[1;1R")

        wait_for(b"Fictional main work proceeds normally.")
        mode = "on" if job is None else "paused"
        wait_for(f"Recall ready · Capture {mode}".encode())
        os.write(master, b"\x10")
        wait_for(b"Search commands")
        os.write(master, b"Work memory capture review")
        wait_for(b"Work memory capture review")
        os.write(master, b"\r")
        if job is None:
            wait_for(f"Applied: {path}".encode())
            if coverage is not None:
                wait_for(coverage)
        else:
            wait_for(f"Job {job[:12]}".encode())
            os.write(master, b"\x1b[B")
            os.write(master, b"\r")
            wait_for(f"Remaining: {path}".encode())
        if change_capture is not None:
            os.write(master, b"\x1b")
            assert change_capture("off") == {"status": "effective"}
            # The terminal can repaint just the changed suffix of "Capture on".
            wait_for(b"ff for this chat")
            assert change_capture("on") == {"status": "effective"}
    finally:
        if client is not None and client.poll() is None:
            client.terminate()
            try:
                client.wait(timeout=8)
            except subprocess.TimeoutExpired:
                client.kill()
                client.wait(timeout=3)
        os.close(slave)
        os.close(master)


def assert_tui_capture_control(
    binary: str, url: str, cwd: Path, env: dict[str, str], *, session: str | None = None
) -> None:
    """Opt out in a blank composer or enable future capture in the reopened chat."""
    command = b"memory-capture-off" if session is None else b"memory-capture-on"
    args = [binary, "--server", url]
    if session is not None:
        args.extend(["--session", session])
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 144, 0, 0))
        with subprocess.Popen(
            args,
            cwd=cwd,
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
        ) as client:
            output = bytearray()

            def wait_for(needle: bytes) -> None:
                """Wait for rendered text while replying to terminal probes."""
                deadline = Deadline.after(20)
                while needle not in output:
                    assert client.poll() is None, bytes(output[-4000:])
                    try:
                        timeout = min(0.05, deadline.remaining())
                    except TimeoutError as error:
                        text = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", output)
                        raise AssertionError(
                            text[-3000:].decode(errors="replace")
                        ) from error
                    if select.select([master], [], [], timeout)[0]:
                        part = os.read(master, 65536)
                        output.extend(part)
                        if b"\x1b[6n" in part:
                            os.write(master, b"\x1b[1;1R")

            try:
                wait_for(
                    b"chosen"
                    if session is None
                    else b"Run /memory-capture-on to resume"
                )
                output.clear()
                os.write(master, b"/" + command)
                wait_for(command)
                os.write(master, b"\r")
                wait_for(
                    b"Recall ready \xc2\xb7 Capture off for this chat"
                    if session is None
                    else b"Capture resume requested; send the next prompt"
                )
            finally:
                client.terminate()
                try:
                    client.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    client.kill()
    finally:
        os.close(slave)
        os.close(master)


def assert_daily_digest(
    binary: str,
    url: str,
    session: str,
    cwd: Path,
    env: dict[str, str],
    marker: Path,
    *,
    repeated: bool = False,
    unassigned: bool = False,
) -> None:
    """Observe the stock Full TUI's automatic focused write and daily marker."""
    master, slave = pty.openpty()
    client: subprocess.Popen[bytes] | None = None
    output = bytearray()
    label = b"Pending memory review."
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 144, 0, 0))
        client = subprocess.Popen(
            [binary, "--server", url, "--session", session],
            cwd=cwd,
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
        )

        def draw(deadline: Deadline) -> None:
            """Drain a native terminal frame, answering only a cursor query."""
            assert client is not None and client.poll() is None, bytes(output[-4000:])
            if select.select([master], [], [], min(0.05, deadline.remaining()))[0]:
                data = os.read(master, 65536)
                output.extend(data)
                if b"\x1b[6n" in data:
                    os.write(master, b"\x1b[1;1R")

        ready = Deadline.after(20)
        ready_label = (
            b"ctrl+p" if unassigned else "Recall ready · Capture paused".encode()
        )
        while ready_label not in output:
            draw(ready)
        assert label not in output
        assert marker.is_file() == repeated
        before = marker.read_bytes() if repeated else None
        os.write(master, b"\x1b[I")
        if repeated or unassigned:
            wait = Deadline.after(5)
            with pytest.raises(TimeoutError):
                while label not in output:
                    draw(wait)
            assert (marker.read_bytes() if marker.is_file() else None) == before
        else:
            wait = Deadline.after(15)
            while label not in output or not marker.is_file():
                draw(wait)
            assert b"Queue Findings" in output
    finally:
        if client is not None and client.poll() is None:
            client.terminate()
            try:
                client.wait(timeout=8)
            except subprocess.TimeoutExpired:
                client.kill()
                client.wait(timeout=3)
        os.close(slave)
        os.close(master)


def preference_reply(projection: dict[str, object]) -> ProviderReply:
    """Produce a preference-only proposal for either observed fixture directive."""
    for index, statement in enumerate(PREFERENCE_STATEMENTS, start=1):
        directive = f"Remember for future writing in queue: {statement}"
        if directive not in str(projection["evidence"]):
            continue
        plan = JobPlan(
            str(projection["logical_id"]),
            (
                PreferenceOperation(
                    NoteRef(PREFERENCE),
                    PreferenceChange(
                        f"fixture-preference-{index}",
                        "writing",
                        statement,
                        TaskFacts("writing", "queue"),
                        (Evidence(directive),),
                        kind="explicit-durable",
                    ),
                ),
            ),
        )
        return tool_reply(
            "memory_propose",
            {
                "destination": str(projection["anchor"]),
                "content": canonical_job_payload(plan),
            },
        )
    return tool_reply(
        "memory_propose",
        {
            "destination": str(projection["anchor"]),
            "content": EMPTY_ANALYSIS_PAYLOAD,
        },
    )


def article_reply(projection: dict[str, object]) -> ProviderReply:
    """Propose an article from observed fixture text or exercise a forged quote."""
    assert projection["article_directory"] == ARTICLE_DIRECTORY
    evidence = str(projection["evidence"])
    logical_id = str(projection["logical_id"])
    selected = next(
        (i for i, turn in enumerate(ARTICLE_TURNS) if turn in evidence), None
    )
    payload = EMPTY_ANALYSIS_PAYLOAD
    if selected is not None:
        if selected == 0:
            assert TOOL_RESULT[:100] not in evidence
            assert ARTICLE_FACTS[0] in evidence
            partial = projection["partial_capture"]
            assert isinstance(partial, dict) and partial["omitted"] == 2
        elif selected == 1:
            assert ARTICLE_FACTS[1] in evidence
        change = PublicationChange(
            NoteRef(ARTICLE),
            Publication(
                logical_id,
                json.dumps(
                    {
                        "schema": "article-v1",
                        "title": ARTICLE_TITLE,
                        "summary": ARTICLE_FACTS[selected].split(" See the")[0],
                        "scope": "Fixture bundle v2",
                        "limitations": "Based on the fictional reference.",
                    },
                    sort_keys=True,
                ),
                (Evidence(ARTICLE_FACTS[selected], role="interpretation"),),
            ),
        )
        payload = canonical_job_payload(JobPlan(logical_id, (change,)))
    return tool_reply(
        "memory_propose", {"destination": str(projection["anchor"]), "content": payload}
    )


@pytest.mark.parametrize(
    "scenario",
    [
        "ordinary-turn",
        "slow-analysis",
        "restart-retry",
        "large-tool-result",
        "follows-by-default",
        "one-shot",
        "unsupported-default-agent",
        "daily-digest",
        "auto-lifecycle",
        "auto-controls",
        "worktree-move",
        "continuous-switch-controls",
        "agent-switch-controls",
        "reverse-agent-switch-controls",
        "compaction-switch-controls",
        "large-chat-controls",
        "analysis-timeout",
        "preference-correction",
        "article-capture",
        "article-retry",
        "registration-denied",
        "registration-unavailable",
        "binding-revalidation",
        "binding-drift",
        "prepared-response-lost",
        "registration-response-lost",
        "collection-response-lost",
        "bootstrap-response-lost",
        "multiline-daily-evidence",
    ],
)
def test_normal_opencode_automatically_captures_and_can_retry(
    scenario: str,
) -> None:
    """Use a normal server and real installed owner, without an executable pin."""
    binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
    python = os.environ.get("WORK_MEMORY_DEPLOY_PYTHON")
    if not binary or not python:
        pytest.skip("Supply stock OpenCode and the installed candidate wheel")
    interrupt = scenario in ("restart-retry", "article-retry")
    slow_analysis = scenario == "slow-analysis"
    hard_timeout = scenario == "analysis-timeout"
    analysis_delayed = Event()
    large_tool = scenario == "large-tool-result"
    daemon_loss: Literal["default", "one-shot"] | None = (
        "default"
        if scenario == "follows-by-default"
        else "one-shot"
        if scenario == "one-shot"
        else None
    )
    custom_default = scenario == "unsupported-default-agent"
    digest_review = scenario == "daily-digest"
    large_chat = scenario == "large-chat-controls"
    switch_controls = scenario in (
        "continuous-switch-controls",
        "agent-switch-controls",
        "reverse-agent-switch-controls",
        "compaction-switch-controls",
    )
    worktree_move = scenario == "worktree-move"
    auto_controls = switch_controls or scenario in (
        "auto-controls",
        "large-chat-controls",
        "worktree-move",
    )
    auto_resume = auto_controls or scenario == "auto-lifecycle"
    preference_review = scenario == "preference-correction"
    articles = scenario in ("article-capture", "article-retry")
    registration_failure = scenario in (
        "registration-denied",
        "registration-unavailable",
    )
    binding_revalidation = scenario == "binding-revalidation"
    binding_drift = scenario == "binding-drift"
    lost_collection = scenario == "collection-response-lost"
    lost_bootstrap = scenario == "bootstrap-response-lost"
    multiline_daily = scenario == "multiline-daily-evidence"
    lost_response = lost_collection or scenario in (
        "prepared-response-lost",
        "registration-response-lost",
        "bootstrap-response-lost",
    )
    runtime_root = Path(__file__).parent.parent
    day = datetime.now(ZoneInfo("Europe/Warsaw")).date()
    daily = f"dev/daily/{day.isoformat()}.md"
    expected = ARTICLE if articles else daily
    summaries = ResponseState()
    background_report = Event()
    checking_empty_turn = Event()
    finish_empty_turn = Event()
    checked_large_tool = Event()
    collection_release: Path | None = None
    turn = TOOL_TURN + " More fictional input." * 105 if large_tool else TURN
    if articles:
        turn = ARTICLE_TURNS[0]
    implicit_agent = not interrupt and daemon_loss is None

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Respond to the actual worker proposal, using the selected fixture anchor."""
        deadline.remaining()
        if "<template>" in request.text:
            return summaries.respond(request, deadline)
        background_notice = (
            "<background-result" in request.text
            and "Purpose-restricted memory analysis" in request.text
        )
        if background_notice:
            background_report.set()
        if "evidenced-memory-proposal-v1" not in request.text:
            if articles:
                prompt = user_text(request)
                if ARTICLE_TURNS[2] in prompt:
                    return ProviderReply(
                        content="The fictional reference is inconclusive."
                    )
                if ARTICLE_TURNS[1] in prompt:
                    return ProviderReply(content=ARTICLE_FACTS[1])
                if ARTICLE_TURNS[0] in prompt:
                    if not tool_reply_count(request):
                        return tool_reply("ordinary_check", {})
                    return ProviderReply(
                        content=TOOL_FOLLOWUP * 3 + "\n\n" + ARTICLE_FACTS[0]
                    )
            if large_tool and TOOL_TURN in request.text and not background_notice:
                if not tool_reply_count(request):
                    return tool_reply("ordinary_check", {})
                return ProviderReply(content=TOOL_FOLLOWUP)
            if multiline_daily and not background_notice:
                return ProviderReply(content=MULTILINE_EVIDENCE)
            return ProviderReply(
                content=f"Fictional main work proceeds normally. {ASSISTANT_URL}"
            )
        if tool_reply_count(request):
            return ProviderReply(content="Fictional main work proceeds normally.")
        if collection_release is not None:
            while not collection_release.is_file():
                time.sleep(min(0.035, deadline.remaining()))
        if hard_timeout and not analysis_delayed.is_set():
            analysis_delayed.set()
            deadline.wait(finish_empty_turn)
        if slow_analysis and not analysis_delayed.is_set():
            analysis_delayed.set()
            # Exercise the old 60s cutoff using the real installed scheduler.
            time.sleep(65)
        projection = actual_prompt(request)
        if articles:
            return article_reply(projection)
        if preference_review:
            return preference_reply(projection)
        batch = None
        if large_tool:
            partial = projection["partial_capture"]
            assert isinstance(partial, dict)
            assert partial["total"] == 2 and partial["omitted"] == 1
            assert TOOL_RESULT[:100] not in str(projection["evidence"])
            batch = partial["batch"]
            if batch == 1:
                checked_large_tool.set()
        if NO_CHANGE_TURN in str(projection["evidence"]) or batch == 2:
            checking_empty_turn.set()
            deadline.wait(finish_empty_turn)
            return tool_reply(
                "memory_propose",
                {
                    "destination": str(projection["anchor"]),
                    "content": EMPTY_ANALYSIS_PAYLOAD,
                },
            )
        resumed = auto_controls and RESUMED_TURN in str(projection["evidence"])
        assert resumed or turn in str(projection["evidence"])
        plan = JobPlan(
            str(projection["logical_id"]),
            (
                DailyChange(
                    DailyOutcome(
                        "fixture-check-resumed" if resumed else "fixture-check",
                        RESUMED_SUMMARY if resumed else SUMMARY,
                        "attempted",
                        (
                            Evidence(
                                TOOL_TURN
                                if large_tool
                                else RESUMED_TURN
                                if resumed
                                else "I started the fictional queue check."
                            ),
                        ),
                        "queue"
                        if large_tool
                        else "queue: FIXTURE-42, QUERY-17, CONFLICT-5, MADEUP-12",
                        source_role="worker-analysis",
                    )
                ),
            ),
        )
        wire = canonical_job_payload(plan)
        if multiline_daily:
            manifest = json.loads(wire)
            operation = manifest["changes"][0]
            payload = json.loads(operation["payload"])
            payload["evidence"][0]["text"] = MULTILINE_EVIDENCE
            operation["payload"] = json.dumps(payload, sort_keys=True)
            wire = json.dumps(manifest, sort_keys=True)
        return tool_reply(
            "memory_propose",
            {
                "destination": str(projection["anchor"]),
                "content": wire,
            },
        )

    with (
        isolated_environment(project_discovery=True, claude_discovery=False) as fixture,
        synthetic_provider(
            respond, request_timeout=90 if hard_timeout or slow_analysis else 25
        ) as endpoint,
    ):
        work, personal, vault, ledger = (
            fixture.root / name for name in ("work", "personal", "vault", "ledger")
        )
        for path in (work, personal, vault, ledger):
            path.mkdir(mode=0o700)
        project, findings = "dev/projects/Queue.md", "wiki/concepts/Queue Findings.md"
        for name in (project, findings, daily):
            (vault / name).parent.mkdir(parents=True, exist_ok=True)
            (vault / name).write_text("# Fictional note\n\nA human entry stays.\n")
        (vault / "AGENTS.md").write_text(
            "---\nowner: human\n---\n# Fictional safeguards\n"
        )
        original = (vault / daily).read_bytes()
        secondary, other = (
            fixture.root / "second-checkout",
            fixture.root / "other-project",
        )
        other_project = "dev/projects/Other Queue.md"
        if preference_review or articles:
            secondary.mkdir(mode=0o700)
            other.mkdir(mode=0o700)
            (vault / other_project).write_text(
                "# Other queue\n\nAn unrelated project.\n"
            )
        if articles:
            (vault / ARTICLE_DIRECTORY).mkdir(mode=0o700)
        plugin = runtime_root / "normal-recall"
        digest_sources: dict[str, JSONValue] = {}
        if lost_bootstrap or hard_timeout:
            plugin = fixture.root / "normal-recall"
            plugin.mkdir(mode=0o700)
            for name in ("index.js", "tui.js", "package.json"):
                write_private(
                    plugin / name, (runtime_root / "normal-recall" / name).read_bytes()
                )
            background = fixture.root / "background"
            background.mkdir(mode=0o700)
            source = (runtime_root / "background/capture-plugin.mjs").read_text()
            response = "const waiter = requests.get(event.request_id);"
            assert source.count(response) == 1
            # Let registration finish but drop its scheduler-to-plugin reply.
            if lost_bootstrap:
                source = source.replace(
                    response,
                    "if (event.status === 'ready') return;\n              " + response,
                )
            else:
                source = source.replace(
                    "'-m', 'work_memory_runtime.background', descriptorPath",
                    "'-c', 'from pathlib import Path; import sys; "
                    "from work_memory_runtime.background import BackgroundScheduler; "
                    "from work_memory_runtime.background import main; "
                    "original = BackgroundScheduler.__init__; "
                    "BackgroundScheduler.__init__ = lambda self, path: "
                    "original(self, path, analysis_timeout=30); main()', "
                    "descriptorPath",
                )
            write_private(background / "capture-plugin.mjs", source.encode())
        if digest_review or auto_controls:
            (vault / findings).write_text(
                "---\ntitle: Fictional finding\ntype: concept\n"
                "tags: [technical-observation]\nsources: []\n"
                "confirmation: provisional\n---\n# Fictional finding\n"
            )
            release = fixture.root / "approved-release"
            release.mkdir(mode=0o700)
            plugin = release / "normal-recall"
            plugin.mkdir(mode=0o700)
            for name in ("index.js", "tui.js", "package.json"):
                write_private(
                    plugin / name, (runtime_root / "normal-recall" / name).read_bytes()
                )
            renderer = release / "background/capture-client/tui.tsx"
            renderer.parent.parent.mkdir(mode=0o700)
            renderer.parent.mkdir(mode=0o700)
            if auto_controls:
                write_private(
                    release / "background/capture-plugin.mjs",
                    (runtime_root / "background/capture-plugin.mjs").read_bytes(),
                )
            write_private(
                renderer,
                (runtime_root / "background/capture-client/tui.tsx").read_bytes(),
            )
            digest_sources = {
                name: {
                    "path": str(path),
                    "revision": sha256(private_bytes(path)).hexdigest(),
                }
                for name, path in (("tui", plugin / "tui.js"), ("renderer", renderer))
            }
        config = Path(fixture.env["HOME"]) / ".config/opencode-work-memory"
        config.mkdir(mode=0o700, parents=True)
        registry, recall, approval = (
            config / name
            for name in ("registry.json", "normal-recall.json", "normal-capture.json")
        )
        write_private(
            registry,
            {
                "version": 1,
                "purpose": "work-memory-project-registry",
                "vault": str(vault),
                "projects": {
                    "queue": {
                        "roots": [str(work), str(secondary)]
                        if preference_review or articles
                        else [str(work)],
                        "memory": {
                            "project_state": project,
                            "findings": findings,
                            "routers": [
                                {
                                    "path": project,
                                    "selector": "",
                                    "role": "subject",
                                    "key": "queue",
                                }
                            ],
                            "recall_notes": [PREFERENCE] if preference_review else [],
                            **(
                                {"article_directory": ARTICLE_DIRECTORY}
                                if articles
                                else {}
                            ),
                        },
                    },
                    **(
                        {
                            "other": {
                                "roots": [str(other)],
                                "memory": {
                                    "routers": [
                                        {
                                            "path": other_project,
                                            "selector": "",
                                            "role": "subject",
                                            "key": "other",
                                        }
                                    ],
                                    "recall_notes": [],
                                },
                            }
                        }
                        if preference_review or articles
                        else {}
                    ),
                },
            },
        )
        write_private(
            recall,
            {
                "version": 1,
                "python": python,
                "vault": str(vault),
                "registry": str(registry),
                "environment": "fixture",
                "standalone_root": None,
            },
        )
        registration = config / "service.json"
        write_private(
            approval,
            {
                "version": 1,
                "recall_revision": sha256(private_bytes(recall)).hexdigest(),
                "state": str(ledger),
                "service": str(registration),
                "actor_id": "fictional-operator",
                "registry_capture": {
                    "project": "queue",
                    "registry_revision": sha256(private_bytes(registry)).hexdigest(),
                    **({"preference": PREFERENCE} if preference_review else {}),
                },
                **({"digest": digest_sources} if digest_sources else {}),
                **({"auto_resume": True} if auto_resume else {}),
            },
        )
        native = ProviderRuntime(
            fixture.root,
            work,
            work,
            personal,
            work,
            LoopbackClient(endpoint.url, fixture.password),
            endpoint,
            ResponseState(),
            "",
            "openai-compatible",
            32000,
        )

        def review(session: JSONValue) -> dict[str, JSONValue]:
            """Read the native review RPC for one chat without prompting a model."""
            reply = native.api(
                "/api/rpc/work-memory.normal-recall/inspectCapture",
                {"input": {"sessionID": session}},
            )
            assert reply.status == 200, reply.text
            return object_value(object_value(reply.data)["output"])

        global_path = fixture.root / "config/opencode"
        native.write_config(
            global_path,
            {
                "update": "disable",
                "model": "chosen/fixture",
                "providers": {"chosen": native.provider("normal")},
                "agents": {
                    "title": {"disabled": True},
                    **(
                        {"fixture-default": {"mode": "primary"}}
                        if custom_default
                        else {}
                    ),
                },
                **({"default_agent": "fixture-default"} if custom_default else {}),
                "compaction": {"auto": False, "background": False},
                "plugins": [str(plugin)],
                "mcp": ordinary_mcp(
                    fixture.root, sys.executable, result_text=TOOL_RESULT
                )
                if large_tool or articles
                else ordinary_mcp(fixture.root, sys.executable),
            },
        )
        original_config = (global_path / "opencode.json").read_bytes()
        command = [python, "-I", "-B", "-m", "work_memory_runtime.normal_capture"]

        def control(
            action: str,
            *,
            job: str | None = None,
            session: str | None = None,
            denied: bool = False,
        ) -> dict[str, object]:
            """Run an operator command using the protected approval in the fixture."""
            args = [*command, action, "--approval", str(approval)]
            if job is not None:
                args += ["--job", job]
            if session is not None:
                args += ["--session", session]
            result = subprocess.run(
                args,
                cwd=work,
                env=fixture.env,
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            assert result.returncode == (2 if denied else 0), result.stdout
            if denied:
                assert result.stdout.startswith("Ordinary capture unavailable")
                return {}
            return json.loads(result.stdout)

        def ready(output: Path, status: str = "paused", *, count: int = 1) -> None:
            """Wait for the requested owner acknowledgements within the deadline."""
            deadline = Deadline.after(18)
            marker = f'{{"status":"{status}"}}'
            while True:
                text = output.read_text()
                if text.count(marker) >= count:
                    return
                assert "Ordinary capture unavailable" not in text, text
                assert "unrecognized arguments:" not in text, text
                time.sleep(min(0.025, deadline.remaining()))

        def register_engine(engine: OwnedProcess) -> str:
            """Publish the fixture daemon's actual identity and return its URL."""
            url = engine.wait_url()
            native.client = LoopbackClient(url, fixture.password)
            staged = registration.with_suffix(".staged")
            write_private(
                staged,
                {
                    "id": "fictional-native",
                    "version": object_value(native.api("/api/info").data)["version"],
                    "url": url,
                    "pid": engine.pid,
                    "password": fixture.password,
                },
            )
            staged.replace(registration)
            return url

        verify_debug_paths(fixture, binary=binary)
        daemon = [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"]
        with ExitStack() as processes:
            auto_owner = None
            rollover = fixture.root / "new-warsaw-day"
            follow = [
                python,
                "-I",
                "-B",
                "-c",
                ROLLOVER_CLOCK,
                str(rollover),
                "serve",
                "--approval",
                str(approval),
            ]
            if auto_resume:
                auto_owner = processes.enter_context(
                    owned_process(
                        follow,
                        fixture,
                        cwd=work,
                        terminate_timeout=8,
                    )
                )
                ready(auto_owner.output, "waiting-for-service")
            engine = processes.enter_context(owned_process(daemon, fixture, cwd=work))
            url = register_engine(engine)
            if auto_owner is not None:
                ready(auto_owner.output, "ready")
                assert control("health")["paused"] is False
                if not auto_controls:
                    engine.child.terminate()
                    engine.child.wait(timeout=8)
                    ready(auto_owner.output, "waiting-for-service", count=2)
                    engine = processes.enter_context(
                        owned_process(daemon, fixture, cwd=work)
                    )
                    register_engine(engine)
                    ready(auto_owner.output, "ready", count=2)
                    rollover.touch()
                    ready(auto_owner.output, "ready", count=3)
                    assert control("health")["paused"] is False
                    assert control("pause-all") == {"status": "effective"}
                    auto_owner.child.terminate()
                    auto_owner.child.wait(timeout=8)
                    with owned_process(follow, fixture, cwd=work) as paused_owner:
                        ready(paused_owner.output)
                        assert control("health")["paused"] is True
                        assert control("resume-all") == {"status": "effective"}
                    changed = approval.with_suffix(".staged")
                    write_private(changed, private_bytes(approval) + b"\n")
                    changed.replace(approval)
                    with owned_process(follow, fixture, cwd=work) as blocked_owner:
                        ready(blocked_owner.output)
                        health = control("health")
                        assert (
                            health["paused"] is True
                            and health["application_policy"] == "blocked"
                        )
                        control("resume-all", denied=True)
                    assert not endpoint.receipts
                    assert (
                        global_path / "opencode.json"
                    ).read_bytes() == original_config
                    return
                assert_tui_capture_control(binary, url, work, fixture.env)
                roots = object_list(
                    object_value(native.api("/api/session").data)["data"]
                )
                assert len(roots) == 1
                root = string_value(roots[0]["id"])
                assert not endpoint.receipts

                def mode(session_id: str) -> object:
                    """Read the composer status from the actual normal RPC."""
                    response = native.api(
                        "/api/rpc/work-memory.normal-recall/memoryStatus",
                        {"input": {"sessionID": session_id}},
                    )
                    assert response.status == 200
                    return object_value(object_value(response.data)["output"])[
                        "capture"
                    ]

                assert mode(root) == "off"
                if switch_controls and scenario != "reverse-agent-switch-controls":
                    assert (
                        native.api(
                            f"/api/session/{root}/agent", {"agent": "plan"}
                        ).status
                        == 204
                    )
                off_turn = "This fictional turn took place with capture off."
                if large_chat:
                    off_turn += " Historical synthetic input." * 6000
                assert native.turn(root, off_turn)["outcome"] == "succeeded"
                assert not list((ledger / "jobs").glob("*.json"))
                assert not any(
                    "evidenced-memory-proposal-v1" in r.text for r in endpoint.receipts
                )
                fork = native.api(f"/api/session/{root}/fork", {})
                assert fork.status == 200
                fork_id = string_value(
                    object_value(object_value(fork.data)["data"])["id"]
                )
                control("off", session=fork_id, denied=True)
                control("on", session=fork_id, denied=True)
                fresh = native.session(provider_id="chosen", extra={"agent": "plan"})
                assert mode(fresh) == "inactive"
                if large_chat:
                    context = native.api(f"/api/session/{root}/context")
                    assert len(context.text.encode()) > 131072
                assert control("on", session=root) == {"status": "effective"}
                assert native.turn(root, TURN)["outcome"] == "succeeded"
                deadline = Deadline.after(35)
                while SUMMARY not in (vault / daily).read_text():
                    try:
                        time.sleep(min(0.05, deadline.remaining()))
                    except TimeoutError as error:
                        raise AssertionError(
                            (
                                review(root),
                                control("health"),
                                auto_owner.text(),
                                engine.text(),
                            )
                        ) from error
                analyses = [
                    r.text
                    for r in endpoint.receipts
                    if "evidenced-memory-proposal-v1" in r.text
                ]
                assert analyses and all(
                    "This fictional turn took place with capture off." not in text
                    and "Historical synthetic input." not in text
                    for text in analyses
                )
                if large_chat:
                    assert mode(root) == "on"
                    assert control("off", session=root) == {"status": "effective"}
                    disabled = "This later fictional result must not be backfilled."
                    assert native.turn(root, disabled)["outcome"] == "succeeded"
                    assert control("on", session=root) == {"status": "effective"}
                    assert native.turn(root, RESUMED_TURN)["outcome"] == "succeeded"
                    deadline = Deadline.after(35)
                    while RESUMED_SUMMARY not in (vault / daily).read_text():
                        time.sleep(min(0.05, deadline.remaining()))
                    assert mode(root) == "on"
                    assert all(
                        disabled not in receipt.text
                        and "This fictional turn took place with capture off."
                        not in receipt.text
                        and "Historical synthetic input." not in receipt.text
                        for receipt in endpoint.receipts
                        if "evidenced-memory-proposal-v1" in receipt.text
                    )
                    return
                if worktree_move:
                    _init_git_repo(work)
                    bug_wt = fixture.root / "bug-worktree"
                    _add_git_worktree(work, bug_wt, "fix/capture-wt")
                    scratch = fixture.root / "scratch-dir"
                    scratch.mkdir(mode=0o700)

                    def status_at(session_id: str, loc: Path) -> dict[str, JSONValue]:
                        """Read memoryStatus at the requested native location."""
                        response = native.api(
                            "/api/rpc/work-memory.normal-recall/memoryStatus",
                            {"input": {"sessionID": session_id}},
                            location=loc,
                        )
                        assert response.status == 200
                        return object_value(object_value(response.data)["output"])

                    # Moving the active chat to a brand-new linked git worktree
                    # keeps recall active and auto-continues capture cleanly.
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    assert (
                        native.api(
                            f"/api/session/{root}/move", {"directory": str(bug_wt)}
                        ).status
                        == 204
                    )
                    before = len(endpoint.receipts)
                    assert (
                        native.turn(root, RESUMED_TURN, bug_wt)["outcome"]
                        == "succeeded"
                    )
                    deadline = Deadline.after(35)
                    while RESUMED_SUMMARY not in (vault / daily).read_text():
                        try:
                            time.sleep(min(0.05, deadline.remaining()))
                        except TimeoutError as error:
                            rev = native.api(
                                "/api/rpc/work-memory.normal-recall/inspectCapture",
                                {"input": {"sessionID": root}},
                                location=bug_wt,
                            ).data
                            raise AssertionError(
                                (
                                    status_at(root, bug_wt),
                                    rev,
                                    control("health"),
                                    [r.text[:240] for r in endpoint.receipts[before:]],
                                )
                            ) from error
                    assert status_at(root, bug_wt) == {
                        "status": "ready",
                        "capture": "on",
                        "digest": json.loads(
                            private_bytes(ledger / "normal-capture-owner.json")
                        )["data"]["run"],
                    }
                    assert all(
                        "This fictional turn took place with capture off." not in r.text
                        for r in endpoint.receipts[before:]
                        if "evidenced-memory-proposal-v1" in r.text
                    )
                    # Moving to a safe non-worktree directory pauses memory
                    # without locking the chat, and returning resumes capture.
                    assert (
                        native.api(
                            f"/api/session/{root}/move", {"directory": str(scratch)}
                        ).status
                        == 204
                    )
                    outside = "This fictional turn runs outside project scope."
                    before_outside = len(endpoint.receipts)
                    assert native.turn(root, outside, scratch)["outcome"] == "succeeded"
                    assert status_at(root, scratch) == {"status": "paused"}
                    assert not any(
                        "evidenced-memory-proposal-v1" in r.text
                        for r in endpoint.receipts[before_outside:]
                    )
                    assert (
                        native.api(
                            f"/api/session/{root}/move", {"directory": str(work)}
                        ).status
                        == 204
                    )
                    assert status_at(root, work)["status"] == "ready"
                    # Per-chat capture opt-out persists across a worktree move.
                    opted_out = native.session(
                        provider_id="chosen", extra={"agent": "plan"}
                    )
                    assert control("off", session=opted_out) == {"status": "effective"}
                    assert (
                        native.api(
                            f"/api/session/{opted_out}/move",
                            {"directory": str(bug_wt)},
                        ).status
                        == 204
                    )
                    assert status_at(opted_out, bug_wt)["capture"] == "off"
                    before_off = len(endpoint.receipts)
                    assert (
                        native.turn(opted_out, "Opted-out turn in worktree.", bug_wt)[
                            "outcome"
                        ]
                        == "succeeded"
                    )
                    assert not any(
                        "evidenced-memory-proposal-v1" in r.text
                        for r in endpoint.receipts[before_off:]
                    )
                    assert (
                        global_path / "opencode.json"
                    ).read_bytes() == original_config
                    return
                if scenario == "continuous-switch-controls":
                    for index, agent in enumerate(("build", "plan", "build")):
                        before = len(endpoint.receipts)
                        assert (
                            native.api(
                                f"/api/session/{root}/agent", {"agent": agent}
                            ).status
                            == 204
                        )
                        assert mode(root) == "on"
                        marker = f"{RESUMED_TURN} Switch continuity {index}."
                        assert native.turn(root, marker)["outcome"] == "succeeded"
                        deadline = Deadline.after(35)
                        while not any(
                            marker in receipt.text
                            and "evidenced-memory-proposal-v1" in receipt.text
                            for receipt in endpoint.receipts[before:]
                        ):
                            time.sleep(min(0.05, deadline.remaining()))
                        deadline = Deadline.after(35)
                        while True:
                            session_review = review(root)
                            latest = session_review.get("latest")
                            if isinstance(latest, dict) and latest.get("status") in (
                                "applied",
                                "no-change",
                            ):
                                break
                            time.sleep(min(0.05, deadline.remaining()))
                        assert mode(root) == "on"
                    # Unsupported-agent round trips must not preserve a lease.
                    assert (
                        native.api(
                            f"/api/session/{root}/agent", {"agent": "general"}
                        ).status
                        == 204
                    )
                    assert (
                        native.api(
                            f"/api/session/{root}/agent", {"agent": "plan"}
                        ).status
                        == 204
                    )
                    deadline = Deadline.after(10)
                    while mode(root) == "on":
                        time.sleep(min(0.025, deadline.remaining()))
                    assert native.turn(root, RESUMED_TURN)["outcome"] == "succeeded"
                    assert mode(root) == "needs-on"
                    return
                if switch_controls:
                    assert mode(root) == "on"
                    switched = native.api(
                        f"/api/session/{root}/agent",
                        {
                            "agent": "plan"
                            if scenario == "reverse-agent-switch-controls"
                            else "build"
                        },
                    )
                    assert switched.status == 204
                    if scenario == "compaction-switch-controls":
                        compacted = native.api(f"/api/session/{root}/compact", {})
                        assert compacted.status == 200
                        deadline = Deadline.after(15)
                        while (
                            '"type":"compaction"'
                            not in native.api(f"/api/session/{root}/context").text
                        ):
                            time.sleep(min(0.025, deadline.remaining()))
                    disabled = "This fictional switched-agent interval is excluded."
                    assert control("off", session=root) == {"status": "effective"}
                    assert native.turn(root, disabled)["outcome"] == "succeeded"
                    assert control("on", session=root) == {"status": "effective"}
                    assert native.turn(root, RESUMED_TURN)["outcome"] == "succeeded"
                    deadline = Deadline.after(35)
                    while RESUMED_SUMMARY not in (vault / daily).read_text():
                        try:
                            time.sleep(min(0.05, deadline.remaining()))
                        except TimeoutError as error:
                            raise AssertionError(
                                (review(root), auto_owner.text(), engine.text())
                            ) from error
                    assert mode(root) == "on", review(root)
                    assert all(
                        disabled not in receipt.text
                        for receipt in endpoint.receipts
                        if "evidenced-memory-proposal-v1" in receipt.text
                    )
                    if scenario == "agent-switch-controls":
                        # Capture off remains latched across supported mode changes.
                        assert control("off", session=root) == {"status": "effective"}
                        assert (
                            native.api(
                                f"/api/session/{root}/agent", {"agent": "plan"}
                            ).status
                            == 204
                        )
                        assert native.turn(root, disabled)["outcome"] == "succeeded"
                        assert mode(root) == "off"
                        assert control("on", session=root) == {"status": "effective"}
                        assert native.turn(root, RESUMED_TURN)["outcome"] == "succeeded"
                        assert mode(root) == "on"
                    return
                original_job = next((ledger / "jobs").glob("*.json"))
                old_control = json.loads(private_bytes(original_job))["data"][
                    "envelope"
                ]["control_id"]
                assert control("off", session=root) == {"status": "effective"}
                assert control("pause-all") == {"status": "effective"}
                engine.child.terminate()
                engine.child.wait(timeout=8)
                ready(auto_owner.output, "waiting-for-service", count=2)
                engine = processes.enter_context(
                    owned_process(daemon, fixture, cwd=work)
                )
                url = register_engine(engine)
                ready(auto_owner.output, "paused")
                assert control("health")["paused"] is True
                assert (
                    native.turn(root, "Continue with capture paused.")["outcome"]
                    == "succeeded"
                )
                assert mode(root) == "paused"
                assert control("resume-all") == {"status": "effective"}
                assert mode(root) == "needs-on"
                before = len(endpoint.receipts)
                assert_tui_capture_control(binary, url, work, fixture.env, session=root)
                assert len(endpoint.receipts) == before
                assert native.turn(root, RESUMED_TURN)["outcome"] == "succeeded"
                deadline = Deadline.after(35)
                while RESUMED_SUMMARY not in (vault / daily).read_text():
                    time.sleep(min(0.05, deadline.remaining()))
                (new_job,) = set((ledger / "jobs").glob("*.json")) - {original_job}
                assert (
                    json.loads(private_bytes(new_job))["data"]["envelope"]["control_id"]
                    != old_control
                )
                controller = json.loads(private_bytes(ledger / "controller.json"))[
                    "data"
                ]
                assert any(
                    chat["off"] and old_control in chat["controls"]
                    for chat in controller["chats"].values()
                )
                assert all(
                    off_turn not in r.text
                    for r in endpoint.receipts[before:]
                    if "evidenced-memory-proposal-v1" in r.text
                )
                assert control("off", session=root) == {"status": "effective"}
                assert control("pause-all") == {"status": "effective"}
                rollover.touch()
                ready(auto_owner.output, "paused", count=2)
                assert control("health")["paused"] is True
                assert mode(root) == "off"
                run = json.loads(private_bytes(ledger / "normal-capture-owner.json"))[
                    "data"
                ]["run"]
                tomorrow = day.fromordinal(day.toordinal() + 1)
                policy = json.loads(
                    private_bytes(ledger / run / f"purpose-{tomorrow}.json")
                )
                assert policy["targets"][0]["destination"] == f"dev/daily/{tomorrow}.md"
                assert (global_path / "opencode.json").read_bytes() == original_config
                return
            serve = [*command, "serve", "--approval", str(approval)]
            if daemon_loss == "one-shot":
                serve.append("--no-follow-service")
            initial = (
                [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    INTERRUPT,
                    "serve",
                    "--approval",
                    str(approval),
                ]
                if interrupt
                else serve
            )
            if registration_failure:
                initial = [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    REGISTRATION_FAILURE,
                    scenario,
                    "serve",
                    "--approval",
                    str(approval),
                ]
            binding_trigger = fixture.root / "transient-binding-failure"
            if binding_revalidation:
                initial = [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    TRANSIENT_BINDING_FAILURE,
                    str(binding_trigger),
                    "serve",
                    "--approval",
                    str(approval),
                ]
            if lost_collection:
                collection_release = fixture.root / "allow-worker-to-finish"
                initial = [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    LOST_NOT_READY_RESPONSE,
                    str(collection_release),
                    "serve",
                    "--approval",
                    str(approval),
                ]
            elif lost_response and not lost_bootstrap:
                initial = [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    LOST_CAPTURE_RESPONSE,
                    "source_registration"
                    if scenario == "prepared-response-lost"
                    else "enable_configured",
                    "serve",
                    "--approval",
                    str(approval),
                ]
            with owned_process(
                initial, fixture, cwd=work, terminate_timeout=8
            ) as owner:
                ready(owner.output)
                assert control("health")["paused"] is True
                if digest_review:
                    root = native.session(provider_id="chosen", extra={"agent": "plan"})
                    run = json.loads(
                        private_bytes(ledger / "normal-capture-owner.json", limit=16384)
                    )["data"]["run"]
                    descriptor = json.loads(
                        private_bytes(ledger / run / "digest-ingress.json")
                    )["data"]
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                        peer.settimeout(8)
                        peer.connect(descriptor["socket"])
                        body = json.dumps({"command": "prepare", "session_id": root})
                        peer.sendall(
                            (
                                "POST /digest HTTP/1.1\r\nHost: local\r\n"
                                f"Authorization: Bearer {descriptor['token']}\r\n"
                                f"Content-Length: {len(body)}\r\n\r\n" + body
                            ).encode()
                        )
                        reply = http.client.HTTPResponse(peer)
                        reply.begin()
                        assert reply.status == 403
                    marker = ledger / "review-delivery.json"
                    personal_root = native.session(
                        provider_id="chosen", location=personal
                    )
                    assert_daily_digest(
                        binary,
                        url,
                        personal_root,
                        personal,
                        fixture.env,
                        marker,
                        unassigned=True,
                    )
                    before = native.api(f"/api/session/{root}/context").data
                    assert_daily_digest(binary, url, root, work, fixture.env, marker)
                    assert_daily_digest(
                        binary, url, root, work, fixture.env, marker, repeated=True
                    )
                    assert native.api(f"/api/session/{root}/context").data == before
                    assert not endpoint.receipts and not list(
                        (ledger / "jobs").glob("*.json")
                    )
                    assert (vault / daily).read_bytes() == original
                    return
                paused_root = native.session(
                    provider_id="chosen", extra={"agent": "plan"}
                )
                assert (
                    native.turn(paused_root, "Continue while capture is paused.")[
                        "outcome"
                    ]
                    == "succeeded"
                )
                assert list((ledger / "jobs").glob("*.json")) == []
                assert (vault / daily).read_bytes() == original
                assert control("confirm-policy") == {"status": "effective"}
                assert control("resume-all") == {"status": "effective"}
                if hard_timeout:
                    root = native.session(provider_id="chosen", extra={"agent": "plan"})
                    assert native.turn(root, TURN)["outcome"] == "succeeded"
                    deadline = Deadline.after(60)
                    while review(root).get("latest") != {
                        "status": "pending",
                        "reason": "timed-out",
                    }:
                        time.sleep(min(0.05, deadline.remaining()))
                    assert analysis_delayed.is_set()
                    finish_empty_turn.set()
                    # The late worker must never save; the next turn still can.
                    assert native.turn(root, TURN)["outcome"] == "succeeded"
                    deadline = Deadline.after(35)
                    while SUMMARY not in (vault / daily).read_text():
                        try:
                            time.sleep(min(0.05, deadline.remaining()))
                        except TimeoutError as error:
                            raise AssertionError(
                                (review(root), owner.text(), engine.text())
                            ) from error
                    assert len(list((ledger / "jobs").glob("*.json"))) == 1
                    return
                if preference_review:
                    preference = vault / PREFERENCE

                    def capture_preference(statement: str) -> None:
                        """Wait for an applied receipt from the native directive."""
                        root = native.session(
                            provider_id="chosen", extra={"agent": "plan"}
                        )
                        directive = f"Remember for future writing in queue: {statement}"
                        assert native.turn(root, directive)["outcome"] == "succeeded"
                        deadline = Deadline.after(28)
                        while True:
                            result = review(root).get("latest")
                            if result == {"status": "applied", "paths": [PREFERENCE]}:
                                return
                            assert (
                                not isinstance(result, dict)
                                or result.get("reason") != "proposal-rejected"
                            ), result
                            time.sleep(min(0.1, deadline.remaining()))

                    def probe(location: Path, text: str) -> tuple[str, str]:
                        """Return the native root and its foreground request context."""
                        root = native.session(
                            provider_id="chosen",
                            location=location,
                            extra={"agent": "plan"},
                        )
                        before = len(endpoint.receipts)
                        assert (
                            native.turn(root, text, location)["outcome"] == "succeeded"
                        )
                        requests = [
                            request.text
                            for request in endpoint.receipts[before:]
                            if json.dumps(text) in user_text(request)
                        ]
                        assert requests
                        return root, "\n".join(requests)

                    first, correction = PREFERENCE_STATEMENTS
                    capture_preference(first)
                    original_preference = preference.read_text()
                    assert (
                        "## confirmed\n" in original_preference
                        and first in original_preference
                    )
                    _, matching = probe(secondary, "Draft a short queue status note.")
                    assert (
                        first in matching
                        and "confirmation=confirmed" in matching
                        and PREFERENCE in matching
                    )
                    for location, prompt in (
                        (secondary, "Debug a queue failure."),
                        (other, "Draft a status note for the other project."),
                        (personal, "Draft a short personal note."),
                    ):
                        _, excluded = probe(location, prompt)
                        assert first not in excluded and PREFERENCE not in excluded
                    foreign, _ = probe(
                        other,
                        "Remember for future writing in other: Use a foreign heading.",
                    )
                    mode = native.api(
                        "/api/rpc/work-memory.normal-recall/memoryStatus",
                        {"input": {"sessionID": foreign}},
                        location=other,
                    )
                    assert mode.status == 200 and object_value(mode.data)["output"] == {
                        "status": "ready",
                        "capture": "none",
                    }
                    assert preference.read_text() == original_preference
                    capture_preference(correction)
                    retained = preference.read_text()
                    assert (
                        "Conflicting guidance retained for user resolution." in retained
                    )
                    assert first in retained and correction in retained
                    assert retained.count("Durable user confirmation ") == 2
                    _, disputed = probe(secondary, "Draft a queue handoff note.")
                    assert (
                        PREFERENCE in disputed and "confirmation=disputed" in disputed
                    )
                    assert "confirmation=confirmed" not in disputed
                    assert (vault / daily).read_bytes() == original
                    assert control("pause-all") == {"status": "effective"}
                    return
                created = native.api(
                    "/api/session",
                    {
                        **({} if implicit_agent else {"agent": "plan"}),
                        "location": {"directory": str(work)},
                    },
                )
                assert created.status == 200
                session = object_value(object_value(created.data)["data"])
                root = string_value(session["id"])
                assert session.get("agent") == (None if implicit_agent else "plan")
                assert native.turn(root, turn)["outcome"] == "succeeded"
                if implicit_agent:
                    rows = object_value(
                        native.api(f"/api/session/{root}/context").data
                    )["data"]
                    assert isinstance(rows, list)
                    agents = {
                        row.get("agent")
                        for row in rows
                        if isinstance(row, dict) and row.get("type") == "assistant"
                    }
                    assert agents == {"fixture-default" if custom_default else "build"}
                if registration_failure:
                    assert review(root)["latest"] == {
                        "status": "pending",
                        "reason": scenario,
                    }
                    mode = native.api(
                        "/api/rpc/work-memory.normal-recall/memoryStatus",
                        {"input": {"sessionID": root}},
                    )
                    assert mode.status == 200
                    assert object_value(mode.data)["output"] == {
                        "status": "ready",
                        "capture": "unavailable",
                    }
                    assert "Capture registration failed:" in owner.text()
                    assert "private fixture registration detail" not in owner.text()
                    checkpoints = control("health")["checkpoints"]
                    assert (
                        isinstance(checkpoints, dict) and checkpoints["retained"] == 0
                    )
                    assert not list((ledger / "jobs").glob("*.json"))
                    assert (vault / daily).read_bytes() == original
                    fresh = native.session(provider_id="chosen")
                    fresh_mode = native.api(
                        "/api/rpc/work-memory.normal-recall/memoryStatus",
                        {"input": {"sessionID": fresh}},
                    )
                    assert fresh_mode.status == 200
                    assert object_value(fresh_mode.data)["output"] == {
                        "status": "ready",
                        "capture": "inactive",
                    }
                    assert control("pause-all") == {"status": "effective"}
                    return
                if custom_default:
                    deadline = Deadline.after(12)
                    while control("status", session=root)["capture"]:
                        time.sleep(min(0.1, deadline.remaining()))
                    checkpoints = control("health")["checkpoints"]
                    assert (
                        isinstance(checkpoints, dict) and checkpoints["retained"] == 0
                    )
                    assert not list((ledger / "jobs").glob("*.json"))
                    assert (vault / daily).read_bytes() == original
                    assert not any(
                        "evidenced-memory-proposal-v1" in request.text
                        for request in endpoint.receipts
                    )
                    assert control("pause-all") == {"status": "effective"}
                    return
                # The interrupted owner can exit at acceptance before this read.
                if not lost_response and not interrupt:
                    assert control("status", session=root)["capture"] is True, (
                        engine.text() + owner.text()
                    )
                if large_tool:
                    assert (
                        TOOL_RESULT[:100]
                        in native.api(f"/api/session/{root}/context").text
                    )
                    Deadline.after(12).wait(checked_large_tool)
                deadline = Deadline.after(
                    100 if slow_analysis else 30 if lost_response else 55
                )
                while True:
                    jobs = list((ledger / "jobs").glob("*.json"))
                    if jobs:
                        record = json.loads(private_bytes(jobs[0]))["data"]
                        if interrupt or record["cursor"] == len(
                            record["envelope"]["files"]
                        ):
                            break
                    try:
                        time.sleep(min(0.05, deadline.remaining()))
                    except TimeoutError as error:
                        if lost_response:
                            workers = native.api(
                                f"/api/session?parentID={root}&limit=8"
                            )
                            assert workers.status == 200
                            children = object_list(object_value(workers.data)["data"])
                            worker_rows = []
                            for child in children:
                                response = native.api(
                                    f"/api/session/{child['id']}/context"
                                )
                                assert response.status == 200
                                rows = object_list(object_value(response.data)["data"])
                                worker_rows.append([row.get("type") for row in rows])
                            raise AssertionError(
                                f"No job; worker rows: {worker_rows}"
                            ) from error
                        if articles:
                            prompts = [
                                actual_prompt(request).get("partial_capture")
                                for request in endpoint.receipts
                                if "evidenced-memory-proposal-v1" in request.text
                                and not tool_reply_count(request)
                            ]
                            raise AssertionError((review(root), prompts)) from error
                        raise AssertionError(engine.text() + owner.text()) from error
                assert len(jobs) == 1
                job = jobs[0].stem
                if multiline_daily:
                    file = record["envelope"]["files"][0]
                    assert (
                        json.loads(file["payload"])["evidence"][0]["text"]
                        == MULTILINE_EVIDENCE
                    )
                    saved = (vault / daily).read_bytes()
                    assert saved.startswith(original)
                    assert (
                        sha256(saved).hexdigest()
                        == record["receipts"][0]["new_revision"]
                    )
                    literal = "\n".join(
                        "  " + line for line in MULTILINE_EVIDENCE.split("\n")
                    )
                    assert f"  ````\n{literal}\n  ````" in saved.decode()
                    assert review(root)["latest"] == {
                        "status": "applied",
                        "paths": [daily],
                    }
                    assert control("pause-all") == {"status": "effective"}
                    return
                if lost_response:
                    assert control("status", session=root)["capture"] is True
                    workers = native.api(f"/api/session?parentID={root}&limit=8")
                    assert workers.status == 200
                    (child,) = object_list(object_value(workers.data)["data"])
                    response = native.api(f"/api/session/{child['id']}/context")
                    assert response.status == 200
                    messages = object_list(object_value(response.data)["data"])
                    assert (
                        sum(message.get("type") == "user" for message in messages) == 1
                    )
                    assert review(root)["latest"] == {
                        "status": "applied",
                        "paths": [daily],
                    }
                    assert (vault / daily).read_bytes().startswith(original)
                    assert (vault / daily).read_text().count(SUMMARY) == 1
                    assert (
                        global_path / "opencode.json"
                    ).read_bytes() == original_config
                    assert control("pause-all") == {"status": "effective"}
                    return
                analysis_request = next(
                    request
                    for request in endpoint.receipts
                    if "evidenced-memory-proposal-v1" in request.text
                )
                writer_system = "\n".join(
                    str(message.get("content", ""))
                    for message in object_list(
                        analysis_request.body.get("messages", [])
                    )
                    if message.get("role") in ("system", "developer")
                )
                assert (
                    "A direct request in a completed user turn to save" in writer_system
                )
                assert (
                    "foreground tools does not prohibit your proposal-only call"
                    in writer_system
                )
                if interrupt:
                    assert owner.child.wait(timeout=12) == 0
                    assert (
                        record["cursor"] == 0
                        and (vault / daily).read_bytes() == original
                    )
                    if articles:
                        assert not (vault / ARTICLE).exists()
                elif articles:
                    article = vault / ARTICLE
                    saved = article.read_text()
                    assert (
                        ARTICLE_LINK in saved and "confirmation: provisional" in saved
                    )
                    assert review(root)["latest"] == {
                        "status": "applied",
                        "paths": [ARTICLE],
                    }
                    assert (vault / daily).read_bytes() == original
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    human = "\nA human annotation stays in place.\n"
                    article.write_text(saved + human)
                    assert native.turn(root, ARTICLE_TURNS[1])["outcome"] == "succeeded"
                    until = Deadline.after(32)
                    try:
                        while ARTICLE_FACTS[1] not in article.read_text():
                            latest = review(root).get("latest")
                            assert latest != {
                                "status": "pending",
                                "reason": "proposal-rejected",
                            }, owner.text()
                            time.sleep(min(0.08, until.remaining()))
                    except TimeoutError as error:
                        raise AssertionError(review(root)) from error
                    revised = article.read_text()
                    assert revised.endswith(human) and ARTICLE_FACTS[0] in revised
                    assert revised.count("### Finding ") == 2

                    for location, found in ((secondary, True), (other, False)):
                        reader = native.session(provider_id="chosen", location=location)
                        query = f"What did we learn about {ARTICLE_TITLE}?"
                        start = len(endpoint.receipts)
                        assert (
                            native.turn(reader, query, location)["outcome"]
                            == "succeeded"
                        )
                        foreground = next(
                            request
                            for request in endpoint.receipts[start:]
                            if query in user_text(request)
                        )
                        assert (ARTICLE in foreground.text) is found
                        search = native.api(
                            "/api/rpc/work-memory.normal-recall/searchMemory",
                            {"input": {"sessionID": reader, "query": ARTICLE_TITLE}},
                            location=location,
                        )
                        assert search.status == 200
                        result = object_value(object_value(search.data)["output"])
                        assert (ARTICLE in str(result["hits"])) is found

                    assert native.turn(root, ARTICLE_TURNS[2])["outcome"] == "succeeded"
                    until = Deadline.after(30)
                    while review(root).get("latest") != {
                        "status": "pending",
                        "reason": "proposal-rejected",
                    }:
                        time.sleep(min(0.08, until.remaining()))
                    assert article.read_text() == revised
                    assert len(list((ledger / "jobs").glob("*.json"))) == 2
                    assert control("pause-all") == {"status": "effective"}
                elif binding_revalidation or binding_drift:
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    saved = {p: p.read_bytes() for p in (jobs[0], vault / daily)}
                    input_file = ledger / "inputs.json"
                    inputs = json.loads(private_bytes(input_file))["data"]["records"]
                    locator = ledger / "normal-capture-owner.json"
                    first_run = json.loads(private_bytes(locator, limit=16384))["data"]
                    calls = len(endpoint.receipts)
                    if binding_revalidation:
                        binding_trigger.touch()
                        ready(owner.output, count=2)
                        second_run = json.loads(private_bytes(locator, limit=16384))[
                            "data"
                        ]
                        assert (
                            first_run["native_pid"]
                            == second_run["native_pid"]
                            == engine.pid
                        )
                        assert first_run["run"] != second_run["run"]
                        assert (
                            owner.child.poll() is None
                            and control("health")["paused"] is True
                        )
                    else:
                        changed = registration.with_suffix(".changed")
                        identity = json.loads(private_bytes(registration))
                        write_private(
                            changed, {**identity, "id": "different-registration"}
                        )
                        changed.replace(registration)
                        assert owner.child.wait(timeout=16) == 2
                        assert (
                            json.loads(private_bytes(locator, limit=16384))["data"]
                            == first_run
                        )
                    assert '{"status":"waiting-for-service"}' not in owner.text()
                    assert (
                        json.loads(private_bytes(ledger / "controller.json"))["data"][
                            "paused"
                        ]
                        is True
                    )
                    assert saved == {p: p.read_bytes() for p in saved}
                    retained = json.loads(private_bytes(input_file))["data"]["records"]
                    assert all(retained[key] == value for key, value in inputs.items())
                    # The native completion notice can still record an empty boundary
                    # after its foreground wait has finished.
                    assert all(
                        not retained[key]["messages"]
                        and retained[key]["checked"] is True
                        and retained[key]["job_id"] is None
                        for key in retained.keys() - inputs.keys()
                    )
                    assert len(endpoint.receipts) == calls
                elif daemon_loss is not None:
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    assert control("health")["paused"] is False
                    capture_files = [ledger / "inputs.json", jobs[0], vault / daily]
                    saved = {path: path.read_bytes() for path in capture_files}
                    calls = len(endpoint.receipts)
                    owner_pid = owner.pid
                    engine.child.terminate()
                    engine.child.wait(timeout=12)
                    if daemon_loss == "default":
                        ready(owner.output, "waiting-for-service")
                        assert (
                            json.loads(private_bytes(ledger / "controller.json"))[
                                "data"
                            ]["paused"]
                            is True
                        )
                        with owned_process(daemon, fixture, cwd=work) as restarted:
                            register_engine(restarted)
                            ready(owner.output, count=2)
                            assert (
                                restarted.pid != engine.pid and owner.pid == owner_pid
                            )
                            assert owner.child.poll() is None
                            assert control("health")["paused"] is True
                            published = json.loads(
                                private_bytes(ledger / "normal-capture-owner.json")
                            )["data"]
                            assert published["native_pid"] == restarted.pid
                            assert saved == {
                                path: path.read_bytes() for path in capture_files
                            }
                            assert len(endpoint.receipts) == calls
                            new_chat = native.session(
                                provider_id="chosen", extra={"agent": "plan"}
                            )
                            assert (
                                native.turn(
                                    new_chat, "Continue after restarting the service."
                                )["outcome"]
                                == "succeeded"
                            )
                            assert (
                                control("status", session=new_chat)["capture"] is False
                            )
                        ready(owner.output, "waiting-for-service", count=2)
                        changed = approval.with_suffix(".staged")
                        write_private(changed, private_bytes(approval) + b"\n")
                        changed.replace(approval)
                        assert owner.child.wait(timeout=10) == 2
                    else:
                        assert owner.child.wait(timeout=12) == 2
                        assert "waiting-for-service" not in owner.text()
                        with (ledger / "launcher.lock").open("rb") as lock:
                            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        assert len(endpoint.receipts) == calls
                    assert (
                        json.loads(private_bytes(ledger / "controller.json"))["data"][
                            "paused"
                        ]
                        is True
                    )
                    assert saved == {path: path.read_bytes() for path in capture_files}
                elif large_tool:
                    assert (vault / daily).read_bytes().startswith(original)
                    assert (vault / daily).read_text().count(SUMMARY) == 1
                    try:
                        Deadline.after(12).wait(checking_empty_turn)
                        snapshot = review(root)
                        assert snapshot["latest"] == {
                            "status": "pending",
                            "reason": "awaiting-acceptance",
                            "paths": [daily],
                        }
                        assert snapshot["coverage"] == {
                            "omitted": 1,
                            "pending": 1,
                            "read_limited": False,
                        }
                    finally:
                        finish_empty_turn.set()
                    complete = {
                        "omitted": 1,
                        "pending": 0,
                        "read_limited": False,
                    }
                    deadline = Deadline.after(20)
                    while control("status", session=root)["coverage"] != complete:
                        time.sleep(min(0.1, deadline.remaining()))
                    snapshot = review(root)
                    assert snapshot["latest"] == {"status": "applied", "paths": [daily]}
                    assert snapshot["coverage"] == complete
                    assert snapshot["jobs"] == []
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    before = len(endpoint.receipts)
                    assert_tui_review(
                        binary,
                        url,
                        root,
                        work,
                        fixture.env,
                        None,
                        daily,
                        coverage=b"Partial: 1 omitted, 0 pending",
                    )
                    assert len(endpoint.receipts) == before
                    assert control("pause-all") == {"status": "effective"}
                else:
                    assert (vault / daily).read_bytes().startswith(original)
                    assert (vault / daily).read_text().count(SUMMARY) == 1
                    saved = (vault / daily).read_text()
                    assert saved.count(ISSUE_LINE) == 1
                    assert ISSUE_URL not in record["envelope"]["files"][0]["payload"]
                    assert all(
                        ref not in saved
                        for ref in (
                            UNRELATED_URL,
                            QUERY_URL.split("?", 1)[0],
                            *CONFLICT_URLS,
                            ASSISTANT_URL,
                        )
                    )
                    assert review(root)["latest"] == {
                        "status": "applied",
                        "paths": [daily],
                    }
                    Deadline.after(12).wait(background_report)
                    native.wait(root, deadline=Deadline.after(12))
                    before = len(endpoint.receipts)
                    assert_tui_review(
                        binary,
                        url,
                        root,
                        work,
                        fixture.env,
                        None,
                        daily,
                        change_capture=lambda action: control(action, session=root),
                    )
                    assert len(endpoint.receipts) == before
                    empty = native.session(
                        provider_id="chosen", extra={"agent": "plan"}
                    )
                    try:
                        assert native.turn(empty, NO_CHANGE_TURN)["outcome"] == (
                            "succeeded"
                        )
                        Deadline.after(12).wait(checking_empty_turn)
                        assert review(empty)["latest"] == {
                            "status": "pending",
                            "reason": "awaiting-acceptance",
                        }
                    finally:
                        finish_empty_turn.set()
                    deadline = Deadline.after(20)
                    while review(empty).get("latest") != {"status": "no-change"}:
                        time.sleep(min(0.1, deadline.remaining()))
                    assert review(root)["latest"] == {
                        "status": "applied",
                        "paths": [daily],
                    }
                    compact = native.api(f"/api/session/{root}/compact", {})
                    assert 200 <= compact.status < 300
                    native.wait(root, deadline=Deadline.after(15))
                    assert control("status", session=root)["capture"] is False
                    assert (
                        '"type":"compaction"'
                        in native.api(f"/api/session/{root}/context").text
                    )
                    # An ordinary project override can still run OpenCode. It does
                    # not gain recall or capture even while the owner is resumed.
                    native.write_config(work, {"model": "chosen/fixture"})
                    overridden = native.session(
                        provider_id="chosen", extra={"agent": "plan"}
                    )
                    start = len(endpoint.receipts)
                    assert (
                        native.turn(overridden, "Continue in the overridden checkout.")[
                            "outcome"
                        ]
                        == "succeeded"
                    )
                    assert any(
                        "repo can override model" in request.text
                        for request in endpoint.receipts[start:]
                    )
                    assert all(
                        "# Prepared work memory" not in request.text
                        for request in endpoint.receipts[start:]
                    )
                    assert len(list((ledger / "jobs").glob("*.json"))) == 1
                    assert control("pause-all") == {"status": "effective"}
            if interrupt:
                # Stock OpenCode delivers one ordinary completion notice to the
                # parent when a linked child finishes. Finish that turn before
                # measuring calls made by the independent recovery operation.
                Deadline.after(12).wait(background_report)
                native.wait(root, deadline=Deadline.after(12))
                before = len(endpoint.receipts)
                with owned_process(
                    serve, fixture, cwd=work, terminate_timeout=8
                ) as recovered:
                    ready(recovered.output)
                    assert control("health")["paused"] is True
                    listed = control("pending")
                    assert listed["jobs"] == [
                        {"job_id": job, "saved": [], "remaining": [expected]}
                    ]
                    inspected = review(root)
                    assert inspected == {
                        "status": "available",
                        "paused": True,
                        "policy": control("health")["application_policy"],
                        "jobs": listed["jobs"],
                    }
                    implicit = native.api(
                        "/api/session", {"location": {"directory": str(work)}}
                    )
                    assert implicit.status == 200
                    implicit_chat = object_value(object_value(implicit.data)["data"])
                    assert implicit_chat.get("agent") is None
                    assert review(implicit_chat["id"]) == inspected
                    personal_chat = native.session(
                        provider_id="chosen", location=personal, extra={"agent": "plan"}
                    )
                    assert review(personal_chat) == {"status": "unavailable"}
                    assert_tui_review(
                        binary, url, root, work, fixture.env, job, expected
                    )
                    assert len(endpoint.receipts) == before
                    assert control("confirm-policy") == {"status": "effective"}
                    assert control("resume-all") == {"status": "effective"}
                    assert control("retry", job=job)["status"] == "applied"
                    assert len(endpoint.receipts) == before
                    if articles:
                        assert ARTICLE_LINK in (vault / ARTICLE).read_text()
                        assert (vault / ARTICLE).read_text().count("### Finding ") == 1
                        assert (vault / daily).read_bytes() == original
                    else:
                        assert (vault / daily).read_bytes().startswith(original)
                        assert (vault / daily).read_text().count(SUMMARY) == 1
                        assert (vault / daily).read_text().count(ISSUE_LINE) == 1
                    assert (
                        json.loads(private_bytes(jobs[0]))["data"]["envelope"]
                        == record["envelope"]
                    )
            assert (engine.child.poll() is not None) == (daemon_loss is not None)
            assert (global_path / "opencode.json").read_bytes() == original_config
