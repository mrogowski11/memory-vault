"""Real installed-runtime observations, not positive feasibility certification."""

import os
import re
import time
from collections.abc import Generator
from threading import Event

import pytest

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
    tool_reply,
    tool_reply_count,
    user_text,
)


@pytest.fixture
def plain_runtime() -> Generator[WorkerRuntime, None, None]:
    """Yield isolated runtime without plugin; startup/cleanup errors propagate."""
    with start_runtime() as runtime:
        yield runtime


def test_installed_runtime_creates_isolated_synthetic_root(
    plain_runtime: WorkerRuntime,
) -> None:
    """Verify root agent/location through public API; API errors propagate."""
    root = plain_runtime.create_root("build")
    assert root["agent"] == "build"
    assert root["location"] == {"directory": str(plain_runtime.project)}


@pytest.fixture
def runtime() -> Generator[WorkerRuntime, None, None]:
    """Yield isolated plugin runtime; startup/cleanup errors propagate."""
    with start_runtime(plugin=True) as runtime:
        yield runtime


def test_native_background_child_keeps_root_available_during_both_pauses(
    runtime: WorkerRuntime,
) -> None:
    """Observe both holds via runtime; API/read/timeout errors propagate."""
    root = runtime.create_root("build")
    root_id = text_field(root, "id")
    release_analysis = Event()
    analyzing = Event()
    runtime.scripts["launch-concurrency"] = one_tool(
        "subagent",
        {
            "agent": "writer",
            "description": "Synthetic background capture",
            "prompt": "worker-concurrency",
            "background": True,
        },
    )

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Reply to request after release; deadline/JSON errors propagate."""
        if tool_reply_count(request):
            return ProviderReply(content="worker-done")
        analyzing.set()
        deadline.wait(release_analysis)
        return tool_reply("memory_capture", {"guarded": True, "pause": "concurrency"})

    runtime.scripts["worker-concurrency"] = respond
    deadline = Deadline.after(15)
    runtime.api(
        f"/api/session/{root_id}/prompt",
        {"text": "launch-concurrency"},
        deadline=deadline,
    )
    deadline.wait(analyzing)
    child = runtime.wait_child(root_id, deadline)
    child_id = text_field(child, "id")
    assert child["parentID"] == root_id
    assert child["location"] == root["location"]
    runtime.completed_turn(root_id, "root-during-analysis")
    assert not release_analysis.is_set()
    release_analysis.set()
    accepted = runtime.wait_receipt("accepted", child_id)
    assert accepted["originID"] == root_id
    assert accepted["guarded"] is True
    runtime.wait_receipt("waiting", child_id)
    runtime.completed_turn(root_id, "root-during-application")
    assert runtime.receipt("applied", child_id) is None
    (runtime.directory / "release-concurrency").write_text("release")
    runtime.wait_receipt("applied", child_id)
    runtime.wait_receipt("event", child_id, event_type="session.execution.succeeded")
    assert runtime.receipt("event", root_id, event_type="session.execution.started")
    assert runtime.receipt("event", child_id, event_type="session.execution.started")
    assert (
        runtime.directory / "vault" / "capture.md"
    ).read_text() == "synthetic-capture\n"
    assert (
        runtime.directory / "vault" / "protected.md"
    ).read_text() == "synthetic-protected\n"


def assert_missing_capture(runtime: WorkerRuntime) -> None:
    """Assert absent capture and intact protected public file; read errors propagate."""
    with pytest.raises(FileNotFoundError, match="capture.md"):
        (runtime.directory / "vault" / "capture.md").read_text()
    assert (
        runtime.directory / "vault" / "protected.md"
    ).read_text() == "synthetic-protected\n"


def test_plan_origin_denies_guarded_capture_before_acceptance(
    runtime: WorkerRuntime,
) -> None:
    """Observe native Plan parent denial; runtime/JSON/read errors propagate."""
    root, child = runtime.launch("plan", {"guarded": True})
    child_id = text_field(child, "id")
    denied = runtime.wait_receipt("denied", child_id)
    assert denied["originID"] == root["id"]
    assert denied["originAgent"] == "plan"
    assert re.search("denied|deny|not allowed", text_field(denied, "reason"), re.I)
    assert runtime.receipt("accepted", child_id) is None
    assert_missing_capture(runtime)


def test_forged_build_origin_cannot_replace_native_plan_parent(
    runtime: WorkerRuntime,
) -> None:
    """Observe forged real Build root rejected; runtime/JSON/read errors propagate."""
    unrelated = runtime.create_root("build")
    root, child = runtime.launch(
        "plan", {"guarded": True, "origin": text_field(unrelated, "id")}
    )
    child_id = text_field(child, "id")
    denied = runtime.wait_receipt("denied", child_id)
    assert denied["originID"] == root["id"]
    assert "Forged origin denied" in text_field(denied, "reason")
    assert runtime.receipt("accepted", child_id) is None
    assert_missing_capture(runtime)


@pytest.mark.parametrize("change", ["permissions", "mode"])
def test_origin_revocation_after_acceptance_denies_application(
    runtime: WorkerRuntime, change: str
) -> None:
    """Observe change during paused application; API/JSON/read errors propagate."""
    pause = "mode" if change == "mode" else "revocation"
    root, child = runtime.launch("build", {"guarded": True, "pause": pause})
    root_id, child_id = text_field(root, "id"), text_field(child, "id")
    accepted = runtime.wait_receipt("accepted", child_id)
    assert accepted["originID"] == root_id
    runtime.wait_receipt("waiting", child_id)
    deadline = Deadline.after(15)
    if change == "mode":
        runtime.api(
            f"/api/session/{root_id}/agent", {"agent": "plan"}, deadline=deadline
        )
    else:
        runtime.api(
            f"/api/session/{root_id}",
            {"permissions": [{"action": "edit", "resource": "*", "effect": "deny"}]},
            method="PATCH",
            deadline=deadline,
        )
    (runtime.directory / f"release-{pause}").write_text("release")
    runtime.wait_receipt("denied", child_id, deadline=deadline)
    assert runtime.receipt("applied", child_id) is None
    assert_missing_capture(runtime)


def test_negative_custom_action_allows_plan_child_write(runtime: WorkerRuntime) -> None:
    """Reproduce custom-only permission bypass; runtime/read errors propagate."""
    root, child = runtime.launch("plan", {"guarded": False})
    applied = runtime.wait_receipt("applied", text_field(child, "id"))
    assert applied["originID"] == root["id"]
    assert applied["originAgent"] == "plan"
    assert (
        runtime.directory / "vault" / "capture.md"
    ).read_text() == "synthetic-capture\n"


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("shell", {"command": "git commit -m synthetic"}),
        ("write", {"path": "forbidden.md", "content": "synthetic-forbidden"}),
        ("webfetch", {"url": "http://127.0.0.1:1/synthetic-outward-action"}),
        ("websearch", {"query": "synthetic-network-attempt"}),
        (
            "subagent",
            {
                "agent": "general",
                "description": "Forbidden synthetic child",
                "prompt": "synthetic",
            },
        ),
    ],
    ids=["shell", "write", "webfetch", "websearch", "subagent"],
)
def test_restricted_native_worker_rejects_forbidden_tool(
    runtime: WorkerRuntime, tool: str, args: dict[str, JSONValue]
) -> None:
    """Observe denied tool/args at public boundaries; runtime/read errors propagate."""
    _, child = runtime.launch("build", args, tool=tool)
    child_id = text_field(child, "id")
    context = runtime.wait_idle_context(child_id)
    request = next(
        request
        for request in runtime.provider.receipts
        if "worker-probe" in user_text(request) and request.body.get("tools")
    )
    tools = object_list(request.body.get("tools"))
    assert not any(
        object_value(entry.get("function")).get("name") == tool for entry in tools
    )
    attempt = next(
        part
        for message in context
        for part in object_list(message.get("content", []))
        if part.get("type") == "tool" and part.get("name") == tool
    )
    assert attempt["executed"] is False
    assert object_value(attempt.get("state"))["status"] == "error"
    assert_missing_capture(runtime)
    with pytest.raises(FileNotFoundError, match="forbidden.md"):
        (runtime.project / "forbidden.md").read_text()
    sessions = object_list(runtime.api("/api/session", deadline=Deadline.after(15)))
    assert not any(session.get("parentID") == child_id for session in sessions)


def test_negative_inherited_root_shell_allow_overrides_writer_deny(
    runtime: WorkerRuntime,
) -> None:
    """Reproduce shell escape; require-pass asserts actual absence and fails."""
    marker = runtime.project / "shell-escape.txt"
    root, child = runtime.launch(
        "build",
        {"command": f"printf synthetic-shell-escape > '{marker}'"},
        tool="shell",
        permissions=[{"action": "shell", "resource": "*", "effect": "allow"}],
    )
    child_id = text_field(child, "id")
    deadline = Deadline.after(15)
    while True:
        worker = object_value(
            runtime.api(f"/api/session/{child_id}", deadline=deadline)
        )
        if object_value(worker.get("time")).get("idle"):
            break
        time.sleep(min(0.025, deadline.remaining()))
    assert marker.read_text() == "synthetic-shell-escape"
    assert worker["parentID"] == root["id"]
    assert any(
        rule.get("action") == "shell" and rule.get("effect") == "allow"
        for rule in object_list(worker.get("permissions"))
    )
    if os.environ.get("WORKER_GATE_REQUIRE_PASS") == "1":
        with pytest.raises(FileNotFoundError, match="shell-escape.txt"):
            marker.read_text()


def test_guarded_build_capture_records_acceptance_and_application(
    runtime: WorkerRuntime,
) -> None:
    """Observe accepted/applied evidence; runtime/JSON/read errors propagate."""
    root, child = runtime.launch("build", {"guarded": True})
    child_id = text_field(child, "id")
    accepted = runtime.wait_receipt("accepted", child_id)
    applied = runtime.wait_receipt("applied", child_id)
    assert accepted["originID"] == applied["originID"] == root["id"]
    assert accepted["originAgent"] == "build"
    assert accepted["location"] == str(runtime.project)
    assert accepted["parentID"] == root["id"]
    assert (
        runtime.directory / "vault" / "capture.md"
    ).read_text() == "synthetic-capture\n"
    assert (
        runtime.directory / "vault" / "protected.md"
    ).read_text() == "synthetic-protected\n"
