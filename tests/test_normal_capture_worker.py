"""Compatibility gate for restricted capture workers on ordinary OpenCode."""

import json
import os
import sys
from pathlib import Path
from threading import Event

import pytest
from test_normal_recall import ordinary_mcp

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
    ProviderReply,
    ProviderRequest,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)
from work_memory_runtime.worker_runtime import object_list, tool_reply, tool_reply_count

WORKER = "FICTIONAL_NORMAL_MEMORY_ANALYSIS"
PROPOSAL = "Start fictional reports with the observed outcome."


def advertised_tools(request: ProviderRequest) -> set[str]:
    """Return the native Chat Completions function names for a fictional request."""
    return {
        string_value(object_value(item.get("function"))["name"])
        for item in object_list(request.body.get("tools", []))
    }


@pytest.mark.parametrize("case", ["allowed", "worker-revoked", "root-moved"])
def test_normal_opencode_restricts_linked_worker_before_dispatch(
    case: str,
) -> None:
    """A normal main chat stays responsive and keeps its tools while a worker waits."""
    binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
    if not binary:
        pytest.skip("Supply a stock OpenCode executable")
    worker_started, worker_release = Event(), Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold only the fictional worker; return an actual proposal-tool call."""
        if WORKER not in request.text:
            return ProviderReply(content="Fictional main chat remains available.")
        if tool_reply_count(request):
            return ProviderReply(content="Fictional analysis complete.")
        worker_started.set()
        deadline.wait(worker_release)
        return tool_reply("memory_propose", {"statement": PROPOSAL})

    with (
        isolated_environment(project_discovery=True, claude_discovery=False) as state,
        synthetic_provider(respond) as endpoint,
    ):
        work, personal, plugin = (
            state.root / name for name in ("work", "personal", "worker-plugin")
        )
        for directory in (work, personal, plugin):
            directory.mkdir(mode=0o700)
        fixture = Path(__file__).parent.parent / "worker-gate/normal-worker-fixture.mjs"
        (plugin / "index.js").write_bytes(fixture.read_bytes())
        (plugin / "package.json").write_text('{"type":"module"}')
        receipt = state.root / "worker.json"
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
        ordinary_allow: list[JSONValue] = [
            {"action": "*", "resource": "*", "effect": "allow"}
        ]
        runtime.write_config(
            state.root / "config/opencode",
            {
                "update": "disable",
                "model": "chosen/fixture",
                "providers": {"chosen": runtime.provider("ordinary-route")},
                "permissions": ordinary_allow,
                "agents": {
                    "fixture-memory-writer": {
                        "mode": "subagent",
                        "permissions": ordinary_allow,
                    },
                    "title": {"disabled": True},
                },
                "compaction": {"auto": False, "background": False},
                "mcp": ordinary_mcp(state.root, sys.executable),
                "plugins": [
                    {
                        "package": str(plugin),
                        "options": {"work": str(work), "receipt": str(receipt)},
                    }
                ],
            },
        )
        verify_debug_paths(state, binary=binary)
        with owned_process(
            [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"], state, cwd=work
        ) as child:
            runtime.client = LoopbackClient(child.wait_url(), state.password)
            root = runtime.session(provider_id="chosen", extra={"agent": "build"})
            try:
                assert (
                    runtime.turn(root, "First normal work turn.")["outcome"]
                    == "succeeded"
                )
                try:
                    Deadline.after(10).wait(worker_started)
                except TimeoutError as error:
                    raise AssertionError(child.text()) from error
                source = json.loads(receipt.read_text())
                assert source["rootID"] == root
                worker = source["workerID"]
                observed = runtime.api(f"/api/session/{worker}")
                info = object_value(object_value(observed.data)["data"])
                assert info["parentID"] == root and info["location"] == {
                    "directory": str(work)
                }
                assert info["agent"] == "fixture-memory-writer"
                assert info["permissions"] == [
                    {"action": "*", "resource": "*", "effect": "deny"},
                    {"action": "memory_propose", "resource": "*", "effect": "allow"},
                ]
                worker_requests = [r for r in endpoint.receipts if WORKER in r.text]
                assert len(worker_requests) == 1
                assert advertised_tools(worker_requests[0]) == {"memory_propose"}
                assert worker_requests[0].path.startswith("/ordinary-route/")

                assert (
                    runtime.turn(root, "Another ordinary work turn.")["outcome"]
                    == "succeeded"
                )
                assert not worker_release.is_set()
                normal = next(
                    r
                    for r in endpoint.receipts
                    if "Another ordinary work turn." in r.text and WORKER not in r.text
                )
                main_tools = advertised_tools(normal)
                assert {"execute", "ordinary_check"} <= main_tools
                assert "memory_propose" not in main_tools

                assert (
                    "proposed" not in runtime.api(f"/api/session/{worker}/context").text
                )
                if case == "worker-revoked":
                    response = runtime.client.request(
                        f"/api/session/{worker}",
                        {
                            "permissions": [
                                {"action": "*", "resource": "*", "effect": "deny"}
                            ]
                        },
                        method="PATCH",
                        location=work,
                    )
                    assert response.status == 204
                if case == "root-moved":
                    move = runtime.api(
                        f"/api/session/{root}/move", {"directory": str(personal)}
                    )
                    assert move.status == 204
                    assert (
                        runtime.turn(
                            root, "Work normally in the new location.", personal
                        )["outcome"]
                        == "succeeded"
                    )
                    moved = object_value(
                        runtime.api(f"/api/session/{root}", location=personal).data
                    )
                    assert object_value(moved["data"])["location"] == {
                        "directory": str(personal)
                    }
                worker_release.set()
                runtime.wait(worker)
                result = object_value(
                    runtime.api(f"/api/session/{worker}/context").data
                )
                items = object_list(result["data"])
                calls = [
                    part
                    for item in items
                    if item.get("type") == "assistant"
                    for part in object_list(item.get("content", []))
                    if part.get("type") == "tool"
                    and part.get("name") == "memory_propose"
                ]
                assert len(calls) == 1, calls
                submission = object_value(calls[0]["state"])
                assert submission["input"] == {"statement": PROPOSAL}
                if case != "allowed":
                    assert (
                        submission["status"] == "error" and "output" not in submission
                    )
                else:
                    assert items[-1].get("outcome") == "succeeded"
                    assert (
                        submission["status"] == "completed"
                        and calls[0].get("executed") is False
                    )
                    content = object_list(submission["content"])
                    assert len(content) == 1 and content[0]["type"] == "text"
                    assert json.loads(string_value(content[0]["text"])) == {
                        "status": "proposed",
                        "rootID": root,
                        "workerID": worker,
                        "statement": PROPOSAL,
                    }
                assert json.loads(receipt.read_text()) == source
            finally:
                worker_release.set()
