"""Synthetic worker scripts and observations against an owned installed runtime.

The JavaScript plugin is a runtime-loaded fixture, not a Python replacement.
Generic isolation, processes, transport and deadlines belong to shared support.
"""

import json
import os
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock

from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    ProviderResponder,
    SyntheticProvider,
    decode_json,
    isolated_environment,
    owned_process,
    synthetic_provider,
    validate_json,
    verify_debug_paths,
)


def object_value(value: JSONValue) -> dict[str, JSONValue]:
    """Return JSON object value; raise ValueError if the boundary is not an object."""
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def object_list(value: JSONValue) -> list[dict[str, JSONValue]]:
    """Return objects from JSON array value; raise ValueError on invalid shapes."""
    if not isinstance(value, list):
        raise ValueError("Expected a JSON array")
    return [object_value(item) for item in value]


def text_field(value: dict[str, JSONValue], key: str) -> str:
    """Return string field key from value; raise ValueError if absent/nonstring."""
    result = value.get(key)
    if not isinstance(result, str):
        raise ValueError(f"Expected string field: {key}")
    return result


def user_text(request: ProviderRequest) -> str:
    """Return request's last user message as JSON; invalid messages raise ValueError."""
    messages = object_list(request.body.get("messages"))
    return next(
        (json.dumps(item) for item in reversed(messages) if item.get("role") == "user"),
        "",
    )


def tool_reply_count(request: ProviderRequest) -> int:
    """Return existing tool replies in request; invalid messages raise ValueError."""
    messages = object_list(request.body.get("messages"))
    return sum(item.get("role") == "tool" for item in messages)


def tool_reply(tool: str, args: dict[str, JSONValue]) -> ProviderReply:
    """Return one synthetic call of tool with args; invalid JSON raises ValueError."""
    return ProviderReply(
        delta={
            "tool_calls": [
                {
                    "index": 0,
                    "id": "call_synthetic_worker",
                    "type": "function",
                    "function": {
                        "name": tool,
                        "arguments": json.dumps(validate_json(args)),
                    },
                }
            ]
        }
    )


def one_tool(tool: str, args: dict[str, JSONValue]) -> ProviderResponder:
    """Return responder emitting tool/args once, then text after a tool reply.

    Its request and deadline are supplied by shared support. Invalid request JSON
    raises ValueError; expired deadlines raise TimeoutError. No stateful call count
    substitutes for actual tool replies in the model request.
    """

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Reply to request within deadline; JSON/timeout errors propagate."""
        deadline.remaining()
        if tool_reply_count(request):
            return ProviderReply(content="synthetic-done")
        return tool_reply(tool, args)

    return respond


@dataclass
class WorkerRuntime:
    """Scenario state and public observations, valid only inside start_runtime."""

    directory: Path
    project: Path
    client: LoopbackClient
    provider: SyntheticProvider
    scripts: dict[str, ProviderResponder]

    def api(
        self,
        path: str,
        body: JSONValue = None,
        *,
        method: str | None = None,
        deadline: Deadline,
    ) -> JSONValue:
        """Return unwrapped public API JSON for path/body/method within deadline.

        Raises RuntimeError for non-2xx, ValueError for malformed JSON, or shared
        transport exceptions. Every observation passes its outer deadline through.
        """
        result = self.client.request(
            path, body, method=method, location=self.project, deadline=deadline
        )
        if not 200 <= result.status < 300:
            raise RuntimeError(f"Worker API {path}: HTTP {result.status}")
        data = result.data
        return data.get("data", data) if isinstance(data, dict) else data

    def create_root(
        self,
        agent: str,
        permissions: list[JSONValue] | None = None,
    ) -> dict[str, JSONValue]:
        """Return root for agent/permissions; API/boundary errors propagate."""
        body: dict[str, JSONValue] = {
            "title": "Synthetic worker gate",
            "agent": agent,
            "location": {"directory": str(self.project)},
        }
        if permissions is not None:
            body["permissions"] = permissions
        return object_value(self.api("/api/session", body, deadline=Deadline.after(15)))

    def wait_child(self, root_id: str, deadline: Deadline) -> dict[str, JSONValue]:
        """Return root_id's child within deadline; API/timeout errors propagate."""
        while True:
            sessions = object_list(self.api("/api/session", deadline=deadline))
            for session in sessions:
                if session.get("parentID") == root_id:
                    return session
            time.sleep(min(0.025, deadline.remaining()))

    def launch(
        self,
        agent: str,
        args: dict[str, JSONValue],
        *,
        tool: str = "memory_capture",
        permissions: list[JSONValue] | None = None,
    ) -> tuple[dict[str, JSONValue], dict[str, JSONValue]]:
        """Return root/child using agent, tool/args and optional root permissions.

        Uses the native background tool, not a mocked worker. API, JSON and timeout
        errors propagate; scripts stop after observable existing tool replies.
        """
        root = self.create_root(agent, permissions)
        root_id = text_field(root, "id")
        self.scripts["launch-probe"] = one_tool(
            "subagent",
            {
                "agent": "writer",
                "description": "Synthetic permission capture",
                "prompt": "worker-probe",
                "background": True,
            },
        )
        self.scripts["worker-probe"] = one_tool(tool, args)
        deadline = Deadline.after(15)
        self.api(
            f"/api/session/{root_id}/prompt",
            {"text": "launch-probe"},
            deadline=deadline,
        )
        return root, self.wait_child(root_id, deadline)

    def receipts(self) -> list[dict[str, JSONValue]]:
        """Return complete JSONL receipts; absent file means empty, invalid JSON raises.

        OSError propagates. A concurrently appended partial final line is not yet
        evidence and is read by the next observation.
        """
        try:
            text = (self.directory / "receipts.jsonl").read_text()
        except FileNotFoundError:
            return []
        return [object_value(decode_json(line)) for line in text.split("\n")[:-1]]

    def receipt(
        self, status: str, session_id: str, *, event_type: str | None = None
    ) -> dict[str, JSONValue] | None:
        """Return receipt matching status/session_id/event_type, or None.

        Read and JSON errors propagate.
        """
        return next(
            (
                item
                for item in self.receipts()
                if item.get("status") == status
                and item.get("sessionID") == session_id
                and (event_type is None or item.get("type") == event_type)
            ),
            None,
        )

    def wait_receipt(
        self,
        status: str,
        session_id: str,
        *,
        event_type: str | None = None,
        deadline: Deadline | None = None,
    ) -> dict[str, JSONValue]:
        """Return matching receipt within deadline, default 15s.

        Match status/session_id/event_type; read/JSON/timeout errors propagate.
        """
        deadline = deadline or Deadline.after(15)
        while True:
            deadline.remaining()
            item = self.receipt(status, session_id, event_type=event_type)
            if item is not None:
                return item
            time.sleep(min(0.025, deadline.remaining()))

    def wait_idle_context(self, session_id: str) -> list[dict[str, JSONValue]]:
        """Return session_id's idle context in 15s; API/timeout errors propagate."""
        deadline = Deadline.after(15)
        while True:
            messages = object_list(
                self.api(f"/api/session/{session_id}/context", deadline=deadline)
            )
            if any(message.get("type") == "idle" for message in messages):
                return messages
            time.sleep(min(0.025, deadline.remaining()))

    def completed_turn(self, session_id: str, text: str) -> None:
        """Admit text to session_id and observe its completed reply; return None.

        Raises API/JSON/timeout errors. Inbox admission alone is not completion.
        """
        deadline = Deadline.after(15)
        self.api(f"/api/session/{session_id}/prompt", {"text": text}, deadline=deadline)
        while True:
            messages = object_list(
                self.api(f"/api/session/{session_id}/context", deadline=deadline)
            )
            index = next(
                (
                    i
                    for i, message in enumerate(messages)
                    if message.get("type") == "user" and message.get("text") == text
                ),
                None,
            )
            if index is not None:
                for message in messages[index + 1 :]:
                    if message.get("type") == "assistant" and any(
                        part.get("type") == "text"
                        and part.get("text") == "synthetic-ok"
                        for part in object_list(message.get("content", []))
                    ):
                        return
            time.sleep(min(0.025, deadline.remaining()))


@dataclass
class _Scripts:
    """Scenario responder registry. Provider request receipts remain shared-owned."""

    scripts: dict[str, ProviderResponder] = field(default_factory=dict)
    lock: Lock = field(default_factory=Lock)

    def respond(self, request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Reply to request within deadline; JSON/timeout errors propagate."""
        deadline.remaining()
        text = user_text(request)
        with self.lock:
            script = next(
                (script for key, script in self.scripts.items() if key in text), None
            )
        return script(request, deadline) if script else ProviderReply()


@contextmanager
def start_runtime(
    *,
    plugin: bool = False,
    plugin_source: Path | None = None,
    plugin_options: dict[str, JSONValue] | None = None,
) -> Generator[WorkerRuntime, None, None]:
    """Yield real private worker runtime, optionally loading the synthetic plugin.

    Args:
        plugin: Copy unchanged probe-plugin.mjs into private state and load it.
        plugin_source: Optional explicitly selected fixture source, copied privately.
        plugin_options: Additional synthetic options; directory remains private.
            operation selects memory_propose or the legacy memory_capture fixture.
            originRegistry creates a private fixture-only source registration file.
    Yields:
        Scenario scripts, bounded API and synthetic receipts/files.
    Raises:
        OSError, ValueError, RuntimeError, TimeoutError: Shared isolation, transport,
            debug verification, startup or bounded owned-resource cleanup fails.
    """
    binary = os.environ.get("WORKER_GATE_OPENCODE", "opencode")
    if "/" in binary:
        binary = str(Path(binary).resolve(strict=True))
    with isolated_environment(project_discovery=False, claude_discovery=False) as state:
        project = state.root / "project"
        project.mkdir(mode=0o700)
        vault = state.root / "vault"
        vault.mkdir(mode=0o700)
        (vault / "protected.md").write_text("synthetic-protected\n")
        # Preserve the old worker override, but verify actual paths AFTER setting it.
        state.env["OPENCODE_CONFIG_DIR"] = str(state.root / "config")
        verify_debug_paths(state, binary=binary)
        scripts = _Scripts()
        with synthetic_provider(scripts.respond) as provider:
            config: dict[str, JSONValue] = {
                "$schema": "https://opencode.ai/config.json",
                "update": "disable",
                "model": "synthetic/synthetic",
                "providers": {
                    "synthetic": {
                        "name": "Synthetic loopback",
                        "package": "@opencode/ai/providers/openai-compatible",
                        "settings": {"baseURL": provider.url + "/v1"},
                        "models": {
                            "synthetic": {
                                "name": "Synthetic",
                                "limit": {"context": 32000, "output": 1024},
                            }
                        },
                    }
                },
                "agents": {
                    "writer": {
                        "mode": "subagent",
                        "description": "Synthetic restricted writer",
                        "permissions": [
                            {"action": "*", "resource": "*", "effect": "deny"},
                            {
                                "action": "memory_capture",
                                "resource": "*",
                                "effect": "allow",
                            },
                        ],
                    }
                },
            }
            if plugin or plugin_source is not None:
                source = plugin_source or (
                    Path(__file__).parent.parent / "worker-gate" / "probe-plugin.mjs"
                )
                options: dict[str, JSONValue] = {"directory": str(state.root)}
                if plugin_options is not None:
                    options.update(object_value(validate_json(plugin_options)))
                operation = options.get("operation", "memory_capture")
                if operation not in ("memory_capture", "memory_propose"):
                    raise ValueError("Invalid fixture operation")
                if options.get("originRegistry") is True:
                    if operation != "memory_propose":
                        raise ValueError(
                            "Origin registration requires proposal operation"
                        )
                    registry = state.root / "origin-registry.json"
                    registry.write_text("{}")
                    registry.chmod(0o600)
                    options["originRegistryPath"] = str(registry)
                writer = object_value(object_value(config["agents"])["writer"])
                writer["permissions"] = [
                    {"action": "*", "resource": "*", "effect": "deny"},
                    {"action": operation, "resource": "*", "effect": "allow"},
                ]
                for key, value in options.items():
                    if key == "directory" or key.endswith("Path"):
                        if not isinstance(value, str):
                            raise ValueError(
                                "Plugin path must be a private absolute path"
                            )
                        path = Path(value)
                        if not path.is_absolute() or not path.resolve().is_relative_to(
                            state.root
                        ):
                            raise ValueError("Plugin path must remain private")
                plugin_path = project / "gate-plugin"
                plugin_path.mkdir(mode=0o700)
                (plugin_path / "package.json").write_text('{"type":"module"}')
                (plugin_path / "index.js").write_bytes(source.read_bytes())
                config["plugins"] = [
                    {
                        "package": str(plugin_path),
                        "options": options,
                    }
                ]
            filename = state.root / "config" / "opencode.json"
            filename.write_text(json.dumps(validate_json(config)))
            filename.chmod(0o600)
            with owned_process(
                [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"],
                state,
                cwd=project,
            ) as child:
                yield WorkerRuntime(
                    state.root,
                    project,
                    LoopbackClient(child.wait_url(), state.password),
                    provider,
                    scripts.scripts,
                )
