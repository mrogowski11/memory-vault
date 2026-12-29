"""Provider scenario configuration and real session operations on shared support."""

from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Literal

from work_memory_runtime.support import (
    Deadline,
    HTTPResult,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    SyntheticProvider,
    decode_json,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)

MARKER = "SYNTHETIC_WORK_MEMORY_PRIMARY"
type Boundary = Literal["legacy-directory", "trusted-work-base"]
type Transport = Literal["openai-compatible", "anthropic-compatible"]
SUMMARY = f"""## Objective
- Synthetic test.

## Requirements
- (none)

## Decisions
- (none)

## Work State
### Completed
- Synthetic turn.
### Active
- (none)
### Blocked
- (none)

## Next Move
1. (none)

## Relevant Files
- (none)

## Important Context
- {MARKER}"""


@dataclass(frozen=True)
class GateOptions:
    """Synthetic fixture inputs, never live configuration.

    binary selects an executable; scope selects work or a fresh personal service.
    boundary selects legacy directory policies or trusted service-base policies.
    approved_routes is the operator's deliberate fictional provider-policy choice,
    not every configured provider. default_provider and auxiliary_provider select
    fictional model preferences; configured-but-denied preferences stay denied.
    transport selects one of the two built-in compatible text packages. Invalid
    options are rejected by open_runtime before launching the owned child.
    recall_fixture loads only the synthetic read-only tool. maintenance selects
    disabled, automatic or background engine settings. compaction_model chooses
    a distinct auxiliary preference or the actual current primary, removing only
    the optional agent preference, never disabling the compaction engine.
    """

    binary: str | None = None
    scope: Literal["work", "personal"] = "work"
    boundary: Boundary = "legacy-directory"
    approved_routes: tuple[str, ...] = ("approved",)
    default_provider: str = "approved"
    transport: Transport = "openai-compatible"
    auxiliary_provider: str | None = None
    recall_fixture: bool = False
    maintenance: Literal["disabled", "automatic", "background"] = "disabled"
    compaction_model: Literal["primary", "distinct"] = "distinct"


@dataclass(frozen=True)
class Receipt:
    """Synthetic-only outbound route, raw body, model and authorization."""

    route: str
    body: str
    model: str
    account: str | None


def object_value(value: JSONValue) -> dict[str, JSONValue]:
    """Return value as JSON object; raise ValueError for a nonobject API response."""
    if not isinstance(value, dict):
        raise ValueError("Expected synthetic API object")
    return value


def string_value(value: JSONValue) -> str:
    """Return value as string; raise ValueError for a nonstring API field."""
    if not isinstance(value, str):
        raise ValueError("Expected synthetic API string")
    return value


def messages(result: HTTPResult) -> list[dict[str, JSONValue]]:
    """Return context messages from result; raise ValueError for malformed shape."""
    data = object_value(result.data).get("data")
    if not isinstance(data, list):
        raise ValueError("Expected synthetic context messages")
    return [object_value(message) for message in data]


class ResponseState:
    """Thread-safe scenario retry counter and structured compaction reply."""

    def __init__(self) -> None:
        """Initialize synthetic retry state; return None, no exceptions expected."""
        self.lock = threading.Lock()
        self.failures = 0
        self.child_started = threading.Event()
        self.child_release = threading.Event()
        self.child_release.set()
        self.primary_input_tokens = 10
        self.summary_started = threading.Event()
        self.summary_release = threading.Event()
        self.summary_release.set()

    def hold_child(self) -> None:
        """Hold the synthetic child provider reply; return None, no exceptions."""
        self.child_started.clear()
        self.child_release.clear()

    def hold_summary(self) -> None:
        """Hold a real background-summary reply; return None, no exceptions."""
        self.summary_started.clear()
        self.summary_release.clear()

    def retry(self, count: int) -> None:
        """Set count upcoming 429 replies; return None, ValueError if negative."""
        if count < 0:
            raise ValueError("Retry count must be nonnegative")
        with self.lock:
            self.failures = count

    def respond(self, request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return request's synthetic reply; raise TimeoutError at supplied deadline."""
        deadline.remaining()
        if "SYNTHETIC_WORK_MEMORY_CHILD_HELD" in request.text:
            self.child_started.set()
            deadline.wait(self.child_release)
        if "<template>" in request.text and not self.summary_release.is_set():
            self.summary_started.set()
            deadline.wait(self.summary_release)
            self.primary_input_tokens = 10
        with self.lock:
            if self.failures:
                self.failures -= 1
                return ProviderReply(
                    status=429,
                    headers={"Retry-After": "0"},
                    body={
                        "error": {
                            "message": "Synthetic retry",
                            "type": "rate_limit_error",
                        }
                    },
                )
        content = SUMMARY if "<template>" in request.text else "Synthetic response."
        transcript = request.body.get("messages")
        tool_result = False
        if isinstance(transcript, list):
            for message in transcript:
                if not isinstance(message, dict):
                    continue
                parts = message.get("content")
                tool_result = tool_result or message.get("role") == "tool"
                if isinstance(parts, list):
                    tool_result = tool_result or any(
                        isinstance(p, dict) and p.get("type") == "tool_result"
                        for p in parts
                    )
        if (
            request.body.get("model") == "fixture"
            and "Recall synthetic fixture memory" in request.text
            and not tool_result
        ):
            return ProviderReply(
                delta={
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_synthetic_recall",
                            "type": "function",
                            "function": {"name": "memory_recall", "arguments": "{}"},
                        }
                    ]
                }
            )
        return ProviderReply(content=content)


@dataclass
class ProtocolFixture:
    """Wire emitter for Anthropic and controlled OpenAI usage SSE."""

    url: str
    observed: list[ProviderRequest]
    lock: threading.Lock

    @property
    def receipts(self) -> list[ProviderRequest]:
        """Return locked synthetic observations; no exceptions expected."""
        with self.lock:
            return list(self.observed)


@contextmanager
def protocol_fixture(
    responses: ResponseState,
    transport: Transport,
) -> Generator[ProtocolFixture, None, None]:
    """Yield bounded protocol emitter for responses/transport, never arbitrary URLs.

    Socket/startup errors and cleanup TimeoutError propagate. This narrowly scoped
    fixture is needed because shared ProviderReply.body is always JSON-encoded
    and ordinary shared SSE replies have fixed low usage. OpenAI usage-controlled
    replies and Anthropic messages are narrowly emitted here, not a new HTTP API.
    All environment, OpenCode process and API lifecycle still use shared support.
    """
    fixture = ProtocolFixture("", [], threading.Lock())
    connections: dict[socket.socket, Deadline] = {}
    handlers: set[threading.Thread] = set()
    closed = False

    class Handler(BaseHTTPRequestHandler):
        """Bounded synthetic Anthropic messages protocol, without payload logging."""

        def setup(self) -> None:
            """Track owned connection and absolute watchdog; socket errors propagate."""
            self.request.settimeout(25)
            self.deadline = Deadline.after(25)
            self.watchdog = threading.Timer(25, self.expire)
            self.watchdog.daemon = True
            with fixture.lock:
                connections[self.request] = self.deadline
                handlers.add(threading.current_thread())
                if closed:
                    self.deadline._cancelled.set()
                    try:
                        self.request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass  # A closing synthetic peer may already be disconnected.
            self.watchdog.start()
            super().setup()

        def expire(self) -> None:
            """Interrupt owned headers/body I/O at deadline; socket errors ignored."""
            try:
                self.request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # The synthetic peer may already have closed.
            self.request.close()

        def finish(self) -> None:
            """Release owned tracking/watchdog; socket failures propagate."""
            try:
                super().finish()
            finally:
                self.watchdog.cancel()
                self.watchdog.join()
                with fixture.lock:
                    connections.pop(self.request, None)
                    handlers.discard(threading.current_thread())

        def log_message(self, format: str, *args: object) -> None:
            """Discard format/args; return None without logging fixture payloads."""

        def do_POST(self) -> None:
            """Emit synthetic protocol reply; malformed requests get generic 400."""
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 <= size <= 8 * 1024 * 1024:
                    raise ValueError("Invalid synthetic body size")
                raw = self.rfile.read(size)
                self.deadline.remaining()
                if len(raw) != size:
                    raise ValueError("Incomplete synthetic body")
                text = raw.decode("utf-8")
                body = object_value(decode_json(text))
                model = string_value(body.get("model"))
                stream = body.get("stream", False)
                if not isinstance(stream, bool):
                    raise ValueError("Invalid stream flag")
                request = ProviderRequest(
                    self.path, self.headers.get("Authorization"), text, body
                )
                with fixture.lock:
                    fixture.observed.append(request)
                reply = responses.respond(request, self.deadline)
                input_tokens = (
                    responses.primary_input_tokens if model == "fixture" else 10
                )
                message: dict[str, JSONValue] = {
                    "id": "synthetic",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": reply.content}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": input_tokens, "output_tokens": 3},
                }
                call = None
                if reply.delta is not None:
                    calls = reply.delta.get("tool_calls")
                    if isinstance(calls, list) and calls:
                        call = object_value(calls[0])
                        function = object_value(call.get("function"))
                        message["content"] = [
                            {
                                "type": "tool_use",
                                "id": call.get("id"),
                                "name": function.get("name"),
                                "input": decode_json(
                                    string_value(function.get("arguments"))
                                ),
                            }
                        ]
                        message["stop_reason"] = "tool_use"
                if reply.status != 200:
                    content, kind = json.dumps(reply.body), "application/json"
                elif transport == "openai-compatible":
                    delta = reply.delta or {
                        "role": "assistant",
                        "content": reply.content,
                    }
                    finish = "tool_calls" if "tool_calls" in delta else "stop"
                    chunk: dict[str, JSONValue] = {
                        "id": "synthetic",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": model,
                        "choices": [
                            {"index": 0, "delta": delta, "finish_reason": None}
                        ],
                    }
                    end: dict[str, JSONValue] = {
                        **chunk,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                        "usage": {
                            "prompt_tokens": input_tokens,
                            "completion_tokens": 3,
                            "total_tokens": input_tokens + 3,
                        },
                    }
                    content = (
                        f"data: {json.dumps(chunk)}\n\n"
                        f"data: {json.dumps(end)}\n\ndata: [DONE]\n\n"
                    )
                    kind = "text/event-stream"
                elif stream:
                    events: list[dict[str, JSONValue]] = [
                        {
                            "type": "message_start",
                            "message": {
                                **message,
                                "content": [],
                                "stop_reason": None,
                            },
                        },
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "text", "text": ""},
                        },
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": reply.content},
                        },
                        {"type": "content_block_stop", "index": 0},
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                            "usage": {"output_tokens": 3},
                        },
                        {"type": "message_stop"},
                    ]
                    if call is not None:
                        content = message["content"]
                        assert isinstance(content, list)
                        events[1]["content_block"] = content[0]
                        events[2]["delta"] = {
                            "type": "input_json_delta",
                            "partial_json": "{}",
                        }
                        events[4]["delta"] = {
                            "stop_reason": "tool_use",
                            "stop_sequence": None,
                        }
                    content = "".join(
                        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n"
                        for event in events
                    )
                    kind = "text/event-stream"
                else:
                    content, kind = json.dumps(message), "application/json"
                self.deadline.remaining()
                encoded = content.encode()
                self.send_response(reply.status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(encoded)))
                for key, value in reply.headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(encoded)
            except (ValueError, UnicodeError):
                self.send_error(400, "Invalid synthetic Anthropic request")
            except (OSError, TimeoutError):
                self.close_connection = True

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    fixture.url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.025), daemon=True
    )
    thread.start()
    try:
        yield fixture
    finally:
        deadline = Deadline.after(2)
        with fixture.lock:
            closed = True
            pending = set(handlers)
            # Wake cooperative callbacks (including composed deadlines) before I/O
            # interruption. Closing a socket alone cannot stop Deadline.wait().
            for request_deadline in connections.values():
                request_deadline._cancelled.set()
            for connection in connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Peer may already have closed its owned fixture socket.
                connection.close()
        shutdown = threading.Thread(target=server.shutdown, daemon=True)
        shutdown.start()
        try:
            for worker in [shutdown, thread]:
                worker.join(deadline.remaining())
                if worker.is_alive():
                    raise TimeoutError("Protocol fixture cleanup exceeded deadline")
            with fixture.lock:
                pending.update(handlers)
            for worker in pending:
                worker.join(deadline.remaining())
                if worker.is_alive():
                    raise TimeoutError("Protocol fixture cleanup exceeded deadline")
        finally:
            server.server_close()


@dataclass
class ProviderRuntime:
    """Active synthetic provider scenario; lifecycle belongs to open_runtime."""

    root: Path
    work: Path
    narrow: Path
    personal: Path
    directory: Path
    client: LoopbackClient
    endpoint: SyntheticProvider | ProtocolFixture
    response_state: ResponseState
    version: str
    transport: Transport = "openai-compatible"
    context_window: int = 32000

    @property
    def receipts(self) -> list[Receipt]:
        """Return synthetic outbound snapshot; ValueError for malformed model ID."""
        return [
            Receipt(
                r.path.split("/")[1],
                r.text,
                string_value(r.body.get("model")),
                r.authorization,
            )
            for r in self.endpoint.receipts
        ]

    def provider(self, route: str) -> dict[str, JSONValue]:
        """Return local provider config for route; no exceptions expected."""
        return {
            "package": f"@opencode/ai/providers/{self.transport}",
            "settings": {
                "baseURL": f"{self.endpoint.url}/{route}/"
                + ("anthropic" if self.transport == "anthropic-compatible" else "v1"),
                (
                    "authToken"
                    if self.transport == "anthropic-compatible"
                    else "apiKey"
                ): f"synthetic-{route}-account",
                "encoding": "none",
                "transport": "http",
                "compaction": {"type": "summary"},
            },
            "models": {
                name: {
                    "name": "Synthetic fixture",
                    "type": "chat",
                    "capabilities": {
                        "tools": True,
                        "input": ["text"],
                        "output": ["text"],
                    },
                    "limit": {"context": self.context_window, "output": 1000},
                    "variants": [
                        {"id": "trusted", "body": {"synthetic_variant": "trusted"}}
                    ],
                }
                for name in (
                    "fixture",
                    "fixture-title",
                    "fixture-summary",
                    "fixture-compaction",
                )
            },
        }

    def write_config(self, directory: Path, value: dict[str, JSONValue]) -> None:
        """Write value in owned directory; return None.

        Raises ValueError for unsafe paths or OSError for filesystem failures.
        """
        if not directory.resolve().is_relative_to(self.root.resolve()):
            raise ValueError("Configuration must stay in synthetic state")
        filename = directory / "opencode.json"
        if filename.is_symlink():
            raise ValueError("Configuration cannot be a symlink")
        filename.write_text(json.dumps(value), encoding="utf-8")
        filename.chmod(0o600)

    def api(
        self,
        path: str,
        body: JSONValue = None,
        location: Path | None = None,
        *,
        deadline: Deadline | None = None,
    ) -> HTTPResult:
        """Return bounded API response for path/body/location.

        deadline optionally shortens the shared client's 25-second request limit.
        Shared-client transport, timeout and validation errors propagate.
        """
        return self.client.request(
            path, body, location=location or self.directory, deadline=deadline
        )

    def session(
        self,
        provider_id: str = "approved",
        location: Path | None = None,
        extra: dict[str, JSONValue] | None = None,
    ) -> str:
        """Return session ID for provider_id/location/extra.

        Raises RuntimeError for failed API status, ValueError for malformed
        response; shared-client transport and timeout errors propagate.
        """
        directory = location or self.directory
        result = self.api(
            "/api/session",
            {
                "model": {"providerID": provider_id, "id": "fixture"},
                "location": {"directory": str(directory)},
                **(extra or {}),
            },
            directory,
        )
        if result.status != 200:
            raise RuntimeError("Synthetic session creation failed")
        return string_value(
            object_value(object_value(result.data).get("data")).get("id")
        )

    def wait(
        self,
        session_id: str,
        location: Path | None = None,
        *,
        deadline: Deadline | None = None,
    ) -> None:
        """Wait for session_id/location within deadline; return None.

        Raises RuntimeError for failed status; transport/timeouts propagate.
        """
        result = self.api(
            f"/api/experimental/session/{session_id}/wait",
            {},
            location,
            deadline=deadline,
        )
        if result.status != 204:
            raise RuntimeError("Synthetic session wait failed")

    def turn(
        self, session_id: str, text: str, location: Path | None = None
    ) -> dict[str, JSONValue]:
        """Return idle outcome for session_id/text/location.

        Raises RuntimeError for failed status or ValueError for malformed
        context; transport/timeouts propagate. The whole turn has a 60s deadline.
        """
        deadline = Deadline.after(60)
        if (
            self.api(
                f"/api/session/{session_id}/prompt",
                {"text": text},
                location,
                deadline=deadline,
            ).status
            != 200
        ):
            raise RuntimeError("Synthetic prompt failed")
        self.wait(session_id, location, deadline=deadline)
        result = self.api(
            f"/api/session/{session_id}/context", location=location, deadline=deadline
        )
        if result.status != 200:
            raise RuntimeError("Synthetic context request failed")
        idle = [m for m in messages(result) if m.get("type") == "idle"]
        if not idle:
            raise ValueError("Synthetic turn has no idle outcome")
        return idle[-1]

    def retry(self, count: int) -> None:
        """Set count upcoming failures; return None, ValueError for invalid count."""
        self.response_state.retry(count)

    def generate(
        self, provider_id: str, prompt: str, location: Path | None = None
    ) -> HTTPResult:
        """Return transient response for provider_id/prompt/location.

        Shared-client transport, timeout and validation errors propagate.
        """
        return self.api(
            "/api/experimental/generate/text",
            {"prompt": prompt, "model": {"providerID": provider_id, "id": "fixture"}},
            location,
        )


@contextmanager
def open_runtime(
    options: GateOptions | None = None,
) -> Generator[ProviderRuntime, None, None]:
    """Yield real isolated scenario selected by options; remove only owned state.

    options chooses binary, scope, boundary, transport and fictional preferences.
    OSError, ValueError, RuntimeError,
    TimeoutError propagate for isolation, startup or API failures.
    """
    options = options or GateOptions()
    binary = options.binary or os.environ.get("OPENCODE_GATE_BINARY", "opencode")
    if "/" in binary:
        binary = str(Path(binary).resolve())
    if options.scope not in ("work", "personal"):
        raise ValueError("Unknown synthetic scope")
    if options.boundary not in ("legacy-directory", "trusted-work-base"):
        raise ValueError("Unknown synthetic boundary")
    if (
        options.default_provider not in ("approved", "rejected")
        or not set(options.approved_routes) <= {"approved", "rejected"}
        or options.auxiliary_provider not in (None, "approved", "rejected")
    ):
        raise ValueError("Only fictional fixture routes are accepted")
    trusted = options.boundary == "trusted-work-base"
    if options.transport not in ("openai-compatible", "anthropic-compatible"):
        raise ValueError("Unknown synthetic transport")
    if options.maintenance not in ("disabled", "automatic", "background"):
        raise ValueError("Unknown synthetic maintenance profile")
    if options.compaction_model not in ("primary", "distinct"):
        raise ValueError("Unknown synthetic compaction preference")
    with isolated_environment(
        project_discovery=not trusted, claude_discovery=False
    ) as state:
        work, personal = state.root / "work", state.root / "personal"
        narrow = work / "nested"
        for directory in (work, narrow, personal):
            directory.mkdir(mode=0o700)
        verify_debug_paths(state, binary=binary)
        response_state = ResponseState()
        with (
            protocol_fixture(response_state, options.transport)
            if options.transport == "anthropic-compatible"
            or options.maintenance == "background"
            else synthetic_provider(response_state.respond)
        ) as endpoint:
            runtime = ProviderRuntime(
                state.root,
                work,
                narrow,
                personal,
                personal if options.scope == "personal" else work,
                LoopbackClient(endpoint.url, state.password),
                endpoint,
                response_state,
                "",
                options.transport,
                100000 if options.maintenance == "background" else 32000,
            )
            work_policies: list[JSONValue] = [
                {"action": "provider.use", "resource": "*", "effect": "deny"},
            ]
            for name in options.approved_routes:
                work_policies.append(
                    {"action": "provider.use", "resource": name, "effect": "allow"}
                )
            auxiliary_provider = options.auxiliary_provider or options.default_provider
            plugin_policies: list[JSONValue] = []
            recall_config: dict[str, JSONValue] = {}
            if options.recall_fixture:
                source = (
                    Path(__file__).parent.parent
                    / "provider-gate"
                    / "memory-recall-fixture.mjs"
                )
                plugin = state.root / "recall-plugin"
                plugin.mkdir(mode=0o700)
                (plugin / "package.json").write_text('{"type":"module"}')
                (plugin / "index.js").write_bytes(source.read_bytes())
                recall_config = {
                    "plugins": [
                        {
                            "package": str(plugin),
                            "options": {"directory": str(state.root)},
                        }
                    ],
                    "permissions": [
                        {"action": "memory_recall", "resource": "*", "effect": "allow"}
                    ],
                }
                plugin_policies = [
                    {
                        "action": "plugin.use",
                        "resource": str(plugin),
                        "effect": "allow",
                    },
                    {
                        "action": "tool.use",
                        "resource": "memory_recall:*",
                        "effect": "allow",
                    },
                ]
            runtime.write_config(
                state.root / "config" / "opencode",
                {
                    "update": "disable",
                    **recall_config,
                    **(
                        {
                            "compaction": {
                                "auto": options.maintenance != "disabled",
                                "background": options.maintenance == "background",
                                "keep": {"tokens": 1000},
                            },
                            "experimental": {
                                "background_compaction": options.maintenance
                                == "background",
                            },
                        }
                        if trusted
                        else {}
                    ),
                    "model": f"{options.default_provider}/fixture",
                    "providers": {
                        name: runtime.provider(name)
                        for name in ("approved", "rejected")
                    },
                    "agents": {
                        "synthetic-writer": {
                            "mode": "subagent",
                            "model": "approved/fixture",
                            "description": "Synthetic default-deny writer",
                            "permissions": [
                                {"action": "*", "resource": "*", "effect": "deny"}
                            ],
                        },
                        **{
                            name: {"model": f"{auxiliary_provider}/fixture-{name}"}
                            for name in ("title", "summary", "compaction")
                        },
                        **(
                            {"compaction": {"disabled": True}}
                            if options.compaction_model == "primary"
                            else {}
                        ),
                    },
                    "policies": [
                        {"action": action, "resource": resource, "effect": effect}
                        for action, resource, effect in (
                            ("integration.use", "*", "deny"),
                            ("integration.use", "approved", "allow"),
                            ("integration.use", "rejected", "allow"),
                            ("plugin.use", "*", "deny"),
                            ("mcp.use", "*", "deny"),
                            ("skill.use", "*", "deny"),
                            ("tool.use", "*", "deny"),
                        )
                    ]
                    + plugin_policies
                    + (work_policies if trusted and options.scope == "work" else []),
                },
            )
            runtime.write_config(
                work,
                {"policies": work_policies},
            )
            with owned_process(
                [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"],
                state,
                cwd=runtime.directory,
            ) as child:
                runtime.client = LoopbackClient(child.wait_url(), state.password)
                info = runtime.api("/api/info")
                if info.status != 200:
                    raise RuntimeError("Cannot verify installed runtime version")
                runtime.version = string_value(object_value(info.data).get("version"))
                yield runtime
