"""Owned synthetic state, bounded children, and loopback transport.

Scenario modules own their configuration and policy choices. Nothing here loads
vault notes, inherited credentials, or the shared OpenCode service.
"""

from __future__ import annotations

import base64
import errno
import http.client
import json
import math
import os
import re
import secrets
import selectors
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode, urlsplit

type JSONValue = (
    None | bool | int | float | str | list[JSONValue] | dict[str, JSONValue]
)


def validate_json(value: object) -> JSONValue:
    """Return recursively validated JSON value; value is untrusted decoded input.

    Raises ValueError for invalid types, nonstring keys or nonfinite numbers.
    Container copies prevent unchecked decoder types crossing the boundary.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, list):
        return [validate_json(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, JSONValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON keys must be strings")
            result[key] = validate_json(item)
        return result
    raise ValueError("Invalid JSON value")


def decode_json(text: str) -> JSONValue:
    """Return validated JSON from text; raise ValueError for malformed/invalid JSON."""
    value: object = json.loads(text)
    return validate_json(value)


def _disconnect(connection: socket.socket) -> None:
    """Interrupt owned connection; return None, disconnect races are harmless."""
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


@contextmanager
def _loopback_socket(
    port: int, deadline: Deadline
) -> Generator[socket.socket, None, None]:
    """Yield one owned IPv4 loopback socket connected within deadline to port.

    Raises TimeoutError on expiry/cancellation or OSError on connection failure.
    One nonblocking connect attempt checks cancellation between bounded waits;
    the socket and selector close on every exit, including failed establishment.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        deadline.remaining()
        connection.setblocking(False)
        error = connection.connect_ex(("127.0.0.1", port))
        if error not in (0, errno.EISCONN):
            if error not in (
                errno.EINPROGRESS,
                errno.EWOULDBLOCK,
                errno.EALREADY,
                errno.EINTR,
            ):
                raise OSError(error, os.strerror(error))
            with selectors.DefaultSelector() as selector:
                selector.register(connection, selectors.EVENT_WRITE)
                while True:
                    ready = selector.select(timeout=min(0.025, deadline.remaining()))
                    deadline.remaining()
                    if ready:
                        error = connection.getsockopt(
                            socket.SOL_SOCKET, socket.SO_ERROR
                        )
                        if error:
                            raise OSError(error, os.strerror(error))
                        break
        connection.settimeout(deadline.remaining())
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        yield connection


@dataclass(frozen=True)
class HTTPResult:
    """HTTP status, text, validated JSON; empty/non-JSON responses have None data."""

    status: int
    text: str
    data: JSONValue


class _PeerCheckedConnection(http.client.HTTPConnection):
    """Send private HTTP bytes only on the checked accepted socket."""

    def __init__(
        self,
        port: int,
        deadline: Deadline,
        check_peer: Callable[[socket.socket, Deadline], None],
        read_timeout: float | None,
    ) -> None:
        super().__init__("127.0.0.1", port, timeout=deadline.remaining())
        self.auto_open = 0
        self._deadline = deadline
        self._check_peer = check_peer
        self._read_timeout = read_timeout
        self._verified: socket.socket | None = None

    def send(self, data: object) -> None:
        """Prime deferred TCP accept with one HTTP method byte, then check ownership."""
        if not isinstance(data, bytes):
            raise ValueError("Bounded byte HTTP request required")
        sock = self.sock
        if sock is None:
            if self._verified is not None:
                raise OSError("Verified HTTP connection closed")
            self.timeout = self._deadline.remaining()
            self.connect()
            sock = self.sock
        if sock is None:
            raise OSError("Connected loopback socket required")
        if self._verified is None:
            if not b"A" <= data[:1] <= b"Z":
                raise ValueError("Bounded HTTP method prefix required")
            sock.settimeout(self._deadline.remaining())
            sock.sendall(data[:1])
            self._check_peer(sock, self._deadline)
            remaining = self._deadline.remaining()
            sock.settimeout(
                remaining if self._read_timeout is None else self._read_timeout
            )
            self._verified = sock
            data = data[1:]
        if self._verified is not sock:
            raise OSError("Verified HTTP socket changed")
        super().send(data)


class LoopbackClient:
    """Direct authenticated loopback client without proxies, redirects, or retries."""

    def __init__(
        self,
        url: str,
        password: str,
        *,
        check_peer: Callable[[socket.socket, Deadline], None] | None = None,
    ) -> None:
        """Set base url and synthetic password; return None or raise ValueError.

        Only a bare http://127.0.0.1:port origin is accepted. No request is made.
        """
        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or parsed.port is None
            or not 0 < parsed.port < 65536
        ):
            raise ValueError("Client requires a bare private loopback URL")
        self.port = parsed.port
        self._check_peer = check_peer
        self.authorization = (
            "Basic " + base64.b64encode(f"opencode:{password}".encode()).decode()
        )

    def http_connection(
        self, deadline: Deadline, *, read_timeout: float | None = None
    ) -> http.client.HTTPConnection:
        """Create a local HTTP connection, with optional pre-dispatch peer proof."""
        if self._check_peer is not None:
            return _PeerCheckedConnection(
                self.port, deadline, self._check_peer, read_timeout
            )
        return http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=read_timeout or deadline.remaining()
        )

    def request(
        self,
        path: str,
        body: JSONValue = None,
        *,
        method: str | None = None,
        location: Path | None = None,
        timeout: float = 25,
        deadline: Deadline | None = None,
        max_bytes: int = 8 * 1024 * 1024,
    ) -> HTTPResult:
        """Return response without raising for non-2xx status.

        Args:
            path: Absolute origin-relative route, optionally with query parameters.
            body: Synthetic JSON payload; None defaults to GET rather than POST.
            method: Explicit HTTP method override, including POST of JSON null.
            location: Optional scenario directory encoded in location[directory].
            timeout: Total seconds for connect, headers and body, finite/positive.
            deadline: Optional outer expiry/cancellation, never extends timeout.
            max_bytes: Positive maximum response size.
        Returns:
            Status, text and validated JSON, or None data for empty/non-JSON.
        Raises:
            TimeoutError: Deadline expires/is cancelled, even with trickling traffic.
            ValueError: Invalid route, limits, payload, response JSON or oversized body.
            OSError, http.client.HTTPException: Other transport errors.
            UnicodeError: Response is not UTF-8.
        """
        expiry = Deadline.after(timeout)
        if deadline is not None:
            expiry = Deadline(
                min(expiry.expires_at, deadline.expires_at), deadline._cancelled
            )
        if (
            not path.startswith("/")
            or path.startswith("//")
            or "\r" in path
            or "\n" in path
            or max_bytes <= 0
        ):
            raise ValueError("Invalid loopback request route or response limit")
        if location is not None:
            path += ("&" if "?" in path else "?") + urlencode(
                {
                    "location[directory]": str(location),
                }
            )
        method = method or ("GET" if body is None else "POST")
        payload = (
            None
            if method == "GET" and body is None
            else json.dumps(
                validate_json(body),
                allow_nan=False,
            ).encode()
        )
        connection = self.http_connection(expiry)
        watchdog: threading.Thread | None = None
        finished = threading.Event()
        try:
            with _loopback_socket(self.port, expiry) as owned_socket:
                connection.sock = owned_socket

                def interrupt() -> None:
                    """Interrupt owned socket on expiry/cancellation; return None."""
                    try:
                        expiry.wait(finished)
                    except TimeoutError:
                        _disconnect(owned_socket)

                watchdog = threading.Thread(target=interrupt, daemon=True)
                watchdog.start()
                expiry.remaining()
                connection.request(
                    method,
                    path,
                    payload,
                    {
                        "Authorization": self.authorization,
                        "Content-Type": "application/json",
                    },
                )
                response = connection.getresponse()
                content_type = response.getheader("Content-Type", "")
                with response:
                    raw = response.read(max_bytes + 1)
                    missing = response.length
                expiry.remaining()
                if len(raw) > max_bytes:
                    raise ValueError("Loopback response exceeds size limit")
                if missing:
                    raise http.client.IncompleteRead(raw, missing)
                text = raw.decode("utf-8")
                media_type = content_type.split(";", 1)[0].strip().lower()
                data = (
                    decode_json(text)
                    if text
                    and (
                        media_type == "application/json" or media_type.endswith("+json")
                    )
                    else None
                )
                return HTTPResult(response.status, text, data)
        except (OSError, http.client.HTTPException) as error:
            try:
                expiry.remaining()
            except TimeoutError:
                raise TimeoutError("Loopback request deadline expired") from error
            raise
        finally:
            finished.set()
            connection.close()
            if watchdog is not None:
                watchdog.join(timeout=1)
                if watchdog.is_alive():
                    raise TimeoutError("Loopback watchdog cleanup deadline expired")


@dataclass(frozen=True)
class Deadline:
    """Absolute monotonic expiry and cooperative cancellation for one operation."""

    expires_at: float
    _cancelled: threading.Event = field(
        default_factory=threading.Event,
        repr=False,
        compare=False,
    )

    @classmethod
    def after(cls, seconds: float) -> Deadline:
        """Return expiry seconds from now; raise ValueError unless finite/positive."""
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("Deadline seconds must be finite and positive")
        return cls(time.monotonic() + seconds)

    def remaining(self) -> float:
        """Return remaining seconds; raise TimeoutError on expiry or cancellation."""
        remaining = self.expires_at - time.monotonic()
        if remaining <= 0 or self._cancelled.is_set():
            raise TimeoutError("Synthetic operation deadline expired")
        return remaining

    def wait(self, event: threading.Event) -> None:
        """Wait for event within this deadline; return None or raise TimeoutError.

        Provider shutdown cancels its request deadline, so cooperative responders
        stop without waiting out their original request timeout.
        """
        while True:
            remaining = self.remaining()
            if event.wait(timeout=min(0.025, remaining)):
                self.remaining()
                return


@dataclass(frozen=True)
class IsolatedEnvironment:
    """Private root, minimal subprocess environment, and synthetic API password."""

    root: Path
    env: dict[str, str]
    password: str


@contextmanager
def isolated_environment(
    *,
    parent: Path = Path("/tmp/opencode"),
    project_discovery: bool = True,
    claude_discovery: bool = False,
) -> Generator[IsolatedEnvironment, None, None]:
    """Yield owned private state and remove only that state on exit.

    Args:
        parent: Existing synthetic temporary parent, never a real vault.
        project_discovery: Keep ordinary project configuration discovery enabled.
        claude_discovery: Enable Claude compatibility instruction/skill discovery.
    Yields:
        Root, clean environment and random synthetic password. PATH alone is
        inherited; HOME, XDG, database, PTY and temporary paths are private.
    Raises:
        RuntimeError: Managed or ancestor config/instructions exist. Only metadata
            is checked; their contents are never read.
        OSError: Private state cannot be created or removed.
    """
    parent = parent.resolve(strict=True)
    external = [Path("/etc/opencode")]
    for directory in (parent, *parent.parents):
        external.extend(
            directory / name
            for name in (
                "opencode.json",
                "opencode.jsonc",
                ".opencode",
                "AGENTS.md",
                "CLAUDE.md",
                ".claude",
                ".agents",
            )
        )
    for candidate in external:
        if candidate.exists() or candidate.is_symlink():
            raise RuntimeError("Isolation refused: managed or ancestor source exists")
    with TemporaryDirectory(prefix="python-runtime-", dir=parent) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        password = secrets.token_hex(24)
        env = {"PATH": os.environ.get("PATH", os.defpath)}
        for variable, relative in {
            "HOME": "home",
            "XDG_CONFIG_HOME": "config",
            "XDG_DATA_HOME": "data",
            "XDG_STATE_HOME": "state",
            "XDG_CACHE_HOME": "cache",
            "XDG_RUNTIME_DIR": "runtime",
            "TMPDIR": "tmp",
        }.items():
            directory = root / relative
            directory.mkdir(mode=0o700)
            env[variable] = str(directory)
        (root / "config" / "opencode").mkdir(mode=0o700)
        (root / "tmp" / "pty").mkdir(mode=0o700)
        env.update(
            {
                "OPENCODE_TEST_HOME": env["HOME"],
                "OPENCODE_DB": str(root / "data" / "gate.db"),
                "OPENCODE_PTY_SOCKET_DIR": str(root / "tmp" / "pty"),
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_MODELS_FETCH": "1",
                "OPENCODE_DISABLE_FREE_MODELS": "1",
                "OPENCODE_PASSWORD": password,
                "OPENCODE_SERVER_PASSWORD": password,
            }
        )
        if not project_discovery:
            env["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1"
        if not claude_discovery:
            env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"
            env["OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"] = "1"
        yield IsolatedEnvironment(root, env, password)


@dataclass(frozen=True)
class OwnedProcess:
    """One child and its private output file, valid only inside owned_process."""

    child: subprocess.Popen[bytes]
    output: Path

    @property
    def pid(self) -> int:
        """Return the owned process ID; no exceptions are raised."""
        return self.child.pid

    def text(self) -> str:
        """Return at most the last 64 KiB output; raise OSError on read failure."""
        with self.output.open("rb") as stream:
            stream.seek(max(0, self.output.stat().st_size - 65536))
            return stream.read(65536).decode("utf-8", errors="replace")

    def wait_url(self, *, timeout: float = 25) -> str:
        """Return an announced loopback URL within timeout seconds.

        Raises TimeoutError on deadline, RuntimeError on early exit, ValueError
        on invalid timeout, or OSError on output failure. No API request runs here.
        """
        deadline = Deadline.after(timeout)
        while True:
            deadline.remaining()
            match = re.search(
                r"server listening on (http://127\.0\.0\.1:\d+)",
                self.text(),
            )
            if self.child.poll() is not None:
                raise RuntimeError("Private child exited during startup")
            if match:
                return match.group(1)
            time.sleep(min(0.025, deadline.remaining()))


def _signal_group(pid: int, sig: signal.Signals) -> None:
    """Signal group pid with sig; return None, missing groups OK, OSError propagates."""
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def _validated_environment(fixture: IsolatedEnvironment) -> dict[str, str]:
    """Return a checked snapshot of fixture.env before any child launch.

    Raises ValueError for missing/escaping paths or unknown injection variables,
    and OSError for root resolution failures. Reads no configuration contents.
    """
    env = fixture.env.copy()
    root = fixture.root.resolve(strict=True)
    required_paths = {
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "TMPDIR",
        "OPENCODE_TEST_HOME",
        "OPENCODE_DB",
        "OPENCODE_PTY_SOCKET_DIR",
    }
    optional_paths = {"OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR"}
    fixed_flags = {
        "OPENCODE_DISABLE_AUTOUPDATE",
        "OPENCODE_DISABLE_MODELS_FETCH",
        "OPENCODE_DISABLE_FREE_MODELS",
    }
    discovery_flags = {
        "OPENCODE_CONFIG_PROJECT_DISABLE",
        "OPENCODE_DISABLE_CLAUDE_CODE",
        "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS",
    }
    allowed = (
        required_paths
        | optional_paths
        | fixed_flags
        | discovery_flags
        | {"PATH", "OPENCODE_PASSWORD", "OPENCODE_SERVER_PASSWORD"}
    )
    if env.keys() - allowed or not required_paths <= env.keys():
        raise ValueError("Invalid isolated environment variables")
    for name in required_paths | (optional_paths & env.keys()):
        path = Path(env[name])
        if not path.is_absolute() or not path.resolve().is_relative_to(root):
            raise ValueError(f"Invalid isolated environment path: {name}")
    if any(env.get(name) != "1" for name in fixed_flags) or any(
        env[name] not in {"0", "1"} for name in discovery_flags & env.keys()
    ):
        raise ValueError("Invalid isolated environment flags")
    return env


@contextmanager
def owned_process(
    command: Sequence[str],
    fixture: IsolatedEnvironment,
    *,
    cwd: Path | None = None,
    terminate_timeout: float = 1,
    kill_timeout: float = 2,
) -> Generator[OwnedProcess, None, None]:
    """Yield a private subprocess and terminate/reap its owned group on exit.

    Args:
        command: Binary and arguments; use an explicit binary for scenario overrides.
        fixture: Active synthetic environment, not inherited live settings.
        cwd: Working directory inside fixture root, default root.
        terminate_timeout: SIGTERM grace seconds, finite and positive.
        kill_timeout: Forced-kill reap deadline seconds, finite and positive.
    Yields:
        Child handle with bounded output inspection and startup wait.
    Raises:
        ValueError: Environment/working directory escapes isolation, unknown
            environment injection, or deadline is invalid.
        OSError: Child or private output cannot be created/signalled.
        TimeoutError: Forced-kill reaping exceeds its deadline.
    """
    Deadline.after(terminate_timeout)
    Deadline.after(kill_timeout)
    env = _validated_environment(fixture)
    cwd = (cwd or fixture.root).resolve(strict=True)
    if not cwd.is_relative_to(fixture.root.resolve(strict=True)):
        raise ValueError("Child working directory must be isolated")
    output = fixture.root / f"child-{secrets.token_hex(8)}.log"
    with output.open("xb") as stream:
        output.chmod(0o600)
        child = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=stream,
            start_new_session=True,
        )
        try:
            yield OwnedProcess(child, output)
        finally:
            _signal_group(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=terminate_timeout)
            except subprocess.TimeoutExpired:
                pass
            finally:
                # Also stop descendants whose parent exited before this cleanup.
                _signal_group(child.pid, signal.SIGKILL)
            try:
                child.wait(timeout=kill_timeout)
            except subprocess.TimeoutExpired as error:
                raise TimeoutError("Private child kill deadline expired") from error


def verify_debug_paths(
    fixture: IsolatedEnvironment,
    *,
    binary: str = "opencode",
    timeout: float = 20,
) -> dict[str, Path]:
    """Return real debug paths after checking every path is inside private state.

    Args:
        fixture: Active clean environment with private filesystem paths.
        binary: Installed OpenCode binary, or an explicit synthetic test binary.
        timeout: Total seconds for all debug commands, finite and positive.
    Returns:
        Verified paths indexed by documented debug selector.
    Raises:
        RuntimeError: Command fails, output is not one path, or a path escapes root.
        TimeoutError: The total deadline expires.
        ValueError: Invalid timeout or unsafe child environment before launching.
        OSError: Subprocess or filesystem operation fails.
    """
    deadline = Deadline.after(timeout)
    paths: dict[str, Path] = {}
    for kind in (
        "home",
        "config",
        "data",
        "state",
        "cache",
        "db",
        "tmp",
        "bin",
        "log",
        "repos",
    ):
        with owned_process([binary, "debug", "paths", kind], fixture) as process:
            try:
                status = process.child.wait(timeout=deadline.remaining())
            except subprocess.TimeoutExpired as error:
                raise TimeoutError("Debug path deadline expired") from error
            text = process.text().strip()
            path = Path(text)
            if (
                status != 0
                or not text
                or "\n" in text
                or not path.is_absolute()
                or not path.resolve().is_relative_to(fixture.root.resolve())
            ):
                raise RuntimeError(f"Cannot verify isolated debug path: {kind}")
            paths[kind] = path
    return paths


@dataclass(frozen=True)
class ProviderRequest:
    """Synthetic request path, authorization receipt, raw text and validated object."""

    path: str
    authorization: str | None
    text: str
    body: dict[str, JSONValue]


@dataclass(frozen=True)
class ProviderReply:
    """Synthetic completion or custom JSON error, selected by a scenario callback.

    content is default assistant text; delta overrides it for tool-call SSE tests.
    status and body select custom JSON errors; sse supplies protocol-specific frames.
    """

    content: str = "synthetic-ok"
    delta: dict[str, JSONValue] | None = None
    status: int = 200
    body: JSONValue = None
    headers: dict[str, str] = field(default_factory=dict)
    sse: tuple[dict[str, JSONValue], ...] = ()


type ProviderResponder = Callable[[ProviderRequest, Deadline], ProviderReply]


class SyntheticProvider:
    """Active ephemeral loopback server; use synthetic_provider for owned lifecycle."""

    def __init__(
        self,
        responder: ProviderResponder | None,
        request_timeout: float,
    ) -> None:
        """Create server for responder with request_timeout seconds; return None.

        Responder must honor its passed Deadline for any waits. Raises ValueError
        for invalid timeout or OSError when binding the ephemeral loopback socket.
        """
        Deadline.after(request_timeout)
        self._receipts: list[ProviderRequest] = []
        self._lock = threading.Lock()
        self._sockets: dict[socket.socket, Deadline] = {}
        self._handlers: set[threading.Thread] = set()
        self._closed = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            """Bounded synthetic HTTP handler with no request/body logging."""

            def setup(self) -> None:
                """Register owned socket and watchdog; return None or raise OSError."""
                self.request.settimeout(request_timeout)
                self.deadline = Deadline.after(request_timeout)
                self.watchdog = threading.Timer(
                    request_timeout,
                    _disconnect,
                    [self.request],
                )
                self.watchdog.daemon = True
                with owner._lock:
                    owner._sockets[self.request] = self.deadline
                    owner._handlers.add(threading.current_thread())
                    if owner._closed:
                        self.deadline._cancelled.set()
                        _disconnect(self.request)
                self.watchdog.start()
                super().setup()

            def finish(self) -> None:
                """Release watchdog/tracking; return None, socket errors suppressed."""
                try:
                    super().finish()
                except OSError:
                    pass
                finally:
                    self.watchdog.cancel()
                    self.watchdog.join()
                    with owner._lock:
                        owner._sockets.pop(self.request, None)
                        owner._handlers.discard(threading.current_thread())

            def log_message(self, format: str, *args: object) -> None:
                """Discard format/args without logging payloads; return None."""

            def do_POST(self) -> None:
                """Serve bounded POST; return None, errors become HTTP 400/500."""
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if not 0 <= size <= 8 * 1024 * 1024:
                        raise ValueError("Invalid provider request size")
                    raw = self.rfile.read(size)
                    self.deadline.remaining()
                    if len(raw) != size:
                        raise ValueError("Incomplete provider request")
                    text = raw.decode("utf-8")
                    body = decode_json(text or "{}")
                    if not isinstance(body, dict):
                        raise ValueError("Provider request must be an object")
                    model = body.get("model", "synthetic")
                    stream = body.get("stream", False)
                    if not isinstance(model, str) or not isinstance(stream, bool):
                        raise ValueError("Invalid provider model/stream")
                    receipt = ProviderRequest(
                        self.path,
                        self.headers.get("Authorization"),
                        text,
                        body,
                    )
                    with owner._lock:
                        owner._receipts.append(receipt)
                    reply = (
                        responder(receipt, self.deadline)
                        if responder
                        else ProviderReply()
                    )
                    self.deadline.remaining()
                    delta: dict[str, JSONValue] = (
                        reply.delta
                        if reply.delta is not None
                        else {
                            "role": "assistant",
                            "content": reply.content,
                        }
                    )
                    usage: dict[str, JSONValue] = {
                        "prompt_tokens": 10,
                        "completion_tokens": 3,
                        "total_tokens": 13,
                    }
                    finish = "tool_calls" if "tool_calls" in delta else "stop"
                    if reply.status != 200 or reply.body is not None:
                        content = json.dumps(validate_json(reply.body), allow_nan=False)
                        content_type = "application/json"
                    elif stream and reply.sse:
                        content = "".join(
                            f"data: {json.dumps(frame, allow_nan=False)}\n\n"
                            for frame in reply.sse
                        )
                        content_type = "text/event-stream"
                    elif stream:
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
                            "choices": [
                                {"index": 0, "delta": {}, "finish_reason": finish}
                            ],
                            "usage": usage,
                        }
                        content = (
                            f"data: {json.dumps(chunk)}\n\n"
                            f"data: {json.dumps(end)}\n\ndata: [DONE]\n\n"
                        )
                        content_type = "text/event-stream"
                    else:
                        content = json.dumps(
                            {
                                "id": "synthetic",
                                "object": "chat.completion",
                                "created": 1,
                                "model": model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "message": delta,
                                        "finish_reason": finish,
                                    }
                                ],
                                "usage": usage,
                            }
                        )
                        content_type = "application/json"
                    encoded = content.encode()
                    self.send_response(reply.status)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(encoded)))
                    for key, value in reply.headers.items():
                        if any(c in key + value for c in "\r\n"):
                            raise ValueError("Invalid synthetic response header")
                        self.send_header(key, value)
                    self.end_headers()
                    self.wfile.write(encoded)
                except (ValueError, UnicodeError):
                    self.send_error(400, "Invalid synthetic request")
                except (TimeoutError, OSError):
                    _disconnect(self.request)
                except Exception:
                    # User callback errors must not expose body or exception text.
                    self.send_error(500, "Synthetic responder failed")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.025),
            daemon=True,
        )
        self._thread.start()

    @property
    def receipts(self) -> list[ProviderRequest]:
        """Return a locked receipt snapshot; no exceptions are raised."""
        with self._lock:
            return list(self._receipts)

    def close(self, *, timeout: float = 2) -> None:
        """Stop owned listener/sockets and join within timeout seconds; return None.

        Raises TimeoutError if a responder ignores its deadline, ValueError for
        invalid timeout, or OSError on server close. Never touches other services.
        """
        deadline = Deadline.after(timeout)
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for connection, request_deadline in self._sockets.items():
                request_deadline._cancelled.set()
                _disconnect(connection)
        # shutdown() itself waits indefinitely in stdlib; run it under this deadline.
        shutdown = threading.Thread(target=self._server.shutdown, daemon=True)
        shutdown.start()
        try:
            shutdown.join(timeout=deadline.remaining())
            if shutdown.is_alive():
                raise TimeoutError("Provider shutdown deadline expired")
        finally:
            self._server.server_close()
        self._thread.join(timeout=deadline.remaining())
        with self._lock:
            handlers = list(self._handlers)
        for thread in handlers:
            thread.join(timeout=deadline.remaining())
            if thread.is_alive():
                raise TimeoutError("Provider responder shutdown deadline expired")


@contextmanager
def synthetic_provider(
    responder: ProviderResponder | None = None,
    *,
    request_timeout: float = 25,
    shutdown_timeout: float = 2,
) -> Generator[SyntheticProvider, None, None]:
    """Yield an owned synthetic OpenAI-compatible JSON/SSE loopback endpoint.

    Args:
        responder: Optional scenario callback returning ProviderReply. Use the
            passed Deadline.wait for event waits and remaining for bounded I/O.
        request_timeout: Absolute per-request seconds including headers/body.
        shutdown_timeout: Bounded listener/socket/handler cleanup seconds.
    Yields:
        Endpoint URL, port and snapshots of synthetic HTTP receipts.
    Raises:
        OSError: Binding or closing fails. ValueError for invalid deadlines.
        TimeoutError: Cleanup exceeds deadline. Callback errors produce generic 500.
    """
    Deadline.after(shutdown_timeout)
    provider = SyntheticProvider(responder, request_timeout)
    try:
        yield provider
    finally:
        provider.close(timeout=shutdown_timeout)
