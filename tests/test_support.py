"""Tests at the private filesystem, subprocess, and HTTP boundaries."""

import http.client
import os
import socket
import sys
import threading
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

import pytest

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


def test_environment_is_private_clean_and_owned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Check private paths and cleanup; monkeypatch injects a live-looking secret.

    Returns None. Assertion failures report broken isolation.
    """
    monkeypatch.setenv("API_KEY", "must-not-inherit")
    monkeypatch.setenv("HTTPS_PROXY", "http://invalid.invalid")
    with isolated_environment() as fixture:
        root = fixture.root
        assert root.stat().st_mode & 0o777 == 0o700
        assert "API_KEY" not in fixture.env
        assert "HTTPS_PROXY" not in fixture.env
        for name in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"):
            directory = Path(fixture.env[name])
            assert directory.is_relative_to(root)
            assert directory.stat().st_mode & 0o777 == 0o700
        assert fixture.env["PATH"] == os.environ["PATH"]
        assert "OPENCODE_CONFIG_PROJECT_DISABLE" not in fixture.env
    assert not root.exists()


def test_stubborn_child_is_killed_and_reaped() -> None:
    """Observe SIGTERM-resistant child cleanup. Returns None; assertions may fail."""
    with isolated_environment() as fixture:
        started = time.monotonic()
        with owned_process(
            [
                sys.executable,
                "-u",
                "-c",
                (
                    "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                    "print('server listening on http://127.0.0.1:12345');"
                    "time.sleep(60)"
                ),
            ],
            fixture,
            terminate_timeout=0.1,
            kill_timeout=1,
        ) as process:
            assert process.wait_url(timeout=1) == "http://127.0.0.1:12345"
            pid = process.pid
        assert time.monotonic() - started < 2
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_startup_timeout_cleans_child() -> None:
    """Observe startup deadline/cleanup; return None, assertions may fail."""
    with isolated_environment() as fixture:
        with pytest.raises(TimeoutError, match="deadline"):
            with owned_process(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                fixture,
                terminate_timeout=0.1,
            ) as process:
                pid = process.pid
                process.wait_url(timeout=0.1)
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_startup_ignores_unrelated_loopback_urls() -> None:
    """Only accept the runtime announcement; return None, assertions may fail."""
    with isolated_environment() as fixture:
        with pytest.raises(TimeoutError, match="deadline"):
            with owned_process(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    "import time; print('provider http://127.0.0.1:12345');"
                    "time.sleep(60)",
                ],
                fixture,
            ) as process:
                process.wait_url(timeout=0.1)


@contextmanager
def controlled_socket(*, trickle: bool) -> Generator[str, None, None]:
    """Yield stalled/trickling loopback URL; trickle selects body drip.

    Returns an iterator; socket errors propagate. Owned thread and socket close.
    """
    stop = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(1)

        def serve() -> None:
            """Run synthetic socket control; returns None, expected disconnects stop."""
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(1)
                    connection.recv(65536)
                    if trickle:
                        connection.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
                        )
                        while not stop.wait(0.025):
                            connection.sendall(b" ")
                    else:
                        stop.wait(2)
            except OSError:
                pass

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            stop.set()
            thread.join(timeout=2)
            assert not thread.is_alive()


@pytest.mark.parametrize("trickle", [False, True])
@pytest.mark.parametrize("bound", ["timeout", "outer", "later-outer"])
def test_http_deadline_includes_headers_and_trickling_body(
    trickle: bool, bound: str
) -> None:
    """Check timeout/outer bound and trickle control; return None or assertion error."""
    with controlled_socket(trickle=trickle) as url:
        client = LoopbackClient(url, "synthetic-password")
        timeout = 1 if bound == "outer" else 0.15
        deadline = (
            Deadline.after(0.15 if bound == "outer" else 1)
            if bound != "timeout"
            else None
        )
        started = time.monotonic()
        with pytest.raises(TimeoutError, match="deadline"):
            client.request("/stall", timeout=timeout, deadline=deadline)
        assert time.monotonic() - started < 1


@contextmanager
def fixed_response_socket(response: bytes) -> Generator[str, None, None]:
    """Yield loopback URL sending response then EOF; socket errors propagate.

    Returns an iterator. The owned socket thread has bounded accept and I/O.
    """
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(1)

        def serve() -> None:
            """Send fixed response and close; return None, disconnects are harmless."""
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(1)
                    connection.recv(65536)
                    connection.sendall(response)
            except OSError:
                pass

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            thread.join(timeout=2)
            assert not thread.is_alive()


@pytest.fixture
def saturated_listener() -> Generator[str, None, None]:
    """Yield owned loopback URL whose unaccepted backlog blocks new connections.

    Returns an iterator; OSError and assertions report failed socket setup.
    All filler sockets and the listener close on exit, with no accepting thread.
    """
    with ExitStack() as stack:
        listener = stack.enter_context(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        )
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        address = listener.getsockname()
        for _ in range(16):
            filler = stack.enter_context(
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            )
            filler.settimeout(0.05)
            try:
                filler.connect(address)
            except TimeoutError:
                break
        else:
            pytest.fail("Owned listener backlog did not saturate")
        yield f"http://127.0.0.1:{address[1]}"


@pytest.mark.parametrize("bound", ["timeout", "outer", "later-outer"])
def test_http_deadline_includes_saturated_connect(
    saturated_listener: str, bound: str
) -> None:
    """Check timeout/outer bound during connect to saturated_listener.

    Returns None; assertions or transport errors report incorrect deadlines.
    bound selects request expiry or an earlier/later public outer Deadline.
    """
    deadline = (
        Deadline.after(0.15 if bound == "outer" else 1) if bound != "timeout" else None
    )
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="deadline"):
        LoopbackClient(saturated_listener, "synthetic").request(
            "/blocked", timeout=1 if bound == "outer" else 0.15, deadline=deadline
        )
    assert time.monotonic() - started < 0.75


def test_provider_shutdown_cancels_nested_connect_and_joins_callback(
    saturated_listener: str,
) -> None:
    """Observe provider shutdown during HTTP connect to saturated_listener.

    Returns None; assertions or shutdown errors report lost cancellation.
    The bounded nested request must finish before provider cleanup returns.
    """
    entered = threading.Event()
    callback_finished = threading.Event()
    nested_cancelled = threading.Event()
    nested_client = LoopbackClient(saturated_listener, "synthetic")

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Forward request under deadline; return reply or raise TimeoutError."""
        assert request.path == "/nested"
        entered.set()
        try:
            nested_client.request("/blocked", {}, timeout=2, deadline=deadline)
            return ProviderReply()
        except TimeoutError:
            nested_cancelled.set()
            raise
        finally:
            callback_finished.set()

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            with synthetic_provider(
                respond, request_timeout=5, shutdown_timeout=0.5
            ) as upstream:
                pending = pool.submit(
                    LoopbackClient(upstream.url, "synthetic").request,
                    "/nested",
                    {},
                    timeout=3,
                )
                assert entered.wait(timeout=1)
                time.sleep(0.075)
                assert not callback_finished.is_set()
                started = time.monotonic()
            assert time.monotonic() - started < 0.5
            assert callback_finished.is_set()
            assert nested_cancelled.is_set()
            with pytest.raises((OSError, http.client.HTTPException)):
                pending.result(timeout=0.5)
        finally:
            assert callback_finished.wait(timeout=3)


def test_http_rejects_premature_eof_under_content_length() -> None:
    """Observe truncated JSON transport failure; return None or assertion error."""
    with fixed_response_socket(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        b"Content-Length: 100\r\n\r\n{}"
    ) as url:
        with pytest.raises(http.client.IncompleteRead) as failure:
            LoopbackClient(url, "synthetic").request("/truncated", timeout=1)
        assert failure.value.partial == b"{}"
        assert failure.value.expected == 98


@pytest.mark.parametrize(
    ("method", "response", "status", "text"),
    [
        ("GET", b"200 OK\r\nContent-Length: 2\r\n\r\n{}", 200, "{}"),
        ("GET", b"200 OK\r\n\r\n{}", 200, "{}"),
        (
            "GET",
            b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            200,
            "{}",
        ),
        ("HEAD", b"200 OK\r\nContent-Length: 100\r\n\r\n", 200, ""),
        ("GET", b"204 No Content\r\nContent-Length: 100\r\n\r\n", 204, ""),
    ],
)
def test_http_accepts_complete_and_bodyless_responses(
    method: str, response: bytes, status: int, text: str
) -> None:
    """Observe method/response framing controls; return None or assertion error.

    status/text are expected public results at an exact two-byte size limit.
    """
    with fixed_response_socket(b"HTTP/1.1 " + response) as url:
        result = LoopbackClient(url, "synthetic").request(
            "/control", method=method, timeout=1, max_bytes=2
        )
        assert (result.status, result.text) == (status, text)


@pytest.mark.parametrize(
    "response",
    [
        b"Content-Length: 100\r\n\r\n123",
        b"\r\n123",
        b"Transfer-Encoding: chunked\r\n\r\n3\r\n123\r\n0\r\n\r\n",
    ],
)
def test_http_size_limit_precedes_truncation(response: bytes) -> None:
    """Reject oversized response for each framing; return None or assertion error."""
    with fixed_response_socket(b"HTTP/1.1 200 OK\r\n" + response) as url:
        with pytest.raises(ValueError, match="size limit"):
            LoopbackClient(url, "synthetic").request("/oversized", max_bytes=2)


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:1234",
        "http://example.invalid:1234",
        "http://127.0.0.1:1234/elsewhere",
        "http://user@127.0.0.1:1234",
    ],
)
def test_client_rejects_nonprivate_urls(url: str) -> None:
    """Reject unsafe url without requests. Returns None; assertions may fail."""
    with pytest.raises(ValueError, match="loopback"):
        LoopbackClient(url, "synthetic")


def test_provider_records_routes_and_auth_and_serves_json_sse() -> None:
    """Observe provider JSON/SSE/receipts; return None, assertions may fail."""

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return reply for request before deadline; TimeoutError on expiry."""
        deadline.remaining()
        assert request.body["model"] == "fixture"
        return ProviderReply(content="synthetic-reply")

    with synthetic_provider(respond) as provider:
        url = provider.url
        client = LoopbackClient(url, "synthetic-password")
        result = client.request("/approved/v1/chat/completions", {"model": "fixture"})
        assert result.status == 200
        assert isinstance(result.data, dict)
        assert result.data["model"] == "fixture"
        streamed = client.request(
            "/rejected/v1/chat/completions",
            {
                "model": "fixture",
                "stream": True,
            },
        )
        assert '"content": "synthetic-reply"' in streamed.text
        assert streamed.text.endswith("data: [DONE]\n\n")
        assert [receipt.path for receipt in provider.receipts] == [
            "/approved/v1/chat/completions",
            "/rejected/v1/chat/completions",
        ]
        assert provider.receipts[0].authorization == client.authorization
    with pytest.raises(OSError):
        LoopbackClient(url, "synthetic").request("/", timeout=0.2)


def test_provider_shutdown_interrupts_incomplete_requests() -> None:
    """Observe partial-body shutdown; return None, assertions may fail."""
    client: socket.socket | None = None
    try:
        with synthetic_provider(request_timeout=30, shutdown_timeout=0.5) as provider:
            client = socket.create_connection(("127.0.0.1", provider.port))
            client.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nContent-Length: 1000\r\n\r\n{"
            )
            time.sleep(0.05)
            started = time.monotonic()
        assert time.monotonic() - started < 1
        client.settimeout(0.2)
        assert client.recv(1) == b""
    finally:
        if client is not None:
            client.close()


@pytest.mark.parametrize(
    "name", ["AGENTS.md", "CLAUDE.md", "opencode.jsonc", ".opencode"]
)
def test_environment_refuses_ancestor_sources_without_opening(name: str) -> None:
    """Refuse ancestor name on metadata only; return None, assertions may fail."""
    with isolated_environment() as fixture:
        parent = fixture.root / "nested"
        parent.mkdir(mode=0o700)
        source = fixture.root / name
        source.symlink_to(fixture.root / "missing-source")
        with pytest.raises(RuntimeError, match="Isolation refused"):
            with isolated_environment(parent=parent):
                pytest.fail("Ancestor source was accepted")
        assert source.is_symlink()


def test_environment_keeps_scenario_discovery_choices() -> None:
    """Check independent project/Claude options; return None, assertions may fail."""
    with isolated_environment(
        project_discovery=False, claude_discovery=True
    ) as fixture:
        assert fixture.env["OPENCODE_CONFIG_PROJECT_DISABLE"] == "1"
        assert "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS" not in fixture.env
        assert "OPENCODE_DISABLE_CLAUDE_CODE" not in fixture.env


def test_debug_paths_reject_prefix_escape_from_binary() -> None:
    """Observe executable debug output rejection; return None, assertions may fail."""
    with isolated_environment() as fixture:
        binary = fixture.root / "fake-opencode"
        binary.write_text(
            f"#!{sys.executable}\nprint({str(fixture.root) + '-escape'!r})\n"
        )
        binary.chmod(0o700)
        with pytest.raises(RuntimeError, match="isolated debug path"):
            verify_debug_paths(fixture, binary=str(binary), timeout=2)


@pytest.mark.parametrize("launch", ["debug", "serve"])
def test_child_rejects_external_config_before_launch(launch: str) -> None:
    """Reject synthetic external config before launch; return None or assertion error.

    launch selects the public debug verifier or owned serve subprocess seam.
    The child marker would prove that the external synthetic config was read.
    """
    with isolated_environment() as external, isolated_environment() as fixture:
        config = external.root / "synthetic-config.json"
        config.write_text('{"synthetic": true}')
        marker = fixture.root / "child-read-config"
        binary = fixture.root / "fake-opencode"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import os\nfrom pathlib import Path\n"
            f"Path({str(marker)!r}).write_text("
            "Path(os.environ['OPENCODE_CONFIG']).read_text())\n"
            "print(os.environ['HOME'])\n"
        )
        binary.chmod(0o700)
        fixture.env["OPENCODE_CONFIG"] = str(config)
        with pytest.raises(ValueError, match="isolated environment"):
            if launch == "debug":
                verify_debug_paths(fixture, binary=str(binary), timeout=2)
            else:
                with owned_process([str(binary), "serve"], fixture) as child:
                    child.child.wait(timeout=1)
        assert not marker.exists()
        assert config.read_text() == '{"synthetic": true}'


@pytest.mark.parametrize("launch", ["debug", "serve"])
@pytest.mark.parametrize(
    ("variable", "escape"),
    [
        (name, "external")
        for name in (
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
            "OPENCODE_CONFIG_DIR",
        )
    ]
    + [
        ("OPENCODE_CONFIG", "prefix"),
        ("OPENCODE_CONFIG", "relative"),
        ("OPENCODE_CONFIG", "symlink"),
        ("OPENCODE_CONFIG_DIR", "symlink"),
        ("OPENCODE_CONFIG_CONTENT", "inline"),
        ("OPENCODE_CONFIG_UNKNOWN", "inline"),
        ("NODE_OPTIONS", "inline"),
        ("PYTHONPATH", "external"),
        ("HOME", "missing"),
    ],
)
def test_child_environment_rejects_escape_and_injection(
    launch: str, variable: str, escape: str
) -> None:
    """Reject variable/escape at launch seam; return None or assertion error.

    Only generated synthetic paths are used, and a marker observes child launch.
    """
    with isolated_environment() as external, isolated_environment() as fixture:
        marker = fixture.root / "child-started"
        binary = fixture.root / "fake-opencode"
        binary.write_text(
            f"#!{sys.executable}\nfrom pathlib import Path\nimport os\n"
            f"Path({str(marker)!r}).touch()\nprint(os.environ['HOME'])\n"
        )
        binary.chmod(0o700)
        if escape == "missing":
            del fixture.env[variable]
        elif escape == "relative":
            fixture.env[variable] = "../outside-synthetic.json"
        elif escape == "prefix":
            fixture.env[variable] = str(fixture.root) + "-outside/synthetic.json"
        elif escape == "symlink":
            link = fixture.root / "escape-link"
            link.symlink_to(external.root / "missing-synthetic")
            fixture.env[variable] = str(link)
        elif escape == "inline":
            fixture.env[variable] = '{"synthetic":true}'
        else:
            fixture.env[variable] = str(external.root)
        with pytest.raises(ValueError, match="isolated environment"):
            if launch == "debug":
                verify_debug_paths(fixture, binary=str(binary), timeout=2)
            else:
                with owned_process([str(binary), "serve"], fixture) as child:
                    child.child.wait(timeout=1)
        assert not marker.exists()


def test_child_allows_private_scenario_environment_overrides() -> None:
    """Observe private config/discovery overrides; return None or assertion error."""
    with isolated_environment(project_discovery=False) as fixture:
        private = fixture.root / "scenario"
        private.mkdir(mode=0o700)
        config = private / "synthetic.json"
        config.write_text('{"synthetic": true}')
        fixture.env["OPENCODE_CONFIG"] = str(config)
        fixture.env["OPENCODE_CONFIG_DIR"] = str(fixture.root / "config")
        fixture.env["HOME"] = str(private)
        fixture.env["OPENCODE_TEST_HOME"] = str(private)
        fixture.env["OPENCODE_DISABLE_CLAUDE_CODE"] = "0"
        fixture.env["OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"] = "0"
        command = [
            sys.executable,
            "-c",
            "import os; from pathlib import Path; "
            "print(Path(os.environ['OPENCODE_CONFIG']).read_text()); "
            "print(os.environ['OPENCODE_CONFIG_PROJECT_DISABLE']); "
            "print(os.environ['OPENCODE_CONFIG_DIR'])",
        ]
        with owned_process(command, fixture, cwd=private) as child:
            assert child.child.wait(timeout=1) == 0
            assert child.text().splitlines() == [
                '{"synthetic": true}',
                "1",
                str(fixture.root / "config"),
            ]


def test_installed_opencode_reports_only_private_paths() -> None:
    """Verify actual installed runtime paths; return None, unsafe output raises."""
    with isolated_environment() as fixture:
        paths = verify_debug_paths(
            fixture,
            binary=os.environ.get("OPENCODE_SUPPORT_BINARY", "opencode"),
        )
        assert set(paths) == {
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
        }
        assert paths["db"] == fixture.root / "data" / "gate.db"


def test_provider_concurrent_requests_and_custom_retry_tool_responses() -> None:
    """Observe concurrent held/tool/retry HTTP calls; return None or assertion error."""
    entered = threading.Event()
    release = threading.Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return request-specific reply; deadline bounds held requests or raises."""
        if request.path == "/held":
            entered.set()
            deadline.wait(release)
            return ProviderReply(content="released")
        if request.path == "/retry":
            return ProviderReply(
                status=429,
                body={"error": {"type": "rate_limit_error"}},
                headers={"Retry-After": "0"},
            )
        return ProviderReply(
            delta={
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "synthetic_tool", "arguments": "{}"},
                    }
                ]
            }
        )

    with synthetic_provider(respond, request_timeout=2) as provider:
        client = LoopbackClient(provider.url, "synthetic")
        with ThreadPoolExecutor(max_workers=1) as pool:
            held = pool.submit(client.request, "/held", {"model": "fixture"}, timeout=2)
            try:
                assert entered.wait(timeout=1)
                retry = client.request("/retry", {}, timeout=1)
                assert retry.status == 429
                assert retry.data == {"error": {"type": "rate_limit_error"}}
                tool = client.request("/tool", {"stream": True}, timeout=1)
                assert '"name": "synthetic_tool"' in tool.text
                assert '"finish_reason": "tool_calls"' in tool.text
            finally:
                release.set()
            assert held.result(timeout=1).status == 200


@pytest.mark.parametrize("worker_overrides", [False, True])
def test_installed_private_server_is_authenticated_and_reaped(
    worker_overrides: bool,
) -> None:
    """Observe real private server with worker_overrides; return None.

    Assertions report broken HTTP authentication, worker isolation or child cleanup.
    """
    with isolated_environment(project_discovery=not worker_overrides) as fixture:
        if worker_overrides:
            fixture.env["OPENCODE_CONFIG_DIR"] = str(fixture.root / "config")
        binary = os.environ.get("OPENCODE_SUPPORT_BINARY", "opencode")
        verify_debug_paths(fixture, binary=binary)
        with owned_process(
            [
                binary,
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                "0",
            ],
            fixture,
        ) as process:
            pid = process.pid
            client = LoopbackClient(process.wait_url(), fixture.password)
            result = client.request("/api/info")
            assert result.status == 200
            assert isinstance(result.data, dict)
            assert isinstance(result.data["version"], str)
            unauthenticated = http.client.HTTPConnection(
                "127.0.0.1", client.port, timeout=1
            )
            try:
                unauthenticated.request("GET", "/api/info")
                with unauthenticated.getresponse() as response:
                    assert response.status == 401
            finally:
                unauthenticated.close()
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_provider_shutdown_cancels_held_responder_and_joins() -> None:
    """Observe callback cancellation through HTTP; return None, assertions may fail."""
    entered = threading.Event()
    never_release = threading.Event()

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold request until deadline/cancellation; return reply only if released."""
        assert request.path == "/held"
        entered.set()
        deadline.wait(never_release)
        return ProviderReply()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with synthetic_provider(
            respond, request_timeout=30, shutdown_timeout=0.5
        ) as provider:
            client = LoopbackClient(provider.url, "synthetic")
            pending = pool.submit(client.request, "/held", {}, timeout=1)
            assert entered.wait(timeout=0.5)
            started = time.monotonic()
        assert time.monotonic() - started < 1
        with pytest.raises((OSError, http.client.HTTPException)):
            pending.result(timeout=0.5)


def test_provider_shutdown_cancels_nested_http_and_joins_callback() -> None:
    """Observe two-provider cancellation/cleanup; return None or assertion error.

    Every callback wait and HTTP request is bounded by its passed deadline.
    The downstream release is a cleanup control, not an unbounded callback.
    """
    downstream_entered = threading.Event()
    downstream_release = threading.Event()
    callback_finished = threading.Event()
    nested_cancelled = threading.Event()

    def hold(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold request within deadline; return reply or raise TimeoutError."""
        assert request.path == "/held"
        downstream_entered.set()
        deadline.wait(downstream_release)
        return ProviderReply()

    with synthetic_provider(hold, request_timeout=5) as downstream:
        nested_client = LoopbackClient(downstream.url, "synthetic")

        def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            """Forward request within deadline; return reply or raise TimeoutError."""
            assert request.path == "/nested"
            try:
                nested_client.request("/held", {}, timeout=3, deadline=deadline)
                return ProviderReply()
            except TimeoutError:
                nested_cancelled.set()
                raise
            finally:
                callback_finished.set()

        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                with synthetic_provider(
                    respond, request_timeout=5, shutdown_timeout=0.5
                ) as upstream:
                    pending = pool.submit(
                        LoopbackClient(upstream.url, "synthetic").request,
                        "/nested",
                        {},
                        timeout=2,
                    )
                    assert downstream_entered.wait(timeout=1)
                    started = time.monotonic()
                assert time.monotonic() - started < 1
                assert callback_finished.is_set()
                assert nested_cancelled.is_set()
                with pytest.raises((OSError, http.client.HTTPException)):
                    pending.result(timeout=0.5)
            finally:
                downstream_release.set()
                assert callback_finished.wait(timeout=1)


@pytest.mark.parametrize("body", [[], {"model": 3}, {"stream": "yes"}])
def test_provider_rejects_invalid_boundary_types(body: JSONValue) -> None:
    """Reject body types through HTTP; return None, assertions may fail."""
    with synthetic_provider() as provider:
        result = LoopbackClient(provider.url, "synthetic").request("/v1", body)
        assert result.status == 400
        assert result.data is None
        assert not provider.receipts
