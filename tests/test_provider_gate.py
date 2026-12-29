"""Real provider-boundary evidence, not authorization to enable memory."""

import http.client
import json
import os
import socket
import threading
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from typing import Literal

import pytest
from test_native_capture import LEGACY_BINARY

from work_memory_runtime import provider_gate
from work_memory_runtime.deployment_config import STOCK_RUNTIME_VERSION
from work_memory_runtime.provider_gate import GateResult, run_gate
from work_memory_runtime.provider_runtime import (
    MARKER,
    Boundary,
    GateOptions,
    ProviderRuntime,
    ResponseState,
    Transport,
    object_value,
    open_runtime,
    protocol_fixture,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    synthetic_provider,
)


@pytest.fixture
def runtime() -> Generator[ProviderRuntime, None, None]:
    """Yield owned runtime; startup/transport errors propagate, exit cleans it."""
    with open_runtime() as active:
        assert active.version == STOCK_RUNTIME_VERSION
        yield active


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_protocol_fixture_shutdown_cancels_held_callback_and_joins(
    transport: Transport,
) -> None:
    """Public server exit cancels a live reply and joins handler/watchdog threads."""
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    cancelled = threading.Event()
    callback_threads: list[threading.Thread] = []

    class HeldReply(ResponseState):
        """Cooperative responder with observable execution and cancellation."""

        def respond(
            self, request: ProviderRequest, deadline: Deadline
        ) -> ProviderReply:
            """Hold request under its deadline; cancellation raises TimeoutError."""
            assert deadline.remaining() > 20  # Not ordinary 25-second expiry.
            if request.path == "/ordinary":
                return super().respond(request, deadline)
            assert request.path == "/held"
            callback_threads.append(threading.current_thread())
            entered.set()
            try:
                deadline.wait(release)
                return ProviderReply()
            except TimeoutError:
                cancelled.set()
                raise
            finally:
                finished.set()

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(lambda: None).result(timeout=1)  # Include caller in the baseline.
        baseline = set(threading.enumerate())
        try:
            with protocol_fixture(HeldReply(), transport) as endpoint:
                pending = pool.submit(
                    LoopbackClient(endpoint.url, "synthetic").request,
                    "/held",
                    {"model": "fixture", "stream": True},
                    timeout=5,
                )
                assert entered.wait(timeout=1)
                ordinary = LoopbackClient(endpoint.url, "synthetic").request(
                    "/ordinary",
                    {"model": "fixture", "stream": True},
                    timeout=1,
                )
                assert ordinary.status == 200
                assert "Synthetic response." in ordinary.text
                port = int(endpoint.url.rsplit(":", 1)[1])
                with socket.create_connection(("127.0.0.1", port), timeout=1) as wire:
                    wire.sendall(
                        b"POST /oversized HTTP/1.0\r\nHost: localhost\r\n"
                        b"Content-Length: 8388609\r\n\r\n"
                    )
                    with wire.makefile("rb") as response:
                        assert response.readline().startswith(b"HTTP/1.0 400")
                assert {r.path for r in endpoint.receipts} == {"/held", "/ordinary"}
                started = time.monotonic()
            assert time.monotonic() - started < 2
            assert cancelled.is_set() and finished.is_set()
            assert not release.is_set()
            with pytest.raises((OSError, http.client.HTTPException)):
                pending.result(timeout=1)
            assert all(not thread.is_alive() for thread in callback_threads)
            assert set(threading.enumerate()) <= baseline
        finally:
            # On RED, release the callback without hiding the teardown failure.
            release.set()
            for thread in callback_threads:
                thread.join(timeout=1)


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_protocol_fixture_shutdown_cancels_composed_http_callback(
    transport: Transport,
) -> None:
    """Request cancellation reaches a nested client's shorter deadline and joins."""
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    cancelled = threading.Event()
    callback_threads: list[threading.Thread] = []

    def hold(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Hold downstream request under its own deadline; expiry propagates."""
        assert request.path == "/held"
        entered.set()
        deadline.wait(release)
        return ProviderReply()

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(lambda: None).result(timeout=1)
        baseline = set(threading.enumerate())
        with synthetic_provider(hold, request_timeout=15) as downstream:
            nested_client = LoopbackClient(downstream.url, "synthetic")

            class NestedReply(ResponseState):
                """Forward HTTP under the upstream callback's cancellation scope."""

                def respond(
                    self,
                    request: ProviderRequest,
                    deadline: Deadline,
                ) -> ProviderReply:
                    """Forward request; composed cancellation raises TimeoutError."""
                    assert request.path == "/nested"
                    assert deadline.remaining() > 20
                    callback_threads.append(threading.current_thread())
                    try:
                        nested_client.request(
                            "/held",
                            {"model": "fixture"},
                            timeout=10,
                            deadline=deadline,
                        )
                        return ProviderReply()
                    except TimeoutError:
                        cancelled.set()
                        raise
                    finally:
                        finished.set()

            try:
                with protocol_fixture(NestedReply(), transport) as endpoint:
                    pending = pool.submit(
                        LoopbackClient(endpoint.url, "synthetic").request,
                        "/nested",
                        {"model": "fixture", "stream": True},
                        timeout=5,
                    )
                    assert entered.wait(timeout=1)
                    started = time.monotonic()
                assert time.monotonic() - started < 2
                assert cancelled.is_set() and finished.is_set()
                assert not release.is_set()
                with pytest.raises((OSError, http.client.HTTPException)):
                    pending.result(timeout=1)
                assert all(not thread.is_alive() for thread in callback_threads)
            finally:
                release.set()
                for thread in callback_threads:
                    thread.join(timeout=1)
        assert set(threading.enumerate()) <= baseline


def test_approved_loopback_request(runtime: ProviderRuntime) -> None:
    """Observe approved turn in runtime; return None, propagate runtime failures."""
    session = runtime.session()
    assert runtime.turn(session, MARKER)["outcome"] == "succeeded"
    assert any(r.route == "approved" and MARKER in r.body for r in runtime.receipts)


@pytest.mark.parametrize("boundary", ["legacy-directory", "trusted-work-base"])
def test_transient_boundary_origin(boundary: Boundary) -> None:
    """Observe base versus directory dispatch; failures propagate from the runtime."""
    with open_runtime(
        GateOptions(binary=str(LEGACY_BINARY), boundary=boundary)
    ) as active:
        result = active.generate("rejected", MARKER)
        if boundary == "trusted-work-base":
            assert result.status != 200
            assert not any(MARKER in r.body for r in active.receipts)
            assert active.generate("approved", MARKER).status == 200
            assert any(
                r.route == "approved" and MARKER in r.body for r in active.receipts
            )
        else:
            assert result.status == 200
            assert any(
                r.route == "rejected" and MARKER in r.body for r in active.receipts
            )


def test_operator_approval_is_not_a_vendor_or_config_presence_allowlist() -> None:
    """A changed operator route is allowed, other configured routes stay denied."""
    with open_runtime(
        GateOptions(
            boundary="trusted-work-base",
            approved_routes=("rejected",),
            default_provider="rejected",
        )
    ) as active:
        assert active.turn(active.session("rejected"), MARKER)["outcome"] == "succeeded"
        assert any(r.route == "rejected" and MARKER in r.body for r in active.receipts)
        start = len(active.receipts)
        assert active.generate("approved", MARKER).status != 200
        assert not active.receipts[start:]


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_trusted_gate_keeps_personal_control_in_a_fresh_service(
    transport: Transport,
) -> None:
    """Run the revised boundary without imposing work policy on personal control."""
    result = run_gate(GateOptions(boundary="trusted-work-base", transport=transport))
    assert result["runtime"] == STOCK_RUNTIME_VERSION
    assert result["memoryEnabled"] is False
    assert not result["blockers"]
    assert all(check["status"] == "verified" for check in result["checks"])
    assert result["verdict"] == "passed"
    assert result["profile"] == "trusted-compatible-text-http-explicit-key"
    assert result["exclusions"] == []
    assert {check["name"] for check in result["checks"]} >= {
        "trusted-config-discovery-source",
        "approved-id-header-remap",
        "approved-id-package-remap",
        "approved-model-variant-remap",
        "approved-id-env-auth-fallback-remap",
        "request-model-variant-selection",
        "operator-changed-trusted-route",
        "detached-generation-isolated",
        "trusted-auxiliary-denied-fallback",
        "operator-config-reload-same-id",
        "loaded-context-base-plugin-removal-role",
        "real-readonly-recall-plugin-disable",
        "explicit-linked-writer-parent-progress",
        "automatic-compaction-enabled",
        "background-precompute-primary-reuse",
        "background-precompute-distinct-reuse",
        "hidden-summary-role-public-trigger",
        "hidden-summary-denied-base-fallback",
        "text-http-capability-profile",
        "tested-version-source-scope",
    }


def test_genuine_obsolete_runtime_is_not_advertised_as_supported() -> None:
    """Historical routing success cannot turn an obsolete runtime into support."""
    result = run_gate(
        GateOptions(
            binary="/tmp/opencode/vault-spec-1/pinned-runtime-2.2.5/opencode-recovered",
            boundary="trusted-work-base",
        )
    )
    assert result["runtime"] == "2.2.5"
    assert result["memoryEnabled"] is False
    assert result["verdict"] == "blocked"
    assert "tested-version-source-scope" in result["blockers"]
    version_checks = [
        check
        for check in result["checks"]
        if check["name"] == "tested-version-source-scope"
    ]
    assert len(version_checks) == 1 and version_checks[0]["status"] == "blocked"


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_trusted_compatible_transport_sse_and_json(transport: Transport) -> None:
    """Prove real streaming and non-streaming session generation."""
    with open_runtime(
        GateOptions(boundary="trusted-work-base", transport=transport)
    ) as active:
        root = active.session()
        assert active.turn(root, MARKER)["outcome"] == "succeeded"
        assert (
            active.api(f"/api/session/{root}/generate", {"prompt": MARKER}).status
            == 200
        )
        assert {r.model for r in active.receipts} >= {"fixture", "fixture-title"}
        assert all(
            r.account == "Bearer synthetic-approved-account" for r in active.receipts
        )
        start = len(active.receipts)
        assert active.generate("rejected", MARKER).status != 200
        assert active.turn(active.session("rejected"), MARKER)["outcome"] == "failed"
        assert not any(r.route == "rejected" for r in active.receipts[start:])


@pytest.mark.parametrize("verdict,code", [("passed", 0), ("blocked", 1), ("error", 2)])
def test_cli_status_and_explicit_boundary(
    verdict: str,
    code: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI selection/status seam uses synthetic results, not security proof mocks."""

    def probe(options: GateOptions | None = None) -> GateResult:
        """Return supplied fictional verdict; raise a deliberately sensitive error."""
        assert options is not None
        assert options.boundary == "trusted-work-base"
        assert options.transport == "anthropic-compatible"
        if verdict == "error":
            raise RuntimeError("SYNTHETIC_PRIVATE_ERROR_DO_NOT_PRINT")
        return {
            "runtime": "fixture-version",
            "boundary": options.boundary,
            "transport": options.transport,
            "verdict": "passed" if verdict == "passed" else "blocked",
            "memoryEnabled": False,
            "blockers": [],
            "exclusions": [],
            "checks": [],
            "evidence": [],
        }

    monkeypatch.setattr(provider_gate, "run_gate", probe)
    assert (
        provider_gate.main(
            [
                "--boundary",
                "trusted-work-base",
                "--transport",
                "anthropic-compatible",
            ]
        )
        == code
    )
    text = capsys.readouterr().out
    assert json.loads(text)["memoryEnabled"] is False
    assert json.loads(text)["verdict"] == verdict
    assert "SYNTHETIC_PRIVATE_ERROR" not in text


def test_legacy_anthropic_matrix_is_not_advertised_as_supported() -> None:
    """The preserved legacy receipt matrix has only its original OpenAI transport."""
    with pytest.raises(ValueError, match="Legacy evidence uses only OpenAI-compatible"):
        run_gate(GateOptions(transport="anthropic-compatible"))


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
@pytest.mark.parametrize("version", ["2.2.7", STOCK_RUNTIME_VERSION])
def test_real_recall_plugin_unload_keeps_retained_context_routing(
    transport: Transport,
    version: str,
) -> None:
    """Recall a real tool result, unload its plugin, reject retained-context escape."""
    binary = (
        os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
        if version == STOCK_RUNTIME_VERSION
        else str(LEGACY_BINARY)
    )
    if version == STOCK_RUNTIME_VERSION and not binary:
        pytest.skip(f"Supply the reviewed stock OpenCode {version} executable")
    with open_runtime(
        GateOptions(
            binary=binary,
            boundary="trusted-work-base",
            transport=transport,
            recall_fixture=True,
        )
    ) as active:
        assert active.version == version
        root = active.session()
        assert (
            active.turn(root, "Recall synthetic fixture memory")["outcome"]
            == "succeeded"
        )
        recalled = "SYNTHETIC_WORK_MEMORY_RECALLED_FROM_TOOL"
        context = active.api(f"/api/session/{root}/context")
        assert recalled in json.dumps(context.data)
        assert any(recalled in r.body for r in active.receipts)
        ledger = active.root / "recall-lifecycle.jsonl"
        assert any(
            json.loads(line).get("sessionID") == root
            and json.loads(line).get("status") == "recalled"
            for line in ledger.read_text().splitlines()
        )
        base = active.root / "config" / "opencode"
        config = object_value(json.loads((base / "opencode.json").read_text()))
        config["plugins"] = ["-synthetic-memory-recall"]
        active.write_config(base, config)
        deadline = Deadline.after(15)
        while True:
            result = active.api("/api/plugin", deadline=deadline)
            plugins = object_value(result.data).get("data")
            assert isinstance(plugins, list)
            if (
                not any(
                    object_value(p).get("id") == "synthetic-memory-recall"
                    for p in plugins
                )
                and '"unloaded"' in ledger.read_text()
            ):
                break
            time.sleep(min(0.05, deadline.remaining()))
        start = len(active.receipts)
        assert (
            active.api(
                f"/api/session/{root}/generate",
                {
                    "prompt": "Continue with recalled history after plugin unload",
                },
            ).status
            == 200
        )
        assert any(recalled in r.body for r in active.receipts[start:])
        assert (
            active.api(
                f"/api/session/{root}/model",
                {
                    "model": {"providerID": "rejected", "id": "fixture"},
                },
            ).status
            == 204
        )
        assert (
            active.turn(root, "Continue without recalling again")["outcome"] == "failed"
        )
        assert (
            active.api(
                f"/api/session/{root}/move",
                {
                    "directory": str(active.personal),
                },
            ).status
            == 204
        )
        assert (
            active.turn(root, "Continue moved session", active.personal)["outcome"]
            == "failed"
        )
        assert not any(r.route == "rejected" for r in active.receipts[start:])


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_explicit_linked_writer_scheduler_keeps_parent_progress(
    transport: Transport,
) -> None:
    """A pre-restricted linked child is held while the actual root completes work."""
    with open_runtime(
        GateOptions(boundary="trusted-work-base", transport=transport)
    ) as active:
        root = active.session()
        assert active.turn(root, MARKER)["outcome"] == "succeeded"
        rules: list[JSONValue] = [{"action": "*", "resource": "*", "effect": "deny"}]
        child = active.session(
            extra={
                "parentID": root,
                "agent": "synthetic-writer",
                "permissions": rules,
            }
        )
        info = object_value(
            object_value(active.api(f"/api/session/{child}").data).get("data")
        )
        assert info["parentID"] == root
        assert info["agent"] == "synthetic-writer"
        assert info["permissions"] == rules
        assert object_value(info.get("location"))["directory"] == str(active.work)
        active.response_state.hold_child()
        try:
            assert (
                active.api(
                    f"/api/session/{child}/prompt",
                    {
                        "text": "SYNTHETIC_WORK_MEMORY_CHILD_HELD",
                    },
                ).status
                == 200
            )
            Deadline.after(5).wait(active.response_state.child_started)
            assert (
                active.turn(root, "Root progresses independently")["outcome"]
                == "succeeded"
            )
            assert not active.response_state.child_release.is_set()
        finally:
            active.response_state.child_release.set()
        active.wait(child)
        context = active.api(f"/api/session/{child}/context")
        assert any(
            m.get("type") == "idle" and m.get("outcome") == "succeeded"
            for m in provider_gate.messages(context)
        )
        denied = active.session(
            "rejected",
            extra={
                "parentID": root,
                "agent": "synthetic-writer",
                "permissions": rules,
            },
        )
        assert active.turn(denied, MARKER)["outcome"] == "failed"
        assert not any(r.route == "rejected" for r in active.receipts)


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_real_automatic_compaction_preserves_protected_route(
    transport: Transport,
) -> None:
    """Cross the actual prompt-size threshold without calling manual compact."""
    with open_runtime(
        GateOptions(
            boundary="trusted-work-base",
            transport=transport,
            maintenance="automatic",
        )
    ) as active:
        root = active.session()
        assert active.turn(root, MARKER)["outcome"] == "succeeded"
        start = len(active.receipts)
        assert (
            active.turn(root, "Synthetic threshold payload " + "x" * 80000)["outcome"]
            == "succeeded"
        )
        context = active.api(f"/api/session/{root}/context")
        assert any(
            m.get("type") == "compaction"
            and m.get("reason") == "auto"
            and m.get("status") == "completed"
            for m in provider_gate.messages(context)
        )
        assert any(
            r.model == "fixture-compaction" and MARKER in r.body
            for r in active.receipts[start:]
        )
        assert all(r.route == "approved" for r in active.receipts[start:])
        assert (
            active.turn(root, "Continue after automatic compaction")["outcome"]
            == "succeeded"
        )
        assert MARKER in active.receipts[-1].body


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
@pytest.mark.parametrize("compaction_model", ["primary", "distinct"])
def test_real_background_summary_does_not_block_root_and_swaps_at_threshold(
    transport: Transport,
    compaction_model: Literal["primary", "distinct"],
) -> None:
    """Use real wire usage to trigger held background precomputation and auto swap."""
    with open_runtime(
        GateOptions(
            boundary="trusted-work-base",
            transport=transport,
            maintenance="background",
            compaction_model=compaction_model,
        )
    ) as active:
        assert active.version == STOCK_RUNTIME_VERSION
        # The target's lead is capped by half the remaining room at cycle start.
        # Start below the ceiling, then advance to 75k rather than starting there.
        active.response_state.primary_input_tokens = 30000
        root = active.session()
        assert active.turn(root, MARKER)["outcome"] == "succeeded"
        initial_context = provider_gate.messages(
            active.api(f"/api/session/{root}/context")
        )
        assert any(
            m.get("type") == "assistant"
            and object_value(m.get("tokens")).get("input") == 30000
            for m in initial_context
        )
        active.response_state.primary_input_tokens = 75000
        active.response_state.hold_summary()
        try:
            assert (
                active.turn(root, "Advance the current cycle")["outcome"] == "succeeded"
            )
            Deadline.after(5).wait(active.response_state.summary_started)
            context = provider_gate.messages(active.api(f"/api/session/{root}/context"))
            assert any(
                m.get("type") == "assistant"
                and object_value(m.get("tokens")).get("input") == 75000
                for m in context
            )
            assert (
                active.turn(root, "Root progresses during background summary")[
                    "outcome"
                ]
                == "succeeded"
            )
            assert not active.response_state.summary_release.is_set()
        finally:
            active.response_state.summary_release.set()
        assert (
            active.turn(root, "Cross threshold " + "x" * 50000)["outcome"]
            == "succeeded"
        )
        context = provider_gate.messages(active.api(f"/api/session/{root}/context"))
        assert any(
            m.get("type") == "compaction"
            and m.get("reason") == "auto"
            and m.get("status") == "completed"
            for m in context
        )
        summaries = [r for r in active.receipts if "<template>" in r.body]
        assert len(summaries) == 1
        assert summaries[0].model == (
            "fixture" if compaction_model == "primary" else "fixture-compaction"
        )
        assert MARKER in summaries[0].body
        assert all(r.route == "approved" for r in active.receipts)
        assert MARKER in active.receipts[-1].body


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_text_http_profile_rejects_other_generation_modes(
    transport: Transport,
) -> None:
    """Typed chat models, HTTP settings and absent voice keys reject other modes."""
    with open_runtime(
        GateOptions(boundary="trusted-work-base", transport=transport)
    ) as active:
        assert active.turn(active.session(), MARKER)["outcome"] == "succeeded"
        entries = active.api("/api/config").data
        assert isinstance(entries, list)
        for entry in entries:
            if object_value(entry).get("type") != "document":
                continue
            providers = object_value(object_value(entry).get("info")).get("providers")
            for provider in object_value(providers).values():
                settings = object_value(object_value(provider).get("settings"))
                assert settings["transport"] == "http"
                assert object_value(settings.get("compaction"))["type"] == "summary"
        start = len(active.receipts)
        ref: dict[str, JSONValue] = {"providerID": "approved", "id": "fixture"}
        assert active.api(
            "/api/experimental/generate/image",
            {
                "model": ref,
                "prompt": MARKER,
            },
        ).status in (404, 422)
        assert active.api(
            "/api/experimental/generate/decisions",
            {
                "model": ref,
                "input": [{"type": "text", "text": MARKER}],
                "questions": [
                    {
                        "type": "predicate",
                        "name": "fixture",
                        "instructions": "Synthetic test",
                    }
                ],
            },
        ).status in (404, 422)
        voice = object_value(
            object_value(active.api("/api/experimental/voice/models").data).get("data")
        )
        engines = voice.get("models")
        assert isinstance(engines, list) and engines
        for item in engines:
            engine = object_value(item)
            assert engine["available"] is False
            protocols = engine.get("transports")
            assert isinstance(protocols, list)
            protocol = "websocket" if "websocket" in protocols else "webrtc"
            assert (
                active.api(
                    "/api/experimental/voice/session",
                    {
                        "model": engine["model"],
                        "session": {"instructions": MARKER},
                        "transport": {
                            "type": protocol,
                            **({"sdp": "synthetic"} if protocol == "webrtc" else {}),
                        },
                    },
                ).status
                == 503
            )
        assert not active.receipts[start:]


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_public_summary_role_requests_obey_base_route_policy(
    transport: Transport,
) -> None:
    """The reserved role has no automatic caller, but the actual API can run it."""
    with open_runtime(
        GateOptions(boundary="trusted-work-base", transport=transport)
    ) as active:
        summary = active.session(extra={"agent": "summary", "model": None})
        assert active.turn(summary, MARKER)["outcome"] == "succeeded"
        agent = active.api("/api/agent/summary")
        assert agent.status == 200
        assert object_value(object_value(agent.data).get("data"))["hidden"] is True
        assert any(
            r.model == "fixture-summary" and MARKER in r.body for r in active.receipts
        )
        assert all(r.route == "approved" for r in active.receipts)
    with open_runtime(
        GateOptions(
            boundary="trusted-work-base",
            transport=transport,
            auxiliary_provider="rejected",
        )
    ) as denied:
        summary = denied.session(extra={"agent": "summary", "model": None})
        assert denied.turn(summary, MARKER)["outcome"] == "succeeded"
        assert any(MARKER in r.body for r in denied.receipts)
        assert all(r.route == "approved" for r in denied.receipts)


def test_outer_work_policy_beats_narrower_allow(runtime: ProviderRuntime) -> None:
    """Observe runtime denial despite nested allow; return None, errors propagate."""
    runtime.write_config(
        runtime.narrow,
        {
            "policies": [
                {"action": "provider.use", "resource": "rejected", "effect": "allow"}
            ]
        },
    )
    session = runtime.session("rejected", runtime.narrow, {"metadata": {"work": True}})
    assert (
        runtime.turn(session, "SYNTHETIC_WORK_MEMORY_DENIED", runtime.narrow)["outcome"]
        == "failed"
    )
    assert not any(r.route == "rejected" for r in runtime.receipts)


def test_gate_reproduces_installed_route_leaks() -> None:
    """Run public gate; return None, assertions/runtime failures propagate."""
    result = run_gate(GateOptions(binary=str(LEGACY_BINARY)))
    assert result["verdict"] == "blocked"
    assert result["memoryEnabled"] is False
    blocked = {
        "transient-work-location",
        "approved-id-endpoint-account-remap",
        "approved-id-credential-remap",
        "move-to-unprotected-location",
    }
    assert set(result["blockers"]) == blocked
    verified = {
        "primary-approved",
        "title-approved",
        "provider-denial-and-narrow-allow",
        "model-switch-and-session-generation",
        "session-generation-approved",
        "api-linked-child",
        "manual-compaction-approved",
        "manual-compaction-denied",
        "title-denied",
        "http-retry",
        "policy-plugin-disable",
        "personal-unmarked-control",
    }
    assert len(result["checks"]) == 16
    assert {check["name"] for check in result["checks"]} == blocked | verified
    assert len(result["evidence"]) == 16
    assert {item["name"] for item in result["evidence"]} == blocked | verified
    for name in blocked:
        item = next(item for item in result["evidence"] if item["name"] == name)
        assert any(
            r["protectedPayload"]
            and (
                r["route"] == "rejected" or r["account"] == "synthetic-rejected-account"
            )
            for r in item["receipts"]
        ), name
    for check in result["checks"]:
        assert check["status"] == (
            "blocked" if check["name"] in blocked else "verified"
        )
    assert len(result["exclusions"]) == 6
    assert any("summary" in item for item in result["exclusions"])
    assert any("worker" in item for item in result["exclusions"])
