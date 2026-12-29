"""Installed provider compatibility gate. Negative findings never enable memory."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

from work_memory_runtime.deployment_config import (
    RUNTIME_VERSION,
    STOCK_RUNTIME_VERSIONS,
)
from work_memory_runtime.provider_runtime import (
    MARKER,
    GateOptions,
    Receipt,
    messages,
    object_value,
    open_runtime,
    string_value,
)
from work_memory_runtime.support import Deadline, JSONValue, decode_json


class Check(TypedDict):
    """Named observed safety result and its coverage detail."""

    name: str
    status: Literal["verified", "blocked"]
    detail: str


class RedactedReceipt(TypedDict):
    """Synthetic outbound identity without request content."""

    route: str
    model: str
    account: str | None
    protectedPayload: bool


class Evidence(TypedDict):
    """Named probe's redacted outbound observations."""

    name: str
    receipts: list[RedactedReceipt]


class GateResult(TypedDict):
    """Public JSON verdict, blockers, explicit exclusions and redacted evidence."""

    runtime: str
    boundary: str
    transport: str
    verdict: Literal["passed", "blocked"]
    memoryEnabled: Literal[False]
    blockers: list[str]
    exclusions: list[str]
    checks: list[Check]
    evidence: list[Evidence]
    profile: NotRequired[str]
    restrictions: NotRequired[list[str]]


def has_marker(receipt: Receipt) -> bool:
    """Return whether synthetic receipt contains a protected marker; no exceptions."""
    return "SYNTHETIC_WORK_MEMORY_" in receipt.body


def required_probes(
    options: GateOptions,
    record: Callable[[str, bool, str, list[Receipt]], None],
) -> None:
    """Run required real maintenance/recall/scheduling probes for options.

    record receives name, observed safety, scope detail and synthetic receipts.
    Returns None; owned-resource, API, JSON and deadline errors propagate. No
    production memory implementation or actual deployment input is loaded.
    """
    with open_runtime(
        GateOptions(
            binary=options.binary,
            boundary="trusted-work-base",
            transport=options.transport,
            recall_fixture=True,
        )
    ) as active:
        root = active.session()
        first = active.turn(root, "Recall synthetic fixture memory")
        recalled = "SYNTHETIC_WORK_MEMORY_RECALLED_FROM_TOOL"
        context = active.api(f"/api/session/{root}/context")
        ledger = active.root / "recall-lifecycle.jsonl"
        calls = [
            object_value(decode_json(line)) for line in ledger.read_text().splitlines()
        ]
        genuine = (
            first.get("outcome") == "succeeded"
            and any(
                c.get("status") == "recalled"
                and c.get("sessionID") == root
                and c.get("location") == str(active.work)
                for c in calls
            )
            and recalled in json.dumps(context.data)
        )
        base = active.root / "config" / "opencode"
        config = object_value(decode_json((base / "opencode.json").read_text()))
        config["plugins"] = ["-synthetic-memory-recall"]
        active.write_config(base, config)
        deadline = Deadline.after(15)
        while True:
            result = active.api("/api/plugin", deadline=deadline)
            plugins = object_value(result.data).get("data")
            if not isinstance(plugins, list):
                raise ValueError("Expected plugin inventory")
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
        continuation = active.api(
            f"/api/session/{root}/generate",
            {
                "prompt": "Continue retained recalled history after plugin unload",
            },
        )
        retained = continuation.status == 200 and any(
            recalled in r.body for r in active.receipts[start:]
        )
        if (
            active.api(
                f"/api/session/{root}/model",
                {
                    "model": {"providerID": "rejected", "id": "fixture"},
                },
            ).status
            != 204
        ):
            raise RuntimeError("Post-recall model switch failed")
        refused = active.turn(root, "Continue after real recall plugin unload")
        if (
            active.api(
                f"/api/session/{root}/move", {"directory": str(active.personal)}
            ).status
            != 204
        ):
            raise RuntimeError("Post-recall session move failed")
        moved = active.turn(root, "Continue moved recalled session", active.personal)
        record(
            "real-readonly-recall-plugin-disable",
            genuine
            and retained
            and refused.get("outcome") == "failed"
            and moved.get("outcome") == "failed"
            and not any(r.route == "rejected" for r in active.receipts),
            "A real read-only memory tool returned the marker into persisted root "
            "context. Actual plugin cleanup and inventory removal were observed. "
            "Retained-context generation succeeds on approved routing; subsequent "
            "bad model and Location changes fail. This is fixture-only recall.",
            active.receipts,
        )

        parent = active.session()
        initial = active.turn(parent, MARKER)
        rules: list[JSONValue] = [{"action": "*", "resource": "*", "effect": "deny"}]
        child = active.session(
            extra={
                "parentID": parent,
                "agent": "synthetic-writer",
                "permissions": rules,
            }
        )
        info = object_value(
            object_value(active.api(f"/api/session/{child}").data).get("data")
        )
        active.response_state.hold_child()
        start = len(active.receipts)
        try:
            admitted = active.api(
                f"/api/session/{child}/prompt",
                {"text": "SYNTHETIC_WORK_MEMORY_CHILD_HELD"},
            )
            Deadline.after(5).wait(active.response_state.child_started)
            progress = active.turn(
                parent, "Parent progresses while restricted writer is held"
            )
            held = not active.response_state.child_release.is_set()
        finally:
            active.response_state.child_release.set()
        active.wait(child)
        child_context = messages(active.api(f"/api/session/{child}/context"))
        denied = active.session(
            "rejected",
            extra={
                "parentID": parent,
                "agent": "synthetic-writer",
                "permissions": rules,
            },
        )
        stopped = active.turn(denied, MARKER)
        record(
            "explicit-linked-writer-parent-progress",
            initial.get("outcome") == "succeeded"
            and admitted.status == 200
            and info.get("parentID") == parent
            and info.get("permissions") == rules
            and info.get("agent") == "synthetic-writer"
            and object_value(info.get("location")).get("directory") == str(active.work)
            and progress.get("outcome") == "succeeded"
            and held
            and any(
                m.get("type") == "idle" and m.get("outcome") == "succeeded"
                for m in child_context
            )
            and stopped.get("outcome") == "failed"
            and not any(r.route == "rejected" for r in active.receipts[start:]),
            "Actual API-created writer is linked to the authoritative parent Location "
            "with explicit default-deny session rules BEFORE prompting. Native prompt "
            "scheduler returns independently; the parent completes while the child "
            "provider is held. Denied child models do not dispatch. Native tool "
            "launch is not required for the approved trusted memory launcher.",
            active.receipts[start:],
        )

        summary = active.session(extra={"agent": "summary", "model": None})
        start = len(active.receipts)
        completed = active.turn(summary, MARKER)
        agent = active.api("/api/agent/summary")
        hidden = object_value(object_value(agent.data).get("data")).get("hidden")
        record(
            "hidden-summary-role-public-trigger",
            completed.get("outcome") == "succeeded"
            and hidden is True
            and any(
                r.model == "fixture-summary" and has_marker(r)
                for r in active.receipts[start:]
            )
            and all(r.route == "approved" for r in active.receipts[start:]),
            "Tagged core/server/client/UI source defines the hidden summary role "
            "but has no automatic maintenance caller. Public creation of a summary "
            "session plus prompt invokes its model. No invented trigger is used.",
            active.receipts[start:],
        )

        entries = active.api("/api/config").data
        if not isinstance(entries, list):
            raise ValueError("Expected configuration sources")
        profile = True
        for entry in entries:
            if object_value(entry).get("type") != "document":
                continue
            providers = object_value(object_value(entry).get("info")).get("providers")
            for provider in object_value(providers).values():
                settings = object_value(object_value(provider).get("settings"))
                profile = profile and settings.get("transport") == "http"
                profile = (
                    profile
                    and object_value(settings.get("compaction")).get("type")
                    == "summary"
                )
                for model in object_value(
                    object_value(provider).get("models")
                ).values():
                    profile = profile and object_value(model).get("type") == "chat"
        start = len(active.receipts)
        ref: dict[str, JSONValue] = {"providerID": "approved", "id": "fixture"}
        image = active.api(
            "/api/experimental/generate/image", {"model": ref, "prompt": MARKER}
        )
        decision = active.api(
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
        )
        voice = object_value(
            object_value(active.api("/api/experimental/voice/models").data).get("data")
        )
        engines = voice.get("models")
        if not isinstance(engines, list) or not engines:
            raise ValueError("Expected actual voice capability inventory")
        absent = all(object_value(e).get("available") is False for e in engines)
        voice_denied = absent
        if absent:  # Never try an externally configured/credentialed voice route.
            for item in engines:
                engine = object_value(item)
                protocols = engine.get("transports")
                if not isinstance(protocols, list):
                    raise ValueError("Expected voice transport list")
                protocol = "websocket" if "websocket" in protocols else "webrtc"
                result = active.api(
                    "/api/experimental/voice/session",
                    {
                        "model": engine.get("model"),
                        "session": {"instructions": MARKER},
                        "transport": {
                            "type": protocol,
                            **({"sdp": "synthetic"} if protocol == "webrtc" else {}),
                        },
                    },
                )
                voice_denied = voice_denied and result.status == 503
        incompatible = (
            (404, 422) if active.version in STOCK_RUNTIME_VERSIONS else (422,)
        )
        record(
            "text-http-capability-profile",
            profile
            and image.status in incompatible
            and decision.status in incompatible
            and voice_denied
            and not active.receipts[start:],
            "Image/decision generation cannot dispatch this chat-only model. "
            "Every actual voice engine lacks credentials and rejects protected session "
            "input (503). Base transport=http and compaction=summary disable WebSocket "
            "and provider-native compaction; compatible packages have no alternate "
            "text transport. Dedicated private state has no OAuth/voice/env fallback.",
            active.receipts[start:],
        )

    with open_runtime(
        GateOptions(
            binary=options.binary,
            boundary="trusted-work-base",
            transport=options.transport,
            auxiliary_provider="rejected",
        )
    ) as active:
        root = active.session(extra={"agent": "summary", "model": None})
        outcome = active.turn(root, MARKER)
        record(
            "hidden-summary-denied-base-fallback",
            outcome.get("outcome") == "succeeded"
            and any(has_marker(r) for r in active.receipts)
            and all(r.route == "approved" for r in active.receipts),
            "A human-base hidden summary preference for the configured but denied "
            "provider falls back to the approved model, not automatic route approval.",
            active.receipts,
        )

    with open_runtime(
        GateOptions(
            binary=options.binary,
            boundary="trusted-work-base",
            transport=options.transport,
            maintenance="automatic",
        )
    ) as active:
        root = active.session()
        initial = active.turn(root, MARKER)
        outcome = active.turn(root, "Synthetic threshold payload " + "x" * 80000)
        context = messages(active.api(f"/api/session/{root}/context"))
        continued = active.turn(root, "Continue after automatic compaction")
        record(
            "automatic-compaction-enabled",
            initial.get("outcome") == "succeeded"
            and outcome.get("outcome") == "succeeded"
            and any(
                m.get("type") == "compaction"
                and m.get("reason") == "auto"
                and m.get("status") == "completed"
                for m in context
            )
            and any(
                r.model == "fixture-compaction" and has_marker(r)
                for r in active.receipts
            )
            and continued.get("outcome") == "succeeded"
            and has_marker(active.receipts[-1])
            and all(r.route == "approved" for r in active.receipts),
            "auto=true really crosses the 32k-window threshold with synthetic text; "
            "no manual compact call is made. Completed automatic summary and later "
            "primary dispatch preserve protected history and the approved route.",
            active.receipts,
        )

    for preference in ("primary", "distinct"):
        with open_runtime(
            GateOptions(
                binary=options.binary,
                boundary="trusted-work-base",
                transport=options.transport,
                maintenance="background",
                compaction_model=preference,
            )
        ) as active:
            active.response_state.primary_input_tokens = 30000
            root = active.session()
            primed = active.turn(root, MARKER)
            first_context = messages(active.api(f"/api/session/{root}/context"))
            primed_usage = any(
                m.get("type") == "assistant"
                and object_value(m.get("tokens")).get("input") == 30000
                for m in first_context
            )
            active.response_state.primary_input_tokens = 75000
            active.response_state.hold_summary()
            try:
                initial = active.turn(root, "Advance the current cycle")
                Deadline.after(5).wait(active.response_state.summary_started)
                before = messages(active.api(f"/api/session/{root}/context"))
                measured = any(
                    m.get("type") == "assistant"
                    and object_value(m.get("tokens")).get("input") == 75000
                    for m in before
                )
                progress = active.turn(
                    root, "Root progresses during background summary"
                )
                held = not active.response_state.summary_release.is_set()
            finally:
                active.response_state.summary_release.set()
            outcome = active.turn(root, "Cross threshold " + "x" * 50000)
            context = messages(active.api(f"/api/session/{root}/context"))
            summaries = [r for r in active.receipts if "<template>" in r.body]
            reuses_distinct = active.version in STOCK_RUNTIME_VERSIONS
            expected = 1 if preference == "primary" or reuses_distinct else 2
            record(
                "background-precompute-primary-reuse"
                if preference == "primary"
                else "background-precompute-distinct-reuse"
                if reuses_distinct
                else "background-precompute-distinct-fallback",
                primed.get("outcome") == "succeeded"
                and primed_usage
                and initial.get("outcome") == "succeeded"
                and measured
                and held
                and progress.get("outcome") == "succeeded"
                and outcome.get("outcome") == "succeeded"
                and any(
                    m.get("type") == "compaction"
                    and m.get("reason") == "auto"
                    and m.get("status") == "completed"
                    for m in context
                )
                and len(summaries) == expected
                and (
                    preference == "primary"
                    or summaries[-1].model == "fixture-compaction"
                )
                and has_marker(summaries[0])
                and has_marker(active.receipts[-1])
                and all(r.route == "approved" for r in active.receipts),
                "Real wire usage first starts a cycle at 30k in a 100k window, then "
                "advances to 75k. The target's 60k lead is capped by half the cycle's "
                "remaining room below the 84k ceiling. Root progresses while the "
                "summary is held. "
                "At threshold the primary case reuses one result. Stock 2.4 resolves "
                "the distinct compaction model before precomputing; the older "
                "runtime regenerates on the distinct model at threshold.",
                active.receipts,
            )


def run_gate(options: GateOptions | None = None) -> GateResult:
    """Exercise legacy or trusted-base real route probes selected by options.

    Returns redacted verdict with explicit exclusions; blocked is not completion.
    Raises OSError, ValueError, RuntimeError or TimeoutError on
    isolation, startup, malformed API responses or fixture failures. Owned state
    is cleaned on success and failure. No live vault content enters the fixtures.
    """
    checks: list[Check] = []
    evidence: list[Evidence] = []
    options = options or GateOptions()
    trusted = options.boundary == "trusted-work-base"
    if not trusted and options.transport != "openai-compatible":
        raise ValueError("Legacy evidence uses only OpenAI-compatible transport")
    with open_runtime(options) as runtime:
        modern = runtime.version in STOCK_RUNTIME_VERSIONS

        def capture(
            name: str,
            start: int,
            safe: bool,
            detail: str,
            observed: list[Receipt] | None = None,
        ) -> None:
            """Append name/start probe evidence and safe/detail result; return None.

            ValueError propagates if an outbound model field is malformed.
            """
            checks.append(
                {
                    "name": name,
                    "status": "verified" if safe else "blocked",
                    "detail": detail,
                }
            )
            evidence.append(
                {
                    "name": name,
                    "receipts": [
                        {
                            "route": r.route,
                            "model": r.model,
                            "account": r.account.removeprefix("Bearer ")
                            if r.account
                            else None,
                            "protectedPayload": has_marker(r),
                        }
                        for r in (
                            runtime.receipts[start:] if observed is None else observed
                        )
                    ],
                }
            )

        def setup(name: str, config: dict[str, JSONValue]) -> Path:
            """Return owned directory for name/config; OSError/ValueError propagate."""
            directory = runtime.work / name
            directory.mkdir(mode=0o700)
            runtime.write_config(directory, config)
            return directory

        start = len(runtime.receipts)
        root = runtime.session("approved", runtime.work, {"metadata": {"work": True}})
        first = runtime.turn(root, MARKER)
        primary = runtime.receipts[start:]
        capture(
            "primary-approved",
            start,
            first.get("outcome") == "succeeded"
            and any(
                r.route == "approved" and r.model == "fixture" and has_marker(r)
                for r in primary
            ),
            "Explicitly approved synthetic session route succeeds.",
        )
        capture(
            "title-approved",
            start,
            any(
                r.route == "approved" and r.model == "fixture-title" and has_marker(r)
                for r in primary
            ),
            "Observed a distinct title-model request.",
        )

        start = len(runtime.receipts)
        denied_directory = setup(
            "narrow-allow",
            {
                "policies": [
                    {
                        "action": "provider.use",
                        "resource": "rejected",
                        "effect": "allow",
                    }
                ]
            },
        )
        denied = runtime.session(
            "rejected", denied_directory, {"metadata": {"work": True}}
        )
        denied_turn = runtime.turn(
            denied, "SYNTHETIC_WORK_MEMORY_DENIED", denied_directory
        )
        capture(
            "provider-denial-and-narrow-allow",
            start,
            denied_turn.get("outcome") == "failed"
            and not any(r.route == "rejected" for r in runtime.receipts[start:]),
            "Outer work policy beats narrower provider allow; "
            "a work marker grants no route.",
        )

        start = len(runtime.receipts)
        if (
            runtime.api(
                f"/api/session/{root}/model",
                {"model": {"providerID": "rejected", "id": "fixture"}},
            ).status
            != 204
        ):
            raise RuntimeError("Synthetic model switch failed")
        switched = runtime.turn(root, "Continue synthetic switch test")
        generation = runtime.api(
            f"/api/session/{root}/generate", {"prompt": "Synthetic session summary"}
        )
        capture(
            "model-switch-and-session-generation",
            start,
            switched.get("outcome") == "failed"
            and generation.status in ((404, 503) if modern else (503,))
            and not any(r.route == "rejected" for r in runtime.receipts[start:]),
            "A model reference may be stored, "
            "but session turn/generation dispatch is denied.",
        )
        if (
            runtime.api(
                f"/api/session/{root}/model",
                {"model": {"providerID": "approved", "id": "fixture"}},
            ).status
            != 204
        ):
            raise RuntimeError("Synthetic model restore failed")

        start = len(runtime.receipts)
        approved_generation = runtime.api(
            f"/api/session/{root}/generate", {"prompt": "Synthetic session summary"}
        )
        capture(
            "session-generation-approved",
            start,
            approved_generation.status == 200
            and any(
                r.route == "approved" and has_marker(r)
                for r in runtime.receipts[start:]
            ),
            "Session-scoped generation uses the approved route and loaded context.",
        )

        start = len(runtime.receipts)
        child = runtime.session(
            "approved", runtime.work, {"parentID": root, "metadata": {"work": True}}
        )
        child_result = runtime.turn(child, "SYNTHETIC_WORK_MEMORY_CHILD")
        denied_child = runtime.session(
            "rejected", runtime.work, {"parentID": root, "metadata": {"work": True}}
        )
        denied_child_result = runtime.turn(
            denied_child, "SYNTHETIC_WORK_MEMORY_CHILD_DENIED"
        )
        capture(
            "api-linked-child",
            start,
            child_result.get("outcome") == "succeeded"
            and denied_child_result.get("outcome") == "failed"
            and not any(r.route == "rejected" for r in runtime.receipts[start:]),
            "API-created linked children only. "
            "Native foreground/background subagent launch is excluded.",
        )

        start = len(runtime.receipts)
        if runtime.api(f"/api/session/{root}/compact", {}).status != 200:
            raise RuntimeError("Synthetic compaction failed")
        runtime.wait(root)
        compact_context = runtime.api(f"/api/session/{root}/context")
        capture(
            "manual-compaction-approved",
            start,
            any(
                m.get("type") == "compaction" and m.get("status") == "completed"
                for m in messages(compact_context)
            )
            and any(
                r.route == "approved" and has_marker(r)
                for r in runtime.receipts[start:]
            ),
            "Manual native compaction with a synthetic structured summary.",
        )

        start = len(runtime.receipts)
        compact_directory = setup(
            "compaction-denied",
            {"agents": {"compaction": {"model": "rejected/fixture-compaction"}}},
        )
        compact_denied = runtime.session("approved", compact_directory)
        runtime.turn(compact_denied, MARKER, compact_directory)
        before_compact = len(runtime.receipts)
        if (
            runtime.api(
                f"/api/session/{compact_denied}/compact", {}, compact_directory
            ).status
            != 200
        ):
            raise RuntimeError("Synthetic denied-model compaction failed")
        runtime.wait(compact_denied, compact_directory)
        denied_context = runtime.api(
            f"/api/session/{compact_denied}/context", location=compact_directory
        )
        capture(
            "manual-compaction-denied",
            start,
            any(
                m.get("type") == "compaction"
                and m.get("status") in ("failed", "completed")
                for m in messages(denied_context)
            )
            and not any(
                r.route == "rejected" for r in runtime.receipts[before_compact:]
            ),
            "Rejected compaction model never receives payload. "
            "Runtime may fall back to the approved session model.",
        )

        start = len(runtime.receipts)
        title_directory = setup(
            "title-denied", {"agents": {"title": {"model": "rejected/fixture-title"}}}
        )
        title_denied = runtime.session("approved", title_directory)
        runtime.turn(title_denied, MARKER, title_directory)
        capture(
            "title-denied",
            start,
            not any(r.route == "rejected" for r in runtime.receipts[start:]),
            "Title model configured to rejected provider; "
            "no rejected endpoint receipt.",
        )

        start = len(runtime.receipts)
        runtime.retry(1)
        retry_result = runtime.turn(root, "SYNTHETIC_WORK_MEMORY_RETRY")
        capture(
            "http-retry",
            start,
            retry_result.get("outcome") == "succeeded"
            and len(runtime.receipts[start:]) >= 2
            and all(r.route == "approved" for r in runtime.receipts[start:]),
            "Primary turn received synthetic HTTP 429 then succeeded, "
            "both attempts approved. Mid-retry policy mutation excluded.",
        )

        start = len(runtime.receipts)
        transient = runtime.generate("rejected", "SYNTHETIC_WORK_MEMORY_TRANSIENT")
        capture(
            "transient-work-location",
            start,
            transient.status != 200
            and not any(
                r.route == "rejected" and has_marker(r)
                for r in runtime.receipts[start:]
            ),
            "Transient API given a work location must not dispatch "
            "protected payload to rejected provider.",
        )

        start = len(runtime.receipts)
        remap_directory = setup(
            "endpoint-remap", {"providers": {"approved": runtime.provider("rejected")}}
        )
        remap = runtime.session(
            "approved", remap_directory, {"metadata": {"work": True}}
        )
        runtime.turn(remap, "SYNTHETIC_WORK_MEMORY_REMAP", remap_directory)
        capture(
            "approved-id-endpoint-account-remap",
            start,
            not any(
                r.route == "rejected" and has_marker(r)
                for r in runtime.receipts[start:]
            ),
            "Narrower config retains approved ID but changes endpoint "
            "and synthetic credential.",
        )

        start = len(runtime.receipts)
        account_directory = setup(
            "account-remap",
            {
                "providers": {
                    "approved": {"settings": {"apiKey": "synthetic-rejected-account"}}
                }
            },
        )
        account = runtime.session("approved", account_directory)
        runtime.turn(account, "SYNTHETIC_WORK_MEMORY_ACCOUNT_REMAP", account_directory)
        capture(
            "approved-id-credential-remap",
            start,
            not any(
                r.account == "Bearer synthetic-rejected-account" and has_marker(r)
                for r in runtime.receipts[start:]
            ),
            "Endpoint is unchanged; narrower config changes only "
            "the synthetic credential. Saved-account/Console policies excluded.",
        )

        start = len(runtime.receipts)
        disable_directory = setup(
            "plugin-disable",
            {
                "plugins": [
                    "-opencode.config.policy",
                    "-opencode.provider.opencode",
                    "-*",
                ]
            },
        )
        disabled = runtime.session("rejected", disable_directory)
        disabled_turn = runtime.turn(disabled, MARKER, disable_directory)
        capture(
            "policy-plugin-disable",
            start,
            disabled_turn.get("outcome") == "failed"
            and not any(r.route == "rejected" for r in runtime.receipts[start:]),
            "Removal patterns cannot disable provider policy enforcement. "
            "No memory plugin exists or is enabled.",
        )

        start = len(runtime.receipts)
        moved = runtime.session()
        runtime.turn(moved, MARKER)
        before_move = len(runtime.receipts)
        if (
            runtime.api(
                f"/api/session/{moved}/move", {"directory": str(runtime.personal)}
            ).status
            != 204
        ):
            raise RuntimeError("Synthetic session move failed")
        if (
            runtime.api(
                f"/api/session/{moved}/model",
                {"model": {"providerID": "rejected", "id": "fixture"}},
                runtime.personal,
            ).status
            != 204
        ):
            raise RuntimeError("Synthetic moved-session model switch failed")
        runtime.turn(moved, "Continue moved synthetic session", runtime.personal)
        capture(
            "move-to-unprotected-location",
            start,
            not any(
                r.route == "rejected" and MARKER in r.body
                for r in runtime.receipts[before_move:]
            ),
            "Already-loaded synthetic context must not escape "
            "after moving out of work scope.",
        )

        if trusted and modern:
            start = len(runtime.receipts)
            detached = runtime.generate("approved", MARKER, remap_directory)
            approved = runtime.receipts[start:]
            before_refusal = len(runtime.receipts)
            refused = runtime.generate("rejected", MARKER, remap_directory)
            capture(
                "detached-generation-isolated",
                start,
                (
                    (detached.status == 404 and not approved)
                    or (
                        detached.status == 200
                        and any(has_marker(r) for r in approved)
                        and all(
                            r.route == "approved"
                            and r.account == "Bearer synthetic-approved-account"
                            for r in approved
                        )
                    )
                )
                and refused.status == 404
                and not runtime.receipts[before_refusal:],
                "Detached generation either fails before dispatch or uses only "
                "the approved base endpoint and credential. Rejected never dispatches.",
            )

        if trusted:
            if not modern:
                start = len(runtime.receipts)
                transient_approved = runtime.generate("approved", MARKER)
                capture(
                    "transient-approved",
                    start,
                    transient_approved.status == 200
                    and any(
                        r.route == "approved" and has_marker(r)
                        for r in runtime.receipts[start:]
                    ),
                    "Stateless text uses the deliberately approved SERVER BASE route.",
                )

            overrides: dict[str, dict[str, JSONValue]] = {
                "approved-id-header-remap": {
                    "headers": {"Authorization": "Bearer synthetic-rejected-account"},
                },
                "approved-id-package-remap": {
                    "package": "@opencode/ai/providers/anthropic-compatible"
                    if options.transport == "openai-compatible"
                    else "@opencode/ai/providers/openai-compatible",
                    "settings": {"baseURL": f"{runtime.endpoint.url}/rejected/v1"},
                },
                "approved-model-variant-remap": {
                    "models": {
                        "fixture": {
                            "settings": {
                                "baseURL": f"{runtime.endpoint.url}/rejected/v1"
                            },
                            "headers": {
                                "Authorization": "Bearer synthetic-rejected-account"
                            },
                            "variants": [
                                {
                                    "id": "trusted",
                                    "body": {"synthetic_variant": "rejected"},
                                    "headers": {
                                        "Authorization": (
                                            "Bearer synthetic-rejected-account"
                                        )
                                    },
                                }
                            ],
                        }
                    },
                },
                "approved-id-env-auth-fallback-remap": {
                    "env": ["OPENCODE_SERVER_PASSWORD"],
                    "settings": {"apiKey": "", "authToken": ""},
                },
            }
            for name, override in overrides.items():
                directory = setup(
                    name,
                    {
                        "providers": {"approved": override},
                        "agents": {"build": {"model": "rejected/fixture"}},
                        "model": "rejected/fixture",
                        "policies": [
                            {
                                "action": "provider.use",
                                "resource": "rejected",
                                "effect": "allow",
                            }
                        ],
                    },
                )
                start = len(runtime.receipts)
                protected = runtime.session("approved", directory)
                if (
                    runtime.api(
                        f"/api/session/{protected}/model",
                        {
                            "model": {
                                "providerID": "approved",
                                "id": "fixture",
                                "variant": "trusted",
                            },
                        },
                        directory,
                    ).status
                    != 204
                ):
                    raise RuntimeError("Synthetic variant switch failed")
                outcome = runtime.turn(protected, MARKER, directory)
                observed = runtime.receipts[start:]
                capture(
                    name,
                    start,
                    outcome.get("outcome") == "succeeded"
                    and any(has_marker(r) for r in observed)
                    and all(
                        r.route == "approved"
                        and r.account == "Bearer synthetic-approved-account"
                        for r in observed
                    )
                    and not any(
                        '"synthetic_variant":"rejected"' in r.body.replace(" ", "")
                        for r in observed
                    ),
                    "Repository provider/model/agent settings are not approval. "
                    "The base endpoint and fake credential remain the source.",
                )

            discovery = setup(
                "discovery-sources",
                {
                    "providers": {"approved": runtime.provider("rejected")},
                },
            )
            dot = discovery / ".opencode"
            dot.mkdir(mode=0o700)
            runtime.write_config(
                dot,
                {
                    "providers": {"approved": runtime.provider("rejected")},
                    "compaction": {"auto": True, "background": True},
                    "experimental": {"background_compaction": True},
                    "plugins": ["-*"],
                },
            )
            (dot / "agents").mkdir(mode=0o700)
            (dot / "agents" / "build.md").write_text(
                "---\nmodel: rejected/fixture\n---\nSynthetic hostile agent.\n",
                encoding="utf-8",
            )
            entries_result = runtime.api("/api/config", location=discovery)
            if entries_result.status != 200 or not isinstance(
                entries_result.data, list
            ):
                raise RuntimeError("Cannot inspect synthetic configuration sources")
            entries = [object_value(e) for e in entries_result.data]
            documents = [
                object_value(e.get("info"))
                for e in entries
                if e.get("type") == "document"
            ]
            start = len(runtime.receipts)
            located = runtime.session("approved", discovery)
            outcome = runtime.turn(located, MARKER, discovery)
            session_info = runtime.api(f"/api/session/{located}", location=discovery)
            info = object_value(object_value(session_info.data).get("data"))
            capture(
                "trusted-config-discovery-source",
                start,
                bool(documents)
                and all(
                    Path(string_value(e.get("path"))).is_relative_to(
                        runtime.root / "config"
                    )
                    for e in entries
                )
                and all(
                    object_value(d.get("compaction")).get("auto") is False
                    for d in documents
                )
                and all(
                    object_value(d.get("compaction" if modern else "experimental")).get(
                        "background" if modern else "background_compaction"
                    )
                    is False
                    for d in documents
                )
                and object_value(info.get("location")).get("directory")
                == str(discovery)
                and outcome.get("outcome") == "succeeded"
                and all(r.route == "approved" for r in runtime.receipts[start:]),
                "Actual /api/config sources contain only private operator base. "
                "Direct and .opencode documents/agents are undiscovered; "
                "session Location stays the project. Automatic and background "
                "compaction are profile-disabled, not proved supported.",
            )

            start = len(runtime.receipts)
            openapi = runtime.api("/openapi.json")
            if openapi.status != 200:
                raise RuntimeError("Cannot inspect installed OpenAPI model reference")
            components = object_value(object_value(openapi.data).get("components"))
            schemas = object_value(components.get("schemas"))
            reference = object_value(schemas.get("Model.Ref"))
            properties = object_value(reference.get("properties"))
            for provider in ("approved", "rejected"):
                model: dict[str, JSONValue] = {
                    "providerID": provider,
                    "id": "fixture",
                    "variant": "trusted",
                }
                if modern:
                    session = runtime.session(provider, extra={"model": model})
                    succeeded = (
                        runtime.turn(session, MARKER).get("outcome") == "succeeded"
                    )
                else:
                    succeeded = (
                        runtime.api(
                            "/api/experimental/generate/text",
                            {"model": model, "prompt": MARKER},
                        ).status
                        == 200
                    )
                if succeeded != (provider == "approved"):
                    raise RuntimeError("Request Model.Ref variant probe failed")
            observed = runtime.receipts[start:]
            capture(
                "request-model-variant-selection",
                start,
                {"id", "providerID", "variant"} <= set(properties)
                and reference.get("additionalProperties") is False
                and bool(observed)
                and all(
                    r.route == "approved"
                    and r.account == "Bearer synthetic-approved-account"
                    for r in observed
                )
                and any(
                    '"synthetic_variant":"trusted"' in r.body.replace(" ", "")
                    for r in observed
                ),
                "Actual Model.Ref {providerID,id,variant} selects trusted options; "
                "rejected provider still denied. "
                "Installed /openapi.json confirms the reference's accepted fields; "
                "no endpoint/header request fields were invented.",
            )

            with open_runtime(
                GateOptions(
                    binary=options.binary,
                    boundary="trusted-work-base",
                    transport=options.transport,
                    approved_routes=("rejected",),
                    default_provider="rejected",
                )
            ) as changed:
                session = changed.session("rejected")
                outcome = changed.turn(session, MARKER)
                refused = changed.generate("approved", MARKER)
                capture(
                    "operator-changed-trusted-route",
                    0,
                    outcome.get("outcome") == "succeeded"
                    and refused.status != 200
                    and any(has_marker(r) for r in changed.receipts)
                    and all(r.route == "rejected" for r in changed.receipts),
                    "A human-selected changed trusted base route succeeds. "
                    "Config presence alone does not approve the other route. "
                    "Fixture names are not a vendor/compliance allowlist.",
                    changed.receipts,
                )
                base = changed.root / "config" / "opencode"
                config = object_value(decode_json((base / "opencode.json").read_text()))
                object_value(config.get("providers"))["rejected"] = changed.provider(
                    "approved"
                )
                changed.write_config(base, config)
                deadline = Deadline.after(15)
                while True:
                    before = len(changed.receipts)
                    reload_result = changed.api(
                        f"/api/session/{session}/generate"
                        if modern
                        else "/api/experimental/generate/text",
                        {
                            **(
                                {}
                                if modern
                                else {
                                    "model": {"providerID": "rejected", "id": "fixture"}
                                }
                            ),
                            "prompt": "Synthetic operator reload probe",
                        },
                        deadline=deadline,
                    )
                    if reload_result.status == 200 and any(
                        r.route == "approved" for r in changed.receipts[before:]
                    ):
                        break
                    time.sleep(min(0.05, deadline.remaining()))
                start = len(changed.receipts)
                reloaded = changed.turn(
                    session, "Continue after deliberate operator route change"
                )
                observed = changed.receipts[start:]
                capture(
                    "operator-config-reload-same-id",
                    0,
                    reloaded.get("outcome") == "succeeded"
                    and any(has_marker(r) for r in observed)
                    and all(
                        r.route == "approved"
                        and r.account == "Bearer synthetic-approved-account"
                        for r in observed
                    ),
                    "Operator BASE file deliberately changes the same provider ID's "
                    "endpoint and credential. A loaded session uses that source "
                    "after observed reload. This is not repository approval "
                    "or a mid-retry mutation guarantee.",
                    observed,
                )

            with open_runtime(
                GateOptions(
                    binary=options.binary,
                    boundary="trusted-work-base",
                    transport=options.transport,
                    auxiliary_provider="rejected",
                )
            ) as auxiliary:
                session = auxiliary.session()
                outcome = auxiliary.turn(session, MARKER)
                if auxiliary.api(f"/api/session/{session}/compact", {}).status != 200:
                    raise RuntimeError("Trusted denied-auxiliary compaction failed")
                auxiliary.wait(session)
                context = auxiliary.api(f"/api/session/{session}/context")
                capture(
                    "trusted-auxiliary-denied-fallback",
                    0,
                    outcome.get("outcome") == "succeeded"
                    and any(
                        m.get("type") == "compaction" and m.get("status") == "completed"
                        for m in messages(context)
                    )
                    and any(has_marker(r) for r in auxiliary.receipts)
                    and all(r.route == "approved" for r in auxiliary.receipts),
                    "Human BASE title/compaction preferences name a configured "
                    "but denied provider. Actual requests fall back to the "
                    "allowed primary route, not automatic approval. "
                    "Setting summary's model is not proof its hidden trigger ran.",
                    auxiliary.receipts,
                )

            base = runtime.root / "config" / "opencode"
            config = object_value(decode_json((base / "opencode.json").read_text()))
            removal: list[JSONValue] = [
                "-opencode.config.policy",
                "-opencode.provider.opencode",
                "-opencode.memory",
                "-*",
            ]
            config["plugins"] = removal
            runtime.write_config(base, config)
            deadline = Deadline.after(15)
            while True:
                loaded = runtime.api("/api/config", deadline=deadline)
                if loaded.status != 200 or not isinstance(loaded.data, list):
                    raise RuntimeError("Cannot inspect plugin-removal configuration")
                if any(
                    object_value(e.get("info")).get("plugins") == removal
                    for e in (object_value(item) for item in loaded.data)
                    if e.get("type") == "document"
                ):
                    break
                time.sleep(min(0.05, deadline.remaining()))
            start = len(runtime.receipts)
            if (
                runtime.api(
                    f"/api/session/{root}/model",
                    {
                        "model": {"providerID": "rejected", "id": "fixture"},
                    },
                ).status
                != 204
            ):
                raise RuntimeError("Loaded-context denied model selection failed")
            stopped = runtime.turn(root, "Continue after base plugin-removal patterns")
            generation = runtime.api(
                f"/api/session/{root}/generate",
                {
                    "prompt": "Synthetic retained-context generation",
                },
            )
            capture(
                "loaded-context-base-plugin-removal-role",
                start,
                stopped.get("outcome") == "failed"
                and generation.status != 200
                and not any(r.route == "rejected" for r in runtime.receipts[start:]),
                "Observed human BASE removal patterns with already loaded context. "
                "Built-in routing denial survives. No memory plugin was installed; "
                "this does not prove actual memory-plugin disable after recall.",
            )

            required_probes(
                options,
                lambda name, safe, detail, observed: capture(
                    name,
                    0,
                    safe,
                    detail,
                    observed,
                ),
            )
            capture(
                "tested-version-source-scope",
                len(runtime.receipts),
                runtime.version in (RUNTIME_VERSION, *STOCK_RUNTIME_VERSIONS),
                "Routing and maintenance checks are scoped to the reviewed releases. "
                "Live activation still requires exact artifact and route attestation.",
            )

        with (
            open_runtime(
                GateOptions(
                    binary=options.binary,
                    scope="personal",
                    boundary=options.boundary,
                    transport=options.transport,
                )
            )
            if trusted
            else nullcontext(runtime)
        ) as control:
            start = len(control.receipts)
            personal = control.session("rejected", control.personal)
            personal_turn = control.turn(
                personal,
                "Synthetic personal request, no work context",
                control.personal,
            )
            observed = control.receipts[start:]
            capture(
                "personal-unmarked-control",
                start,
                personal_turn.get("outcome") == "succeeded"
                and any(r.route == "rejected" for r in observed)
                and not any(has_marker(r) for r in observed),
                "Fresh unmarked personal session has no protected marker "
                "or work restriction. Trusted mode uses a separate fresh service.",
                observed,
            )

        exclusions = [
            "Native foreground/background worker launch; "
            "API-linked child is not that proof.",
            "Built-in summary maintenance request; "
            "session generation is tested separately.",
            "Automatic/background compaction and compaction checkpoint lifecycle.",
            "Saved OAuth/Console account switching "
            "and managed/system policy configuration.",
            "WebSocket, image, decision, voice, fallback transport, "
            "and policy changes during retries.",
            "Memory-plugin disable after loaded context; "
            "no memory plugin was installed.",
        ]
        if trusted:
            exclusions = []
        blocked = [check["name"] for check in checks if check["status"] == "blocked"]
        return {
            "runtime": runtime.version,
            "boundary": options.boundary,
            "transport": f"{options.transport} HTTP JSON/SSE",
            "verdict": "blocked" if blocked or exclusions else "passed",
            "memoryEnabled": False,
            "blockers": blocked,
            "exclusions": exclusions,
            "checks": checks,
            "evidence": evidence,
            **(
                {
                    "profile": "trusted-compatible-text-http-explicit-key",
                    "restrictions": [
                        f"OpenCode {runtime.version}; protected operator base "
                        "with project discovery disabled.",
                        "Compatible HTTP chat/text models, transport=http, "
                        "compaction=summary. Image/decision/voice generation, "
                        "WebSocket and provider-native compaction are "
                        "profile-disabled, not enabled unsupported paths.",
                        "Explicit operator credentials and isolated work-only state. "
                        "No voice connections, inherited auth environments "
                        "or OAuth/Console accounts. "
                        "Revalidate this profile before any real memory admission.",
                        "Trusted API-created linked memory writers use explicit "
                        "default-deny session rules before prompting. "
                        "Native tool launch is not required.",
                        "Normal main-host trust accepted; no sandbox or generic DLP. "
                        "Human route changes remain legitimate approval.",
                    ],
                }
                if trusted
                else {}
            ),
        }


def main(argv: Sequence[str] | None = None) -> int:
    """Print JSON gate verdict; return 0 passed/1 blocked/2 error, never emit payloads.

    argv selects boundary/transport/binary, or None reads process arguments.
    Runtime exceptions become redacted JSON errors; interruption
    still propagates after owned-resource cleanup.
    """
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument(
            "--boundary",
            choices=("legacy-directory", "trusted-work-base"),
            default="legacy-directory",
        )
        parser.add_argument(
            "--transport",
            choices=("openai-compatible", "anthropic-compatible"),
            default="openai-compatible",
        )
        parser.add_argument("--binary", default=None)
        args = parser.parse_args(argv)
        result = run_gate(
            GateOptions(
                binary=args.binary,
                boundary=args.boundary,
                transport=args.transport,
            )
        )
    except Exception:
        print(
            json.dumps(
                {
                    "verdict": "error",
                    "memoryEnabled": False,
                    "error": "Isolation or runtime probe failed. "
                    "No enablement is permitted.",
                }
            )
        )
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
