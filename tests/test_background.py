"""Public scheduler/protocol tests. Synthetic HTTP certifies no native provenance."""

import json
import subprocess
import time
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread

import pytest
from test_native_capture import CANDIDATE_BINARY, candidate_access

from work_memory_runtime.background import (
    BackgroundScheduler,
    HostClient,
    SchedulerUnavailable,
)
from work_memory_runtime.capture_authority import CaptureAuthority
from work_memory_runtime.capture_service import (
    AnalysisPreparation,
    AutomaticCapturePolicy,
    CaptureService,
    ServiceContext,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    JobPlan,
    JobResult,
    NoteRef,
    PreferenceChange,
    PreferenceOperation,
    ReadAccess,
    TaskFacts,
    canonical_job_payload,
)
from work_memory_runtime.native_capture import NativeAccess, NativeOrigin
from work_memory_runtime.support import Deadline, ProviderReply, ProviderRequest
from work_memory_runtime.worker_runtime import (
    WorkerRuntime,
    one_tool,
    start_runtime,
    text_field,
    tool_reply_count,
    user_text,
)


def test_idle_notification_never_observes_or_waits_for_current_success(
    tmp_path: Path,
) -> None:
    descriptor = tmp_path / "service-ingress.json"
    descriptor.write_text(json.dumps({"data": {}}))
    descriptor.chmod(0o600)
    scheduler = BackgroundScheduler(descriptor)
    scheduler.submit({"event": "idle", "session_id": "actual-selector"})
    assert scheduler.status("actual-selector") == {"stage": "unregistered"}


@contextmanager
def host_protocol(
    tmp_path: Path,
    overrides: dict[str, list[dict[str, object] | None]] | None = None,
    *,
    requests: list[dict[str, object]] | None = None,
) -> Generator[tuple[Path, list[str]], None, None]:
    """Serve fixed scripted host commands, not fake native provenance assertions."""
    calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            assert self.headers["Authorization"] == "Bearer " + "h" * 32
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if requests is not None:
                requests.append(body)
            command = body["command"]
            calls.append(command)
            results = {
                "observe": {"status": "read-verified", "context": "opaque-context"},
                "enable-configured": {"status": "effective"},
                "capture-context": {"status": "active", "context": "opaque-context"},
                "checkpoint": {"status": "checkpointed", "checkpoint_id": "input-1"},
                "prepare-analysis": {
                    "status": "prepared",
                    "checkpoint_id": body.get("checkpoint_id"),
                    "input_kind": "root-delta",
                    "in_flight": False,
                    "prior_input_refs": [],
                    "reason": "",
                    "analysis": "opaque-analysis",
                    "worker_id": "worker-1",
                    "anchor": "wiki/allowed/Preference.md",
                    "registration": {
                        "parentID": "root-1",
                        "location": "/fictional",
                        "incarnation": "n" * 32,
                        "rootCreated": 1,
                        "workerCreated": 2,
                    },
                },
                "prompt-analysis": {"status": "admitted", "prompt_id": "prompt-1"},
                "complete-analysis": {
                    "status": "accepted",
                    "checkpoint_id": "input-1",
                    "job": {
                        "accepted": True,
                        "job_id": "job-1",
                        "cursor": 0,
                        "status": "accepted",
                    },
                },
                "expire-analysis": {
                    "status": "timed-out",
                    "checkpoint_id": "input-1",
                },
                "analysis-acceptance": {
                    "status": "accepted",
                    "checkpoint_id": "input-1",
                    "job": {"accepted": True, "job_id": "job-1", "cursor": 0},
                },
                "apply": {
                    "status": "applied",
                    "accepted": True,
                    "job_id": "job-1",
                    "cursor": 1,
                    "files": [
                        {
                            "ref": {
                                "path": "wiki/allowed/Preference.md",
                                "selector": "",
                            },
                            "old_revision": None,
                            "new_revision": "a" * 64,
                            "activity_ids": ["p-1"],
                        }
                    ],
                },
            }
            result = results[command]
            if overrides is not None and command in overrides:
                replies = overrides[command]
                result = replies[0]
                if len(replies) > 1:
                    replies.pop(0)
            raw = json.dumps(result).encode()
            self.send_response(403 if result is None else 200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    descriptor = tmp_path / "service-ingress.json"
    descriptor.write_text(
        json.dumps(
            {
                "data": {
                    "version": 1,
                    "endpoint": f"http://127.0.0.1:{server.server_port}",
                    "host_token": "h" * 32,
                    "proposal_token": "p" * 32,
                    "control_token": "c" * 32,
                }
            }
        )
    )
    descriptor.chmod(0o600)
    try:
        yield descriptor, calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def wait_stage(scheduler: BackgroundScheduler, root: str, stage: str) -> None:
    deadline = time.monotonic() + 5
    while scheduler.status(root)["stage"] != stage:
        assert time.monotonic() < deadline, scheduler.status(root)
        time.sleep(0.01)


def test_root_checkpoint_registration_before_prompt_then_receipt_application(
    tmp_path: Path,
) -> None:
    with host_protocol(tmp_path) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {
                    "event": "bootstrap",
                    "session_id": "root-1",
                    "request_id": "request-1",
                }
            )
            response = scheduler.receive(timeout=5)
            assert response["status"] == "ready"
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            registration = scheduler.receive(timeout=5)
            assert registration["event"] == "registration"
            assert registration["worker_id"] == "worker-1"
            assert "prompt-analysis" not in calls
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(scheduler, "root-1", "applied")
            assert calls == [
                "observe",
                "enable-configured",
                "checkpoint",
                "prepare-analysis",
                "prompt-analysis",
                "complete-analysis",
                "apply",
            ]
            status = scheduler.status("root-1")
            assert status["checkpoint_id"] == "input-1"
            assert status["application_cursor"] == 1


def test_preparation_denial_never_looks_up_or_retries_a_worker(tmp_path: Path) -> None:
    with host_protocol(tmp_path, overrides={"prepare-analysis": [None]}) as (
        descriptor,
        calls,
    ):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {
                    "event": "bootstrap",
                    "session_id": "root-1",
                    "request_id": "request-1",
                }
            )
            assert scheduler.receive(timeout=5)["status"] == "ready"
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            wait_stage(scheduler, "root-1", "pending")
        assert calls == [
            "observe",
            "enable-configured",
            "checkpoint",
            "prepare-analysis",
        ]


@pytest.mark.parametrize("lost", [False, True])
def test_registration_recovery_requires_the_exact_active_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost: bool
) -> None:
    overrides: dict[str, list[dict[str, object] | None]] = {
        "enable-configured": [None],
        "capture-context": [{"status": "active", "context": "another-context"}],
    }
    with host_protocol(tmp_path, overrides=overrides) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            request = scheduler.host.request

            def lose_reply(command: str, **fields: object) -> dict[str, object]:
                if command == "enable-configured":
                    calls.append(command)
                    raise TimeoutError("Synthetic lost registration reply")
                return request(command, **fields)

            if lost:
                monkeypatch.setattr(scheduler.host, "request", lose_reply)
            scheduler.submit(
                {
                    "event": "bootstrap",
                    "session_id": "root-1",
                    "request_id": "request-1",
                }
            )
            assert scheduler.receive(timeout=5)["status"] == "refused"
            assert scheduler.status("root-1") == {"stage": "unregistered"}
        assert calls == [
            "observe",
            "enable-configured",
            *(["capture-context"] if lost else []),
        ]


def test_scheduler_drains_partial_batches_without_another_native_event(
    tmp_path: Path,
) -> None:
    script: dict[str, list[dict[str, object] | None]] = {
        "checkpoint": [
            {
                "status": "checkpointed",
                "checkpoint_id": "input-1",
                "more_batches": True,
            },
            {"status": "checkpointed", "checkpoint_id": "input-2"},
        ],
        "complete-analysis": [{"status": "checked-no-change"}],
    }
    with (
        host_protocol(tmp_path, script) as (descriptor, calls),
        BackgroundScheduler(descriptor) as scheduler,
    ):
        scheduler.submit(
            {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
        )
        assert scheduler.receive(timeout=5)["status"] == "ready"
        scheduler.submit({"event": "succeeded", "session_id": "root-1"})
        for checkpoint in ("input-1", "input-2"):
            registration = scheduler.receive(timeout=5)
            assert registration["checkpoint_id"] == checkpoint
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
        wait_stage(scheduler, "root-1", "checked-no-change")
        assert calls.count("checkpoint") == calls.count("complete-analysis") == 2


@pytest.mark.parametrize("observed_off", [False, True])
def test_scheduler_handoff_discards_off_interval_and_late_worker_notification(
    tmp_path: Path, observed_off: bool
) -> None:
    script: dict[str, list[dict[str, object] | None]] = {
        "enable-configured": [{"status": "effective", "handoff": True}],
        "capture-context": [
            {"status": "active", "context": "opaque-context"},
            {"status": "active", "context": "new-context"},
        ],
        "checkpoint": [
            {"status": "checkpointed", "checkpoint_id": "input-1"},
            {"status": "checked-no-change", "checkpoint_id": "input-2"},
        ],
    }
    if observed_off:
        script["capture-context"].insert(1, {"status": "capture-off"})
    requests: list[dict[str, object]] = []
    with (
        host_protocol(tmp_path, script, requests=requests) as (descriptor, calls),
        BackgroundScheduler(descriptor, max_roots=1) as scheduler,
    ):
        scheduler.submit(
            {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
        )
        assert scheduler.receive(timeout=5)["status"] == "ready"
        scheduler.submit({"event": "succeeded", "session_id": "root-1"})
        assert scheduler.receive(timeout=5)["event"] == "registration"
        if observed_off:
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            wait_stage(scheduler, "root-1", "capture-off")
        scheduler.submit({"event": "succeeded", "session_id": "root-1"})
        wait_stage(scheduler, "root-1", "checked-no-change")
        scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
        scheduler.submit(
            {"event": "status", "session_id": "root-1", "request_id": "r2"}
        )
        assert scheduler.receive(timeout=5)["request_id"] == "r2"
        assert [
            body["context"] for body in requests if body["command"] == "checkpoint"
        ] == ["opaque-context", "new-context"]
        assert calls.count("enable-configured") == calls.count("prepare-analysis") == 1
        assert "prompt-analysis" not in calls and "apply" not in calls


@pytest.mark.parametrize(
    "reply", ["accepted", "denied", "wrong-checkpoint", "started", "apply-refused"]
)
def test_uncertain_completion_looks_up_exact_acceptance_once(
    tmp_path: Path, reply: str
) -> None:
    """Recover the first dispatch only from the matching durable checkpoint ACK."""
    script: dict[str, list[dict[str, object] | None]] = {"complete-analysis": [None]}
    if reply == "denied":
        script["analysis-acceptance"] = [None]
    elif reply == "wrong-checkpoint":
        script["analysis-acceptance"] = [
            {"status": "accepted", "checkpoint_id": "other"}
        ]
    elif reply == "started":
        script["analysis-acceptance"] = [
            {
                "status": "accepted",
                "checkpoint_id": "input-1",
                "job": {"accepted": True, "job_id": "job-1", "cursor": 1},
            }
        ]
    elif reply == "apply-refused":
        script["apply"] = [None]
    with host_protocol(tmp_path, script) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
            )
            assert scheduler.receive(timeout=5)["status"] == "ready"
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            assert scheduler.receive(timeout=5)["event"] == "registration"
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(
                scheduler, "root-1", "applied" if reply == "accepted" else "pending"
            )
        assert calls.count("prompt-analysis") == calls.count("complete-analysis") == 1
        assert calls.count("analysis-acceptance") == 1
        assert calls.count("apply") == (reply in ("accepted", "apply-refused"))


@pytest.mark.parametrize(
    "reply",
    [
        "normal",
        "lost-collection",
        "lost-acceptance",
        "no-acceptance",
        "uncollected-after-acceptance",
        "uncollected-after-denial",
    ],
)
def test_separate_analysis_requests_never_replay_acceptance(
    tmp_path: Path, reply: str
) -> None:
    collected = {"status": "collected", "checkpoint_id": "input-1"}
    accepted = {
        "status": "accepted",
        "checkpoint_id": "input-1",
        "job": {"accepted": True, "job_id": "job-1", "cursor": 0},
    }
    script: dict[str, list[dict[str, object] | None]] = {
        "complete-analysis": [collected, accepted],
    }
    uncollected: dict[str, object] = {"status": "not-ready", "checkpoint_id": "input-1"}
    denied_collection = reply == "uncollected-after-denial"
    pending = (
        reply in ("no-acceptance", "uncollected-after-acceptance") or denied_collection
    )
    if reply == "lost-collection":
        script["complete-analysis"][0] = None
        script["analysis-acceptance"] = [collected]
    if reply in ("lost-acceptance", "no-acceptance"):
        script["complete-analysis"][1] = None
        script["analysis-acceptance"] = [
            collected if reply == "no-acceptance" else accepted
        ]
    if denied_collection or reply == "uncollected-after-acceptance":
        script["complete-analysis"][0 if denied_collection else 1] = None
        script["analysis-acceptance"] = [uncollected]
    requests: list[dict[str, object]] = []
    with (
        host_protocol(tmp_path, script, requests=requests) as (descriptor, calls),
        BackgroundScheduler(descriptor) as scheduler,
    ):
        scheduler.submit(
            {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
        )
        assert scheduler.receive(timeout=5)["status"] == "ready"
        scheduler.submit({"event": "succeeded", "session_id": "root-1"})
        assert scheduler.receive(timeout=5)["event"] == "registration"
        scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
        wait_stage(scheduler, "root-1", "pending" if pending else "applied")
        stages = [
            body["stage"] for body in requests if body["command"] == "complete-analysis"
        ]
        assert stages == (["collect"] if denied_collection else ["collect", "accept"])
        assert calls.count("analysis-acceptance") == (reply != "normal")
        assert calls.count("apply") == (not pending)
        assert all("uncollected" not in body for body in requests)


def test_one_successor_then_coalesced_opportunity_never_evicts_durable_input(
    tmp_path: Path,
) -> None:
    script: dict[str, list[dict[str, object] | None]] = {
        "checkpoint": [
            {"status": "checkpointed", "checkpoint_id": "input-1"},
            {"status": "checkpointed", "checkpoint_id": "input-2"},
            {"status": "checkpointed", "checkpoint_id": "input-3"},
        ],
        "complete-analysis": [{"status": "not-ready"}],
    }
    with host_protocol(tmp_path, script) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(scheduler, "root-1", "analyzing")
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            until = time.monotonic() + 5
            while not scheduler.status("root-1")["successor"]:
                assert time.monotonic() < until
                time.sleep(0.01)
            for _ in range(10):
                scheduler.submit({"event": "succeeded", "session_id": "root-1"})
                scheduler.submit({"event": "succeeded", "session_id": "worker-1"})
            time.sleep(0.2)
            assert calls.count("checkpoint") == 2
            assert calls.count("prepare-analysis") == 1
            status = scheduler.status("root-1")
            assert status["checkpoint_id"] == "input-2"
            assert status["observation_pending"] is True
            assert status["application_cursor"] == 0


@pytest.mark.parametrize("state", ["checked-no-change", "pending", "failed"])
def test_empty_or_unaccepted_analysis_never_creates_application_coverage(
    tmp_path: Path,
    state: str,
) -> None:
    with host_protocol(tmp_path, {"complete-analysis": [{"status": state}]}) as (
        descriptor,
        calls,
    ):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(scheduler, "root-1", state)
            assert "apply" not in calls
            assert scheduler.status("root-1")["application_cursor"] == 0


def test_same_native_selector_bootstrap_never_reuses_previous_context_as_grant(
    tmp_path: Path,
) -> None:
    with host_protocol(
        tmp_path,
        {
            "observe": [
                {"status": "read-verified", "context": "origin-a"},
                {"status": "read-verified", "context": "origin-b"},
            ]
        },
    ) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            for request_id in ("birth-a", "birth-b"):
                scheduler.submit(
                    {
                        "event": "bootstrap",
                        "session_id": "same-native-id",
                        "request_id": request_id,
                    }
                )
                assert scheduler.receive(timeout=5)["status"] == "ready"
            assert calls.count("observe") == 2
            assert calls.count("enable-configured") == 2


@pytest.mark.parametrize("settlement", ["timed-out", "accepted", "checked-no-change"])
@pytest.mark.parametrize("lost_reply", [False, True])
def test_analysis_deadline_settles_timeout_and_allows_next_turn(
    tmp_path: Path,
    settlement: str,
    lost_reply: bool,
) -> None:
    settled: dict[str, object] = {"status": settlement, "checkpoint_id": "input-1"}
    if settlement == "accepted":
        settled["job"] = {"accepted": True, "job_id": "job-1", "cursor": 0}
    requests: list[dict[str, object]] = []
    with host_protocol(
        tmp_path,
        {
            "expire-analysis": [None, settled] if lost_reply else [settled],
            "checkpoint": [
                {"status": "checkpointed", "checkpoint_id": "input-1"},
                {"status": "checkpointed", "checkpoint_id": "input-2"},
            ],
        },
        requests=requests,
    ) as (descriptor, calls):
        with BackgroundScheduler(descriptor, analysis_timeout=1) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            scheduler.receive(timeout=5)
            stage = "pending-timeout" if settlement == "timed-out" else settlement
            wait_stage(scheduler, "root-1", stage)
            assert scheduler.status("root-1")["analysis_active"] is False
            assert scheduler.status("root-1")["application_cursor"] == 0
            expired = [r for r in requests if r["command"] == "expire-analysis"]
            assert expired and all(r == expired[0] for r in expired)
            assert calls.count("prepare-analysis") == 1
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            next_worker = scheduler.receive(timeout=5)
            assert next_worker["checkpoint_id"] == "input-2"
            assert calls.count("prepare-analysis") == 2
            assert "apply" not in calls


def test_queued_successor_runs_after_timeout_without_reprompting_old_worker(
    tmp_path: Path,
) -> None:
    with host_protocol(
        tmp_path,
        {
            "checkpoint": [
                {"status": "checkpointed", "checkpoint_id": "input-1"},
                {"status": "checkpointed", "checkpoint_id": "input-2"},
            ],
        },
    ) as (descriptor, calls):
        with BackgroundScheduler(descriptor, analysis_timeout=1) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root-1", "request_id": "r1"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            assert scheduler.receive(timeout=5)["checkpoint_id"] == "input-1"
            scheduler.submit({"event": "succeeded", "session_id": "root-1"})
            assert scheduler.receive(timeout=5)["checkpoint_id"] == "input-2"
            assert calls.count("expire-analysis") == 1
            assert calls.count("prepare-analysis") == 2
            assert "prompt-analysis" not in calls


@pytest.mark.parametrize(
    "extra", ["grant", "human", "root_id", "epoch", "model", "destination"]
)
def test_model_administrative_fields_cannot_enter_host_scheduler(
    tmp_path: Path,
    extra: str,
) -> None:
    scheduler = BackgroundScheduler(tmp_path / "absent")
    with pytest.raises(SchedulerUnavailable, match="Invalid"):
        scheduler.submit(
            {
                "event": "bootstrap",
                "session_id": "root",
                "request_id": "r",
                extra: "claimed",
            }
        )
    scheduler.close()


@pytest.mark.parametrize(
    "command", ["enable", "revoke", "read-file", "send", "edit", "delete", "rpc"]
)
def test_fixed_host_client_has_no_admin_filesystem_or_outward_bridge(
    tmp_path: Path,
    command: str,
) -> None:
    with pytest.raises(SchedulerUnavailable, match="Unsupported"):
        HostClient(tmp_path / "absent").request(command)


def test_event_capacity_refuses_without_evicting_inputs_or_inventing_cursor(
    tmp_path: Path,
) -> None:
    scheduler = BackgroundScheduler(tmp_path / "absent")
    for _ in range(128):
        scheduler.submit({"event": "succeeded", "session_id": "root"})
    with pytest.raises(SchedulerUnavailable, match="capacity"):
        scheduler.submit({"event": "succeeded", "session_id": "root"})
    assert scheduler.status("root") == {"stage": "unregistered"}
    scheduler.close()


@pytest.mark.parametrize("attack", ["mode", "link", "replace", "remove", "network"])
def test_descriptor_lifetime_and_loopback_selection_cannot_change_passively(
    tmp_path: Path,
    attack: str,
) -> None:
    with host_protocol(tmp_path) as (descriptor, calls):
        client = HostClient(descriptor)
        assert client.request("observe", session_id="root")["status"] == "read-verified"
        if attack == "mode":
            descriptor.chmod(0o644)
        elif attack == "link":
            (tmp_path / "link").hardlink_to(descriptor)
        elif attack == "replace":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(descriptor.read_bytes())
            replacement.chmod(0o600)
            replacement.replace(descriptor)
        elif attack == "remove":
            descriptor.rename(tmp_path / "retained-descriptor")
        else:
            data = json.loads(descriptor.read_text())
            data["data"]["endpoint"] = "http://192.0.2.1:4444"
            descriptor.write_text(json.dumps(data))
        with pytest.raises((SchedulerUnavailable, OSError)):
            client.request("checkpoint", context="opaque")
        assert calls == ["observe"]


@pytest.mark.parametrize("claimed_cursor", [1, True])
def test_applied_label_without_durable_file_receipts_never_advances_coverage(
    tmp_path: Path,
    claimed_cursor: int | bool,
) -> None:
    with host_protocol(
        tmp_path,
        {"apply": [{"status": "applied", "cursor": claimed_cursor, "files": []}]},
    ) as (descriptor, _calls):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root", "request_id": "r"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root"})
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(scheduler, "root", "pending-receipt")
            assert scheduler.status("root")["application_cursor"] == 0


def test_repeated_durable_checkpoint_identity_does_not_launch_another_analysis(
    tmp_path: Path,
) -> None:
    with host_protocol(tmp_path) as (descriptor, calls):
        with BackgroundScheduler(descriptor) as scheduler:
            scheduler.submit(
                {"event": "bootstrap", "session_id": "root", "request_id": "r"}
            )
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "succeeded", "session_id": "root"})
            scheduler.receive(timeout=5)
            scheduler.submit({"event": "registration-ready", "worker_id": "worker-1"})
            wait_stage(scheduler, "root", "applied")
            scheduler.submit({"event": "succeeded", "session_id": "root"})
            time.sleep(0.2)
            assert calls.count("checkpoint") == 2
            assert calls.count("prepare-analysis") == 1


@contextmanager
def automatic_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    compaction: bool = False,
    grant: bool = True,
    automatic: bool = False,
    auto_buffer: int = 6000,
) -> Generator[tuple[WorkerRuntime, CaptureService], None, None]:
    """Stage exact sources privately with explicit synthetic loopback policy."""
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(CANDIDATE_BINARY))
    runtime_root = Path(__file__).parent.parent
    plugin = runtime_root / "background/capture-plugin.mjs"
    with (
        start_runtime(
            plugin_source=plugin, plugin_options={"operation": "memory_propose"}
        ) as runtime,
        ExitStack() as profiles,
    ):
        config = runtime.directory / "config/background-bootstrap.json"
        vault = runtime.directory / "scheduler-vault"
        (vault / "wiki/allowed").mkdir(parents=True)
        (vault / "AGENTS.md").write_text("# Fictional human safeguards\n")
        (vault / "wiki/allowed/Source.md").write_text(
            "# Source\nFictional interpreted source preference.\n"
        )
        state = runtime.directory / "scheduler-state"
        state.mkdir(mode=0o700)
        control = runtime.directory / "scheduler-control"
        control.mkdir(mode=0o700)
        profile = runtime.directory / "protected-profile.json"
        profile.write_text('{"synthetic":"protected-loopback"}')
        profile.chmod(0o600)
        policy = runtime.directory / "capture-purpose.json"
        policy.write_text(
            json.dumps(
                {
                    "version": 1,
                    "purpose": "evidenced-memory",
                    "mode": "work-plan",
                    "targets": [
                        {
                            "kind": "preference-v1",
                            "destination": "wiki/allowed/Preference.md",
                        }
                    ],
                }
            )
        )
        policy.chmod(0o600)
        source = tmp_path / "background.py"
        source.write_bytes(
            (runtime_root / "work_memory_runtime/background.py").read_bytes()
        )
        source.chmod(0o600)
        config.write_text(
            json.dumps(
                {
                    "version": 1,
                    "descriptor": str(control / "service-ingress.json"),
                    "scheduler": str(source),
                    "scheduler_sha256": sha256(source.read_bytes()).hexdigest(),
                }
            )
        )
        config.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.project,),
            actor_id="synthetic-agent",
        )
        if compaction:
            configured = runtime.directory / "config/opencode.json"
            native_config = json.loads(configured.read_text())
            native_config["compaction"] = {"auto": True, "background": False}
            native_config["providers"]["synthetic"]["settings"]["compaction"] = {
                "type": "summary"
            }
            if automatic:
                native_config["providers"]["synthetic"]["models"]["synthetic"]["limit"][
                    "context"
                ] = 10000
                native_config["compaction"] = {
                    "auto": True,
                    "buffer": auto_buffer,
                    "keep": {"tokens": 0},
                }
            configured.write_text(json.dumps(native_config))
            native_plugin = runtime.project / "gate-plugin"
            index = native_plugin / "index.js"
            manifest = native_plugin / "package.json"
            index.chmod(0o600)
            manifest.chmod(0o600)
            assert index.read_bytes() == plugin.read_bytes()
            assert json.loads(manifest.read_text()) == {"type": "module"}
            runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
            access = replace(
                access,
                compaction_config=configured,
                compaction_config_revision=sha256(configured.read_bytes()).hexdigest(),
                compaction_plugin_revisions=(
                    (index, sha256(index.read_bytes()).hexdigest()),
                    (manifest, sha256(manifest.read_bytes()).hexdigest()),
                ),
            )
        access = candidate_access(runtime, access)
        assert access.runtime_profile is not None
        profiles.callback(access.runtime_profile.close)
        read = ReadAccess(
            vault,
            "verified-work",
            access.routing_profile,
            lexical_roots=("wiki/allowed",),
        )

        def select_read(origin: NativeOrigin) -> ReadAccess:
            assert origin.location == str(runtime.project)
            return read

        with CaptureService(
            CaptureAuthority(vault),
            read,
            access,
            state_directory=state,
            control_directory=control,
            select_read=select_read,
            automatic_policy=AutomaticCapturePolicy(
                policy, sha256(policy.read_bytes()).hexdigest()
            )
            if grant
            else None,
        ) as owner:
            yield runtime, owner


def test_actual_plugin_held_analysis_allows_next_root_turn_then_typed_application(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch) as (runtime, owner):
        started = Event()
        release = Event()
        source = owner.read.vault / "wiki/allowed/Source.md"
        revision = sha256(source.read_bytes()).hexdigest()

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            content = json.loads(user_text(request))["content"]
            if isinstance(content, list):
                content = "".join(
                    part.get("text", "")
                    for part in content
                    if part.get("type") == "text"
                )
            prompt = json.loads(content)
            if "First useful fictional evidence" not in str(prompt["evidence"]):
                return one_tool(
                    "memory_propose",
                    {
                        "destination": prompt["anchor"],
                        "content": prompt["empty_payload"],
                    },
                )(request, deadline)
            started.set()
            assert release.wait(timeout=min(15, deadline.remaining()))
            plan = JobPlan(
                prompt["logical_id"],
                (
                    PreferenceOperation(
                        NoteRef(prompt["anchor"]),
                        PreferenceChange(
                            "pref-1",
                            "writing",
                            "Prefer concise fictional examples.",
                            TaskFacts("writing"),
                            (
                                Evidence(
                                    "Fictional interpreted source preference.",
                                    Citation(
                                        NoteRef("wiki/allowed/Source.md"),
                                        2,
                                        2,
                                        revision,
                                    ),
                                    "source",
                                ),
                            ),
                        ),
                    ),
                ),
            )
            return one_tool(
                "memory_propose",
                {
                    "destination": prompt["anchor"],
                    "content": canonical_job_payload(plan),
                },
            )(request, deadline)

        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        root_id = text_field(runtime.create_root("plan"), "id")
        try:
            runtime.completed_turn(root_id, "First useful fictional evidence")
            assert started.wait(timeout=10)
            runtime.completed_turn(
                root_id, "Second ordinary turn while memory analysis held"
            )
            wait_root_success(
                runtime, root_id, "Second ordinary turn while memory analysis held"
            )
            reader = owner.observe(root_id, Deadline.after(15))
            deadline = Deadline.after(15)
            while len(owner.checkpoint_status(reader, deadline)) < 2:
                time.sleep(min(0.02, deadline.remaining()))
            statuses = owner.checkpoint_status(reader, deadline)
            assert all(item.application_cursor == 0 for item in statuses)
            assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
            actual = runtime.api(f"/api/session/{root_id}", deadline=deadline)
            assert isinstance(actual, dict) and actual["location"] == {
                "directory": str(runtime.project)
            }
        finally:
            release.set()
        deadline = Deadline.after(15)
        while not (owner.read.vault / "wiki/allowed/Preference.md").exists():
            time.sleep(min(0.02, deadline.remaining()))
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))


def empty_analysis(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
    prompt = actual_prompt(request)
    return one_tool(
        "memory_propose",
        {"destination": str(prompt["anchor"]), "content": str(prompt["empty_payload"])},
    )(request, deadline)


def test_actual_empty_and_maintenance_turns_never_create_notes_jobs_or_capture_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch) as (runtime, owner):
        runtime.scripts["evidenced-memory-proposal-v1"] = empty_analysis
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(root_id, "No useful fictional memory change")
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.status == "checked-no-change"
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        runtime.api(
            f"/api/session/{root_id}/synthetic",
            {"text": "Fictional maintenance notice", "description": "maintenance"},
            deadline=deadline,
        )
        while len(owner.checkpoint_status(reader, deadline)) < 2:
            time.sleep(min(0.02, deadline.remaining()))
        checkpoints = owner.checkpoint_status(reader, deadline)
        assert all(
            item.status == "checked-no-change"
            and item.job_id is None
            and item.application_cursor == 0
            for item in checkpoints
        )
        sessions = runtime.api("/api/session", deadline=deadline)
        assert isinstance(sessions, list)
        assert (
            sum(
                isinstance(item, dict) and item.get("parentID") == root_id
                for item in sessions
            )
            == 1
        )
        assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
        assert owner.inspect(reader, deadline).jobs == ()
        assert not (runtime.directory / "scheduler-state/review-delivery.json").exists()


def test_actual_no_grant_keeps_main_planning_turn_without_input_or_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, grant=False) as (runtime, owner):
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(
            root_id, "Ordinary grantless planning evidence must not capture"
        )
        reader = owner.observe(root_id, Deadline.after(15))
        assert owner.status(reader, Deadline.after(15))["capture"] is False
        assert owner.checkpoint_status(reader, Deadline.after(15)) == ()
        sessions = runtime.api("/api/session", deadline=Deadline.after(15))
        assert isinstance(sessions, list)
        assert not any(
            isinstance(item, dict) and item.get("parentID") == root_id
            for item in sessions
        )
        assert not (runtime.directory / "scheduler-state/inputs.json").exists()


def test_actual_no_grant_compaction_remains_ordinary_without_capture_hook_admission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True, grant=False) as (
        runtime,
        owner,
    ):
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Ordinary grantless task.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(root_id, "Grantless original fictional task")
        runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
        deadline = Deadline.after(10)
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and context[0].get("status") == "completed"
            ):
                break
            time.sleep(min(0.02, deadline.remaining()))
        assert context[0]["summary"] == "## Objective\n- Ordinary grantless task.\n"
        reader = owner.observe(root_id, deadline)
        assert owner.checkpoint_status(reader, deadline) == ()


def test_actual_off_keeps_ordinary_turn_and_compaction_without_backfill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        runtime.scripts["evidenced-memory-proposal-v1"] = empty_analysis
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Ordinary capture-off task.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(root_id, "Admitted fictional evidence before off")
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.status == "checked-no-change"
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        owner.control(owner.control_capability, "off", context=reader)
        before = owner.checkpoint_status(reader, deadline)
        runtime.completed_turn(root_id, "Explicitly excluded capture-off interval")
        runtime.api(f"/api/session/{root_id}/compact", {}, deadline=deadline)
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and context[0].get("status") == "completed"
            ):
                break
            time.sleep(min(0.02, deadline.remaining()))
        assert context[0]["summary"] == "## Objective\n- Ordinary capture-off task.\n"
        assert owner.checkpoint_status(reader, deadline) == before
        assert (
            "Explicitly excluded capture-off interval"
            not in (runtime.directory / "scheduler-state/inputs.json").read_text()
        )


def test_actual_first_manual_textual_preloss_before_summary_and_continuity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        runtime.scripts["evidenced-memory-proposal-v1"] = empty_analysis
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(
            root_id, "Original typed fictional evidence before ordinary summary"
        )
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.status == "checked-no-change"
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        summary_seen = Event()

        def summarize(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            deadline.remaining()
            ledger = (runtime.directory / "scheduler-state/inputs.json").read_text()
            assert "native-preloss-span-v1" in ledger
            assert "Original typed fictional evidence before ordinary summary" in ledger
            summary_seen.set()
            return ProviderReply(
                content="## Objective\n- Continue fictional task unchanged.\n"
            )

        runtime.scripts["Summarize only what the user"] = summarize
        runtime.api(f"/api/session/{root_id}/compact", {}, deadline=deadline)
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and context[0].get("status") == "completed"
            ):
                break
            time.sleep(min(0.02, deadline.remaining()))
        assert summary_seen.is_set()
        assert (
            context[0]["summary"]
            == "## Objective\n- Continue fictional task unchanged.\n"
        )
        runtime.completed_turn(
            root_id, "Fresh ordinary evidence after typed continuity"
        )
        deadline = Deadline.after(15)
        while len(owner.checkpoint_status(reader, deadline)) < 3:
            time.sleep(min(0.02, deadline.remaining()))
        inputs = owner.checkpoint_status(reader, deadline)
        assert all(
            item.job_id is None and item.application_cursor == 0 for item in inputs
        )
        ledger = json.loads(
            (runtime.directory / "scheduler-state/inputs.json").read_text()
        )["data"]["records"]
        assert (
            sum(
                record.get("kind") == "native-preloss-span-v1"
                for record in ledger.values()
            )
            == 1
        )
        assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()


def actual_prompt(request: ProviderRequest) -> dict[str, object]:
    """Read real provider payload rather than prebuilding an expected canonical plan."""
    content = json.loads(user_text(request))["content"]
    if isinstance(content, list):
        content = "".join(
            part.get("text", "") for part in content if part.get("type") == "text"
        )
    result: dict[str, object] = json.loads(content)
    return result


def wait_root_success(runtime: WorkerRuntime, root_id: str, text: str) -> None:
    """Require actual current user and successful idle, not just assistant text."""
    deadline = Deadline.after(5)
    while True:
        context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        assert isinstance(context, list)
        start = next(
            (
                index
                for index, message in enumerate(context)
                if isinstance(message, dict)
                and message.get("type") == "user"
                and message.get("text") == text
            ),
            None,
        )
        if start is not None and any(
            isinstance(message, dict)
            and message.get("type") == "idle"
            and message.get("outcome") == "succeeded"
            for message in context[start + 1 :]
        ):
            return
        time.sleep(min(0.01, deadline.remaining()))


def test_actual_first_automatic_textual_compaction_admits_inflight_original_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True, automatic=True) as (
        runtime,
        owner,
    ):
        summary_seen = Event()

        def summarize(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            deadline.remaining()
            ledger = (runtime.directory / "scheduler-state/inputs.json").read_text()
            assert "native-preloss-span-v1" in ledger
            assert "auto-original-marker" in ledger
            summary_seen.set()
            return ProviderReply(
                content="## Objective\n- Continue ordinary automatic task.\n"
            )

        runtime.scripts["Summarize only what the user"] = summarize
        runtime.scripts["evidenced-memory-proposal-v1"] = empty_analysis
        root_id = text_field(runtime.create_root("plan"), "id")
        deadline = Deadline.after(15)
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {"text": "auto-original-marker " + "Fictional bounded evidence. " * 330},
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                assert context[-1]["outcome"] == "succeeded", context
                break
            time.sleep(min(0.02, deadline.remaining()))
        assert summary_seen.is_set()
        context = runtime.api(
            f"/api/session/{root_id}/context", deadline=Deadline.after(15)
        )
        assert isinstance(context, list) and isinstance(context[0], dict)
        assert context[0]["type"] == "compaction"
        assert (
            context[0]["summary"]
            == "## Objective\n- Continue ordinary automatic task.\n"
        )
        reader = owner.observe(root_id, Deadline.after(15))
        assert any(
            item.status == "checkpointed" and item.job_id is None
            for item in owner.checkpoint_status(reader, Deadline.after(15))
        )


def test_actual_overflow_textual_attempt_has_honest_pre_loss_disposition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        attempts = 0
        summary_seen = Event()

        def overflow(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            nonlocal attempts
            deadline.remaining()
            attempts += 1
            if attempts == 1:
                return ProviderReply(
                    status=400,
                    body={
                        "error": {
                            "message": "maximum context length exceeded",
                            "type": "context_length_exceeded",
                            "code": "context_length_exceeded",
                        }
                    },
                )
            return ProviderReply()

        def summarize(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            deadline.remaining()
            ledger = (runtime.directory / "scheduler-state/inputs.json").read_text()
            assert "native-preloss-span-v1" in ledger
            assert "overflow-original bounded fictional evidence" in ledger
            summary_seen.set()
            return ProviderReply(
                content="## Objective\n- Continue ordinary overflow task.\n"
            )

        runtime.scripts["overflow-original"] = overflow
        runtime.scripts["Summarize only what the user"] = summarize
        root_id = text_field(runtime.create_root("plan"), "id")
        deadline = Deadline.after(15)
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {"text": "overflow-original bounded fictional evidence"},
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                break
            time.sleep(min(0.02, deadline.remaining()))
        assert summary_seen.is_set(), context
        assert context[-1]["outcome"] == "succeeded", context
        assert isinstance(context[0], dict)
        assert (
            context[0]["summary"]
            == "## Objective\n- Continue ordinary overflow task.\n"
        )
        assert attempts == 1
        reader = owner.observe(root_id, deadline)
        assert all(
            item.job_id is None and item.application_cursor == 0
            for item in owner.checkpoint_status(reader, deadline)
        )


def test_actual_writer_held_separately_main_completes_another_ordinary_turn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch) as (runtime, owner):
        started = Event()
        release = Event()
        original = owner.apply

        def held_apply(context: ServiceContext, job_id: str) -> JobResult:
            started.set()
            assert release.wait(timeout=2.5)
            return original(context, job_id)

        monkeypatch.setattr(owner, "apply", held_apply)
        source = owner.read.vault / "wiki/allowed/Source.md"
        revision = sha256(source.read_bytes()).hexdigest()

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            prompt = actual_prompt(request)
            if "Useful fictional result" not in str(prompt["evidence"]):
                canonical = str(prompt["empty_payload"])
            else:
                canonical = canonical_job_payload(
                    JobPlan(
                        str(prompt["logical_id"]),
                        (
                            PreferenceOperation(
                                NoteRef(str(prompt["anchor"])),
                                PreferenceChange(
                                    "writer-pref",
                                    "writing",
                                    "Prefer concise fictional examples.",
                                    TaskFacts("writing"),
                                    (
                                        Evidence(
                                            "Fictional interpreted source preference.",
                                            Citation(
                                                NoteRef("wiki/allowed/Source.md"),
                                                2,
                                                2,
                                                revision,
                                            ),
                                            "source",
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    )
                )
            return one_tool(
                "memory_propose",
                {"destination": str(prompt["anchor"]), "content": canonical},
            )(request, deadline)

        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        root_id = text_field(runtime.create_root("plan"), "id")
        try:
            runtime.completed_turn(root_id, "Useful fictional result")
            assert started.wait(timeout=10)
            assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
            runtime.completed_turn(
                root_id, "Another ordinary turn while writer alone held"
            )
            wait_root_success(
                runtime, root_id, "Another ordinary turn while writer alone held"
            )
            assert not release.is_set()
            assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
        finally:
            release.set()
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        actual = runtime.api(f"/api/session/{root_id}", deadline=deadline)
        assert isinstance(actual, dict) and actual["location"] == {
            "directory": str(runtime.project)
        }
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))


def test_real_node_child_stdin_error_is_contained_without_private_diagnostics(
    tmp_path: Path,
) -> None:
    """Actual child pipe integration; synthetic context certifies no native origin."""
    scheduler = tmp_path / "closed-input.py"
    scheduler.write_text(
        "import json, os, sys, time\n"
        "event = json.loads(sys.stdin.readline())\n"
        "os.close(0)\n"
        "sys.stderr.write('synthetic-private-diagnostic-marker\\n')\n"
        "sys.stderr.flush()\n"
        "print(json.dumps({'event':'response', 'request_id':event['request_id'],\n"
        " 'status':'ready'}), flush=True)\n"
        "time.sleep(5)\n"
    )
    scheduler.chmod(0o600)
    descriptor = tmp_path / "service-ingress.json"
    descriptor.write_text(
        json.dumps(
            {
                "data": {
                    "version": 1,
                    "endpoint": "http://127.0.0.1:1",
                    "host_token": "h" * 32,
                    "control_token": "c" * 32,
                    "proposal_token": "p" * 32,
                }
            }
        )
    )
    descriptor.chmod(0o600)
    bootstrap = tmp_path / "background-bootstrap.json"
    bootstrap.write_text(
        json.dumps(
            {
                "version": 1,
                "descriptor": str(descriptor),
                "scheduler": str(scheduler),
                "scheduler_sha256": sha256(scheduler.read_bytes()).hexdigest(),
            }
        )
    )
    bootstrap.chmod(0o600)
    plugin = Path(__file__).parent.parent / "background/capture-plugin.mjs"
    script = """
import plugin from PLUGIN;
const hooks = new Map();
const registration = {dispose: async () => {}};
let tool;
const ctx = {
  session: {
    get: async ({sessionID}) => ({id:sessionID}),
    hook: async (name, handler) => { hooks.set(name, handler); return registration; },
  },
  permission: {hook: async () => registration},
  tool: {transform: async (handler) => {
    handler({add: value => {tool = value;}}); return registration;
  }},
  event: {subscribe: async function* ({signal}) {
    await new Promise(resolve => {
      signal.addEventListener('abort', resolve, {once:true});
    });
  }},
};
const dispose = await plugin.setup(ctx);
try {
  await hooks.get('prompt')({sessionID:'root-1'});
  // Bootstrap response is published only AFTER the real child has closed fd0.
  for (let i = 0; i < 8; i++) {
    await hooks.get('experimental.idle')({sessionID:'root-1'});
  }
  const pending = hooks.get('compaction')({sessionID:'root-1', messages:[]})
    .then(() => false, () => true);
  await new Promise(resolve => setTimeout(resolve, 100));
  if (!(await pending)) throw new Error('pending request was not refused');
  const started = Date.now();
  await hooks.get('prompt')({sessionID:'root-1'});
  if (Date.now() - started > 500) throw new Error('ordinary work stalled');
  let denied = false;
  try {
    await tool.execute({destination:'wiki/allowed/Preference.md', content:'{}'},
      {sessionID:'unknown-worker'});
  }
  catch { denied = true; }
  if (!denied) throw new Error('capture incorrectly available');
  console.log('ordinary-output;capture-unavailable');
} finally { await dispose(); }
""".replace("PLUGIN", json.dumps(plugin.as_uri()))
    result = subprocess.run(
        ["node", "--input-type=module", "-"],
        input=script,
        text=True,
        capture_output=True,
        timeout=12,
        env={"PATH": "/usr/bin:/bin", "OPENCODE_CONFIG_DIR": str(tmp_path)},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ordinary-output;capture-unavailable"
    assert "synthetic-private-diagnostic-marker" not in result.stdout + result.stderr


def test_actual_native_scheduler_exit_preserves_successful_ordinary_root_turns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fault only the independently selected fixture child, not production guards."""
    with automatic_runtime(tmp_path, monkeypatch) as (runtime, owner):
        bootstrap = runtime.directory / "config/background-bootstrap.json"
        selected = json.loads(bootstrap.read_text())
        source = Path(selected["scheduler"])
        source.write_text(
            "import sys\n"
            "sys.stderr.write('synthetic-private-diagnostic-marker\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n"
        )
        selected["scheduler_sha256"] = sha256(source.read_bytes()).hexdigest()
        bootstrap.write_text(json.dumps(selected))
        root_id = text_field(runtime.create_root("plan"), "id")
        for text in (
            "Ordinary work during scheduler failure",
            "Another ordinary turn without capture",
        ):
            runtime.completed_turn(root_id, text)
            wait_root_success(runtime, root_id, text)
        reader = owner.observe(root_id, Deadline.after(15))
        assert owner.status(reader, Deadline.after(15))["capture"] is False
        assert owner.checkpoint_status(reader, Deadline.after(15)) == ()
        assert owner.inspect(reader, Deadline.after(15)).jobs == ()
        assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
        actual = runtime.api(f"/api/session/{root_id}", deadline=Deadline.after(15))
        assert isinstance(actual, dict) and actual["location"] == {
            "directory": str(runtime.project)
        }


def test_actual_overflow_original_is_analyzed_and_applied_not_only_retained(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        prompts: list[dict[str, object]] = []
        attempts = 0
        source = owner.read.vault / "wiki/allowed/Source.md"
        revision = sha256(source.read_bytes()).hexdigest()

        def overflow(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            nonlocal attempts
            deadline.remaining()
            attempts += 1
            if attempts == 1:
                return ProviderReply(
                    status=400,
                    body={
                        "error": {
                            "message": "maximum context length exceeded",
                            "type": "context_length_exceeded",
                            "code": "context_length_exceeded",
                        }
                    },
                )
            return ProviderReply()

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            prompt = actual_prompt(request)
            if not tool_reply_count(request):
                prompts.append(prompt)
            if "overflow-original useful new evidence" in str(prompt["evidence"]):
                assert prompt["input_kind"] == "native-preloss-span"
                assert prompt["in_flight"] is True
                assert prompt["source_state"] == "observed-unconfirmed"
                plan = JobPlan(
                    str(prompt["logical_id"]),
                    (
                        PreferenceOperation(
                            NoteRef(str(prompt["anchor"])),
                            PreferenceChange(
                                "overflow-pref",
                                "writing",
                                "Prefer concise fictional examples.",
                                TaskFacts("writing"),
                                (
                                    Evidence(
                                        "Fictional interpreted source preference.",
                                        Citation(
                                            NoteRef("wiki/allowed/Source.md"),
                                            2,
                                            2,
                                            revision,
                                        ),
                                        "source",
                                    ),
                                ),
                            ),
                        ),
                    ),
                )
                canonical = canonical_job_payload(plan)
            else:
                canonical = str(prompt["empty_payload"])
            return one_tool(
                "memory_propose",
                {
                    "destination": str(prompt["anchor"]),
                    "content": canonical,
                },
            )(request, deadline)

        # The actual analysis prompt includes its original evidence marker. Match
        # the host task first, rather than misrouting that worker to primary overflow.
        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        runtime.scripts["overflow-original"] = overflow
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Continue ordinary overflow task.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        deadline = Deadline.after(15)
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {
                "text": "overflow-original useful new evidence",
            },
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                assert context[-1]["outcome"] == "succeeded"
                break
            time.sleep(min(0.02, deadline.remaining()))
        runtime.completed_turn(
            root_id, "Fresh bounded root evidence after original overflow"
        )
        deadline = Deadline.after(6)
        while not any(
            "overflow-original useful new evidence" in str(prompt["evidence"])
            for prompt in prompts
        ):
            assert deadline.expires_at > time.monotonic(), (
                "Retained original never reached an actual analysis provider payload"
            )
            time.sleep(0.02)
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )
        while not any(
            "Fresh bounded root evidence after original overflow"
            in str(prompt["evidence"])
            for prompt in prompts
        ):
            time.sleep(min(0.02, deadline.remaining()))
        original_prompts = [
            prompt
            for prompt in prompts
            if "overflow-original useful new evidence" in str(prompt["evidence"])
        ]
        assert len(original_prompts) == 1


def test_actual_manual_partial_span_new_only_is_independently_applied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        prompts: list[dict[str, object]] = []
        source = owner.read.vault / "wiki/allowed/Source.md"
        revision = sha256(source.read_bytes()).hexdigest()
        root_id = text_field(runtime.create_root("plan"), "id")

        def primary(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            # Admit real control during actual model work, before its final idle.
            runtime.api(f"/api/session/{root_id}/compact", {}, deadline=deadline)
            return ProviderReply()

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            prompt = actual_prompt(request)
            if not tool_reply_count(request):
                prompts.append(prompt)
            if "manual-original NEW useful source" not in str(prompt["evidence"]):
                return empty_analysis(request, deadline)
            assert "OLD already admitted evidence" not in str(prompt["evidence"])
            assert prompt["in_flight"] is True
            assert prompt["input_kind"] == "native-preloss-span"
            assert prompt["prior_input_refs"]
            canonical = canonical_job_payload(
                JobPlan(
                    str(prompt["logical_id"]),
                    (
                        PreferenceOperation(
                            NoteRef(str(prompt["anchor"])),
                            PreferenceChange(
                                "manual-pref",
                                "writing",
                                "Prefer concise fictional examples.",
                                TaskFacts("writing"),
                                (
                                    Evidence(
                                        "Fictional interpreted source preference.",
                                        Citation(
                                            NoteRef("wiki/allowed/Source.md"),
                                            2,
                                            2,
                                            revision,
                                        ),
                                        "source",
                                    ),
                                ),
                            ),
                        ),
                    ),
                )
            )
            return one_tool(
                "memory_propose",
                {"destination": str(prompt["anchor"]), "content": canonical},
            )(request, deadline)

        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        runtime.scripts["manual-original"] = primary
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Continue unchanged manual work.\n")
        )
        runtime.completed_turn(root_id, "OLD already admitted evidence")
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.status == "checked-no-change"
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {"text": "manual-original NEW useful source"},
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                assert context[-1]["outcome"] == "succeeded"
                assert (
                    context[0]["summary"]
                    == "## Objective\n- Continue unchanged manual work.\n"
                )
                break
            time.sleep(min(0.02, deadline.remaining()))
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        original = [
            prompt
            for prompt in prompts
            if "manual-original NEW useful source" in str(prompt["evidence"])
        ]
        assert len(original) == 1
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )
        runtime.completed_turn(
            root_id, "Later bounded root input after manual processing"
        )
        deadline = Deadline.after(15)
        while not any(
            "Later bounded root input after manual processing"
            in str(prompt["evidence"])
            for prompt in prompts
        ):
            time.sleep(min(0.02, deadline.remaining()))


def test_actual_manual_fully_covered_span_creates_no_duplicate_worker_or_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True) as (runtime, owner):
        preparations: list[AnalysisPreparation] = []
        original = owner.prepare_analysis

        def record(
            context: ServiceContext, checkpoint_id: str, deadline: Deadline
        ) -> AnalysisPreparation:
            result = original(context, checkpoint_id, deadline)
            preparations.append(result)
            return result

        monkeypatch.setattr(owner, "prepare_analysis", record)
        runtime.scripts["evidenced-memory-proposal-v1"] = empty_analysis
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Retain ordinary covered work.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        runtime.completed_turn(root_id, "Already independently analyzed OLD input")
        reader = owner.observe(root_id, Deadline.after(15))
        deadline = Deadline.after(15)
        while not any(
            item.status == "checked-no-change"
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        runtime.api(f"/api/session/{root_id}/compact", {}, deadline=deadline)
        while not any(item.status == "covered-by-input" for item in preparations):
            time.sleep(min(0.02, deadline.remaining()))
        covered = next(
            item for item in preparations if item.status == "covered-by-input"
        )
        assert covered.analysis is None and covered.prior_input_refs
        assert covered.input_kind == "native-preloss-span" and covered.in_flight
        sessions = runtime.api("/api/session", deadline=deadline)
        assert isinstance(sessions, list)
        assert (
            sum(
                isinstance(item, dict) and item.get("parentID") == root_id
                for item in sessions
            )
            == 1
        )
        inputs = owner.checkpoint_status(reader, deadline)
        assert (
            next(
                item for item in inputs if item.checkpoint_id == covered.checkpoint_id
            ).status
            == "checkpointed"
        )
        assert all(
            item.application_cursor == 0 and item.job_id is None for item in inputs
        )


def test_actual_automatic_bounded_original_reaches_worker_and_typed_application(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(
        tmp_path, monkeypatch, compaction=True, automatic=True, auto_buffer=8000
    ) as (runtime, owner):
        prompts: list[dict[str, object]] = []
        source = owner.read.vault / "wiki/allowed/Source.md"
        revision = sha256(source.read_bytes()).hexdigest()

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            prompt = actual_prompt(request)
            if not tool_reply_count(request):
                prompts.append(prompt)
            if "auto-original useful source" not in str(prompt["evidence"]):
                return empty_analysis(request, deadline)
            assert prompt["input_kind"] == "native-preloss-span"
            assert prompt["in_flight"] is True
            canonical = canonical_job_payload(
                JobPlan(
                    str(prompt["logical_id"]),
                    (
                        PreferenceOperation(
                            NoteRef(str(prompt["anchor"])),
                            PreferenceChange(
                                "auto-pref",
                                "writing",
                                "Prefer concise fictional examples.",
                                TaskFacts("writing"),
                                (
                                    Evidence(
                                        "Fictional interpreted source preference.",
                                        Citation(
                                            NoteRef("wiki/allowed/Source.md"),
                                            2,
                                            2,
                                            revision,
                                        ),
                                        "source",
                                    ),
                                ),
                            ),
                        ),
                    ),
                )
            )
            return one_tool(
                "memory_propose",
                {"destination": str(prompt["anchor"]), "content": canonical},
            )(request, deadline)

        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Continue short automatic work.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        deadline = Deadline.after(15)
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {
                "text": "auto-original useful source "
                + "Fictional bounded evidence. " * 60,
            },
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                assert context[-1]["outcome"] == "succeeded"
                assert (
                    context[0]["summary"]
                    == "## Objective\n- Continue short automatic work.\n"
                )
                break
            time.sleep(min(0.02, deadline.remaining()))
        reader = owner.observe(root_id, deadline)
        while not any(
            item.application_cursor == 1
            for item in owner.checkpoint_status(reader, deadline)
        ):
            time.sleep(min(0.02, deadline.remaining()))
        assert (
            len(
                [
                    prompt
                    for prompt in prompts
                    if "auto-original useful source" in str(prompt["evidence"])
                ]
            )
            == 1
        )
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )


def test_actual_automatic_oversize_preloss_pending_does_not_starve_later_bounded_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with automatic_runtime(tmp_path, monkeypatch, compaction=True, automatic=True) as (
        runtime,
        owner,
    ):
        preparations: list[AnalysisPreparation] = []
        prompts: list[dict[str, object]] = []
        original = owner.prepare_analysis

        def record(
            context: ServiceContext, checkpoint_id: str, deadline: Deadline
        ) -> AnalysisPreparation:
            result = original(context, checkpoint_id, deadline)
            preparations.append(result)
            return result

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            if not tool_reply_count(request):
                prompts.append(actual_prompt(request))
            return empty_analysis(request, deadline)

        monkeypatch.setattr(owner, "prepare_analysis", record)
        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Continue bounded automatic task.\n")
        )
        root_id = text_field(runtime.create_root("plan"), "id")
        deadline = Deadline.after(15)
        runtime.api(
            f"/api/session/{root_id}/prompt",
            {"text": "auto-original-marker " + "Fictional bounded evidence. " * 330},
            deadline=deadline,
        )
        while True:
            context = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(context, list)
            if (
                context
                and isinstance(context[0], dict)
                and context[0].get("type") == "compaction"
                and isinstance(context[-1], dict)
                and context[-1].get("type") == "idle"
            ):
                assert context[-1]["outcome"] == "succeeded"
                assert (
                    context[0]["summary"]
                    == "## Objective\n- Continue bounded automatic task.\n"
                )
                break
            time.sleep(min(0.02, deadline.remaining()))
        while not any(item.reason == "prompt-oversize" for item in preparations):
            time.sleep(min(0.02, deadline.remaining()))
        pending = next(
            item for item in preparations if item.reason == "prompt-oversize"
        )
        assert pending.analysis is None and pending.status == "pending"
        assert pending.input_kind == "native-preloss-span" and pending.in_flight
        runtime.completed_turn(
            root_id, "Later bounded root input after oversized preloss"
        )
        deadline = Deadline.after(15)
        while not any(
            "Later bounded root input after oversized preloss"
            in str(prompt["evidence"])
            for prompt in prompts
        ):
            time.sleep(min(0.02, deadline.remaining()))
        assert not any(
            "auto-original-marker" in str(prompt["evidence"]) for prompt in prompts
        )
        reader = owner.observe(root_id, deadline)
        inputs = owner.checkpoint_status(reader, deadline)
        assert (
            next(
                item for item in inputs if item.checkpoint_id == pending.checkpoint_id
            ).status
            == "checkpointed"
        )
        assert all(
            item.application_cursor == 0 and item.job_id is None for item in inputs
        )
