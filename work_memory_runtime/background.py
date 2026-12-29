"""Bounded host scheduler using only the fixed service HTTP protocol.

The Node plugin owns actual native hooks and submission assertions. This process
owns coalescing and analysis/application scheduling, never grants, proofs or notes.
Its stdio is a private host pipe, not an RPC exposed to models. No fixture imports.
"""

import http.client
import json
import os
import queue
import stat
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, RLock, Thread
from typing import Self, cast
from urllib.parse import urlsplit


class SchedulerUnavailable(ValueError):
    """Bounded admission refused; retained service inputs/jobs are not erased."""


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise SchedulerUnavailable("Closed object required")
    return cast(dict[str, object], value)


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SchedulerUnavailable("Duplicate field")
        result[key] = value
    return result


def _text(value: object, bound: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value.encode()) > bound:
        raise SchedulerUnavailable("Bounded selector required")
    return value


class HostClient:
    """Fixed protected descriptor client. No configurable URL/callback bridge."""

    def __init__(self, descriptor: Path) -> None:
        """Retain descriptor path; return None. Validation happens before requests."""
        self.path = descriptor
        self.identity: tuple[int, int] | None = None

    def request(self, command: str, **fields: object) -> dict[str, object]:
        """Call a closed HOST command and return bounded JSON.

        command/fields are scheduler-owned selectors, never controls/proofs. Unsafe
        descriptors, HTTP denial, invalid JSON, bounds and timeouts raise ValueError
        or transport errors. Each call rechecks descriptor identity/mode/ownership.
        """
        if command not in {
            "observe",
            "enable-configured",
            "capture-context",
            "checkpoint",
            "create-analysis",
            "prepare-analysis",
            "prepared-analysis",
            "prompt-analysis",
            "complete-analysis",
            "expire-analysis",
            "analysis-acceptance",
            "apply",
            "job-status",
            "checkpoint-status",
            "status",
            "project-read",
            "preloss",
            "rebase-compacted",
        }:
            raise SchedulerUnavailable("Unsupported host command")
        path = self.path
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or any(item.is_symlink() for item in (path, *path.parents))
        ):
            raise SchedulerUnavailable("Private canonical descriptor required")
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_size > 16384
            or stat.S_IMODE(path.parent.stat().st_mode) != 0o700
        ):
            raise SchedulerUnavailable("Private descriptor ownership required")
        identity = info.st_dev, info.st_ino
        if self.identity is not None and identity != self.identity:
            raise SchedulerUnavailable("Service descriptor replaced")
        self.identity = identity
        wrapper = _object(json.loads(path.read_bytes(), object_pairs_hook=_pairs))
        data = _object(wrapper.get("data"))
        if (
            set(data)
            != {"version", "endpoint", "host_token", "control_token", "proposal_token"}
            or data["version"] != 1
        ):
            raise SchedulerUnavailable("Fixed service descriptor required")
        endpoint = urlsplit(_text(data["endpoint"]))
        if (
            endpoint.scheme != "http"
            or endpoint.hostname != "127.0.0.1"
            or endpoint.port is None
            or endpoint.path not in ("", "/")
            or endpoint.username
            or endpoint.password
            or endpoint.query
            or endpoint.fragment
        ):
            raise SchedulerUnavailable("Fixed loopback service required")
        token = _text(data["host_token"])
        raw = json.dumps({"command": command, **fields}, allow_nan=False).encode()
        if len(raw) > 16384:
            raise SchedulerUnavailable("Host request exceeds16KiB; no truncation")
        client = http.client.HTTPConnection("127.0.0.1", endpoint.port, timeout=3)
        try:
            client.request(
                "POST",
                "/host",
                raw,
                {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
            )
            reply = client.getresponse()
            body = reply.read(131073)
            if reply.status != 200 or len(body) > 131072:
                raise SchedulerUnavailable("Host command refused or response overflow")
            return _object(json.loads(body, object_pairs_hook=_pairs))
        finally:
            client.close()


@dataclass
class _Analysis:
    token: str
    worker: str
    checkpoint: str
    expires: float
    ready: bool = False
    next_check: float = 0


@dataclass
class _Root:
    context: str
    handoff: bool = False
    stage: str = "ready"
    checkpoint: str | None = None
    successor: str | None = None
    observe_pending: bool = False
    active: _Analysis | None = None
    span: str | None = None
    span_checkpoint: str | None = None
    span_pending: str | None = None
    writer: Future[dict[str, object]] | None = None
    cursor: int = 0
    notices: int = 0
    blocked: bool = False
    admitted: set[str] = field(default_factory=set)
    application_checkpoint: str | None = None
    writer_checkpoint: str | None = None
    input_scheduling: dict[str, dict[str, object]] = field(default_factory=dict)


class BackgroundScheduler:
    """One analysis and one admitted successor per actual opaque root context."""

    def __init__(
        self,
        descriptor: Path,
        *,
        max_roots: int = 32,
        analysis_timeout: float = 300,
    ) -> None:
        """Configure fixed descriptor/bounds, returning None without I/O.

        max_roots is1..256; analysis_timeout is1..300 seconds. Invalid bounds raise
        ValueError. Capacity refuses rather than evicting/truncating/backfilling.
        """
        if (
            type(max_roots) is not int
            or not 1 <= max_roots <= 256
            or not 1 <= analysis_timeout <= 300
        ):
            raise ValueError("Invalid scheduler bounds")
        self.host = HostClient(descriptor)
        self._max_roots = max_roots
        self._timeout = analysis_timeout
        self._roots: dict[str, _Root] = {}
        self._sessions: dict[str, str] = {}
        self._input: queue.Queue[dict[str, object]] = queue.Queue(128)
        self._output: queue.Queue[dict[str, object]] = queue.Queue(128)
        self._lock = RLock()
        self._stop = Event()
        self._thread: Thread | None = None
        self._writers = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="memory-apply"
        )

    def __enter__(self) -> Self:
        """Start private scheduler; return self. Duplicate start raises ValueError."""
        if self._thread is not None:
            raise ValueError("Scheduler already started")
        self._thread = Thread(target=self._run, name="memory-scheduler", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        """Stop scheduling, retaining durable state; cleanup timeout propagates."""
        self.close()

    def close(self) -> None:
        """Stop this host process's scheduling; return None, never delete/cancel notes.

        Outstanding bounded HTTP work may finish; current service controls still
        govern application. TimeoutError reports an unjoined scheduler thread.
        """
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=8)
            if self._thread.is_alive():
                raise TimeoutError("Scheduler shutdown expired")
        self._writers.shutdown(wait=True, cancel_futures=True)

    def submit(self, event: dict[str, object]) -> None:
        """Submit closed host event without waiting for analysis/application.

        event comes from native plugin/private pipe. Invalid fields, closed owner
        and capacity raise ValueError. Idle is opportunity only, with no I/O.
        """
        shapes = {
            "idle": {"event", "session_id"},
            "succeeded": {"event", "session_id"},
            "bootstrap": {"event", "session_id", "request_id"},
            "registration-ready": {"event", "worker_id"},
            "preloss": {
                "event",
                "session_id",
                "request_id",
                "request_ids",
                "request_messages",
            },
            "compacted": {"event", "session_id"},
            "status": {"event", "session_id", "request_id"},
        }
        name = _text(event.get("event"))
        if name not in shapes or set(event) != shapes[name] or self._stop.is_set():
            raise SchedulerUnavailable("Invalid or closed scheduler event")
        selector = "worker_id" if name == "registration-ready" else "session_id"
        _text(event.get(selector), 256)
        if "request_id" in event:
            _text(event["request_id"], 128)
        if name == "idle":
            with self._lock:
                root = self._selected(str(event["session_id"]))
                if root is not None:
                    root.notices += 1
            return
        try:
            self._input.put_nowait(dict(event))
        except queue.Full as error:
            raise SchedulerUnavailable(
                "Scheduler event capacity; no eviction"
            ) from error

    def receive(self, *, timeout: float) -> dict[str, object]:
        """Return next private host response within timeout; queue.Empty propagates."""
        return self._output.get(timeout=timeout)

    def status(self, session_id: str) -> dict[str, object]:
        """Return bounded public scheduling state, not grants/provenance/notes.

        session_id is selector only. Applied cursor is copied only from genuine
        service job result carrying durable file receipts. Returns unregistered
        for unknown selectors. No native or vault I/O occurs.
        """
        with self._lock:
            root = self._selected(session_id)
            if root is None:
                return {"stage": "unregistered"}
            return {
                "stage": root.stage,
                "checkpoint_id": root.checkpoint,
                "application_cursor": root.cursor,
                "application_checkpoint_id": root.application_checkpoint,
                "analysis_active": root.active is not None,
                "successor": root.successor is not None,
                "preloss_pending": root.span_pending is not None,
                "input_scheduling": dict(root.input_scheduling),
                "observation_pending": root.observe_pending,
                "idle_opportunities": root.notices,
            }

    def _emit(self, value: dict[str, object]) -> None:
        try:
            self._output.put_nowait(value)
        except queue.Full as error:
            self._stop.set()
            raise SchedulerUnavailable("Host response capacity; stopped") from error

    def _selected(self, session_id: str) -> _Root | None:
        return self._roots.get(self._sessions.get(session_id, ""))

    def _current_root(self, session: str, root: _Root) -> _Root | None:
        """Adopt a fresh controller-selected registration; never replay old work."""
        result = self.host.request("capture-context", context=root.context)
        if result == {"status": "capture-off"}:
            with self._lock:
                self._roots[root.context] = _Root(
                    root.context, handoff=True, stage="capture-off", blocked=True
                )
            return None
        if result.get("status") != "active":
            raise SchedulerUnavailable("Current capture context required")
        context = _text(result.get("context"))
        if context == root.context:
            return root
        if context in self._roots:
            raise SchedulerUnavailable("Capture context already selected")
        replacement = _Root(context, handoff=True)
        with self._lock:
            self._roots[context] = replacement
            self._sessions[session] = context
            del self._roots[root.context]
        return replacement

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event = self._input.get(timeout=0.025)
            except queue.Empty:
                event = None
            if event is not None:
                try:
                    self._event(event)
                except (OSError, ValueError, TimeoutError, http.client.HTTPException):
                    root = self._selected(str(event.get("session_id")))
                    if root is not None:
                        root.stage = "pending"
                    if "request_id" in event:
                        self._emit(
                            {
                                "event": "response",
                                "request_id": event["request_id"],
                                "status": "refused",
                            }
                        )
            for root in tuple(self._roots.values()):
                try:
                    self._progress(root)
                except (OSError, ValueError, TimeoutError, http.client.HTTPException):
                    root.stage = "pending"
                    root.blocked = True
                    root.observe_pending = False

    def _event(self, event: dict[str, object]) -> None:
        name = event["event"]
        session = str(event.get("session_id", ""))
        if name == "registration-ready":
            for root in self._roots.values():
                analysis = root.active
                if (
                    analysis is not None
                    and analysis.worker == event["worker_id"]
                    and not analysis.ready
                ):
                    # Mark BEFORE request: uncertain prompt admission never retries.
                    analysis.ready = True
                    try:
                        self.host.request("prompt-analysis", analysis=analysis.token)
                    except (OSError, ValueError, http.client.HTTPException):
                        root.stage = "pending"
                        root.blocked = True
                        raise
                    root.stage = "analyzing"
                    return
            raise SchedulerUnavailable("Unknown/already prompted worker")
        if name == "bootstrap":
            if len(self._roots) >= self._max_roots:
                raise SchedulerUnavailable("Root capacity")
            # Each bootstrap independently observes/selects. Native ID is no grant.
            observed = self.host.request("observe", session_id=session)
            context = _text(observed.get("context"))
            try:
                enabled = self.host.request("enable-configured", context=context)
                handoff = enabled.get("handoff") is True
            except (OSError, http.client.HTTPException) as error:
                # A lost reply can follow a completed registration. Only recover
                # the exact current registration; never try to enable again.
                if self._stop.is_set():
                    raise
                registered = self.host.request("capture-context", context=context)
                if registered != {"status": "active", "context": context}:
                    raise SchedulerUnavailable(
                        "Exact active registration required"
                    ) from error
                handoff = True
            previous = self._selected(session)
            if previous is not None:
                previous.observe_pending = False
            self._roots[context] = _Root(context, handoff=handoff)
            self._sessions[session] = context
            self._emit(
                {
                    "event": "response",
                    "request_id": event["request_id"],
                    "status": "ready",
                }
            )
            return
        root = self._selected(session)
        if root is not None and root.handoff and name in ("succeeded", "preloss"):
            root = self._current_root(session, root)
            if root is None:
                if name == "preloss":
                    self._emit(
                        {
                            "event": "response",
                            "request_id": event["request_id"],
                            "status": "capture-off",
                        }
                    )
                return
        if name == "status":
            self._emit(
                {
                    "event": "response",
                    "request_id": event["request_id"],
                    **self.status(session),
                }
            )
        elif root is not None:
            if name == "succeeded":
                root.observe_pending = True
            elif name == "preloss":
                state = self.host.request("status", context=root.context)
                if state.get("capture") is False:
                    self._emit(
                        {
                            "event": "response",
                            "request_id": event["request_id"],
                            "status": "capture-off",
                        }
                    )
                    return
                admitted = self.host.request(
                    "preloss",
                    context=root.context,
                    request_ids=event["request_ids"],
                    request_messages=event["request_messages"],
                )
                root.span = _text(admitted.get("span_handle"))
                checkpoint = _object(admitted.get("checkpoint"))
                if checkpoint.get("durable") is not True:
                    raise SchedulerUnavailable("Durable pre-loss input ACK required")
                identity = _text(checkpoint.get("checkpoint_id"))
                root.span_checkpoint = identity
                if identity not in root.admitted:
                    if len(root.admitted) >= 512 or root.span_pending is not None:
                        raise SchedulerUnavailable("Pre-loss scheduling capacity")
                    root.admitted.add(identity)
                    root.span_pending = identity
                    root.checkpoint = identity
                self._emit(
                    {
                        "event": "response",
                        "request_id": event["request_id"],
                        "status": "checkpointed-preloss-input",
                    }
                )
            elif name == "compacted" and root.span is not None:
                self.host.request(
                    "rebase-compacted", context=root.context, span_handle=root.span
                )
                root.span = None
                root.observe_pending = True
        elif "request_id" in event:
            raise SchedulerUnavailable("Unregistered root")

    def _recover_analysis(
        self,
        root: _Root,
        analysis: _Analysis,
        *,
        allow_collected: bool,
        allow_uncollected: bool = False,
    ) -> dict[str, object]:
        """Look up only the exact live handoff or unstarted durable acceptance."""
        if self._stop.is_set() or time.monotonic() >= analysis.expires:
            raise SchedulerUnavailable("Analysis recovery window closed")
        selector = {"uncollected": True} if allow_uncollected else {}
        result = self.host.request(
            "analysis-acceptance",
            context=root.context,
            analysis=analysis.token,
            **selector,
        )
        if (
            self._stop.is_set()
            or time.monotonic() >= analysis.expires
            or result.get("checkpoint_id") != analysis.checkpoint
        ):
            raise SchedulerUnavailable("Exact current analysis recovery required")
        job = result.get("job")
        if allow_uncollected and result.get("status") == "not-ready" and job is None:
            return result
        if allow_collected and result.get("status") == "collected" and job is None:
            return result
        if (
            result.get("status") != "accepted"
            or not isinstance(job, dict)
            or job.get("accepted") is not True
            or type(job.get("cursor")) is not int
            or job["cursor"] != 0
        ):
            raise SchedulerUnavailable("Exact unstarted acceptance required")
        return result

    def _complete_analysis(self, root: _Root, analysis: _Analysis) -> dict[str, object]:
        """Collect and accept with separate budgets; never replay attempted writes."""
        try:
            result = self.host.request(
                "complete-analysis", analysis=analysis.token, stage="collect"
            )
        except (OSError, ValueError, http.client.HTTPException) as error:
            result = self._recover_analysis(
                root,
                analysis,
                allow_collected=True,
                allow_uncollected=isinstance(
                    error, (OSError, http.client.HTTPException)
                ),
            )
        if result.get("status") != "collected":
            return result
        if (
            result.get("checkpoint_id") != analysis.checkpoint
            or result.get("job") is not None
            or self._stop.is_set()
            or time.monotonic() >= analysis.expires
        ):
            raise SchedulerUnavailable("Exact live collection required")
        try:
            return self.host.request(
                "complete-analysis", analysis=analysis.token, stage="accept"
            )
        except (OSError, ValueError, http.client.HTTPException):
            return self._recover_analysis(root, analysis, allow_collected=False)

    def _progress(self, root: _Root) -> None:
        if root.blocked:
            return
        now = time.monotonic()
        if root.writer is not None and root.writer.done():
            result = root.writer.result()
            root.writer = None
            root.stage = str(result.get("status", "pending"))
            files = result.get("files")
            cursor = result.get("cursor")
            if (
                type(cursor) is int
                and cursor > 0
                and isinstance(files, list)
                and len(files) == cursor
                and all(
                    isinstance(item, dict)
                    and set(item)
                    == {"ref", "old_revision", "new_revision", "activity_ids"}
                    and isinstance(item["ref"], dict)
                    and isinstance(item["new_revision"], str)
                    and len(item["new_revision"]) == 64
                    and isinstance(item["activity_ids"], list)
                    and item["activity_ids"]
                    for item in files
                )
            ):
                root.cursor = cursor
                root.application_checkpoint = root.writer_checkpoint
            elif root.stage == "applied":
                root.stage = "pending-receipt"
        analysis = root.active
        if analysis is not None:
            if now >= analysis.expires:
                if now < analysis.next_check:
                    return
                analysis.next_check = now + 0.5
                try:
                    result = self.host.request(
                        "expire-analysis", context=root.context, analysis=analysis.token
                    )
                except (OSError, ValueError, http.client.HTTPException):
                    # Retry only this idempotent settlement, never prompt/accept.
                    root.stage = "timeout-unconfirmed"
                    return
                if result.get("checkpoint_id") != analysis.checkpoint or result.get(
                    "status"
                ) not in ("timed-out", "checked-no-change", "accepted"):
                    root.stage = "timeout-unconfirmed"
                    return
                if result["status"] == "accepted":
                    job = _object(result.get("job"))
                    if (
                        job.get("accepted") is not True
                        or type(job.get("cursor")) is not int
                    ):
                        root.stage = "timeout-unconfirmed"
                        return
                    # Preserve accepted jobs; expiration never retries application.
                    # Normal acceptance recovery owns the unstarted-write proof.
                root.active = None
                root.stage = (
                    "pending-timeout"
                    if result["status"] == "timed-out"
                    else str(result["status"])
                )
            elif analysis.ready and now >= analysis.next_check:
                analysis.next_check = now + 0.1
                try:
                    result = self._complete_analysis(root, analysis)
                except (OSError, ValueError, http.client.HTTPException):
                    if time.monotonic() >= analysis.expires:
                        # A bounded collection/recovery call can cross the deadline.
                        # Settle it on the next pass rather than blocking forever.
                        return
                    raise
                state = result.get("status")
                if state != "not-ready":
                    root.active = None
                    root.stage = str(state)
                    job = result.get("job")
                    if (
                        state == "accepted"
                        and isinstance(job, dict)
                        and job.get("accepted") is True
                    ):
                        job_id = _text(job.get("job_id"))
                        if root.writer is not None:
                            # Accepted input remains durable/pending, never overwritten.
                            root.stage = "accepted-pending"
                        else:
                            root.stage = "applying"
                            root.writer_checkpoint = analysis.checkpoint
                            root.writer = self._writers.submit(
                                self.host.request,
                                "apply",
                                context=root.context,
                                job_id=job_id,
                            )
        if (
            root.active is None
            and root.writer is None
            and root.span_pending is not None
        ):
            checkpoint = root.span_pending
            root.span_pending = None
            self._start_analysis(root, checkpoint)
        if root.active is None and root.writer is None and root.successor is not None:
            checkpoint = root.successor
            root.successor = None
            self._start_analysis(root, checkpoint)
        if root.observe_pending and root.successor is None:
            root.observe_pending = False
            ack = self.host.request("checkpoint", context=root.context)
            root.observe_pending = ack.get("more_batches") is True
            checkpoint = ack.get("checkpoint_id")
            if checkpoint is not None:
                root.checkpoint = _text(checkpoint)
                if root.checkpoint in root.admitted:
                    return
                if len(root.admitted) >= 512:
                    raise SchedulerUnavailable("Retained input identity capacity")
                root.admitted.add(root.checkpoint)
                if ack.get("status") == "checkpointed":
                    if root.active is None and root.writer is None:
                        self._start_analysis(root, root.checkpoint)
                    else:
                        root.successor = root.checkpoint
                elif ack.get("status") == "checked-no-change":
                    if root.active is None:
                        root.stage = "checked-no-change"

    def _start_analysis(self, root: _Root, checkpoint: str) -> None:
        try:
            result = self.host.request(
                "prepare-analysis", context=root.context, checkpoint_id=checkpoint
            )
        except (OSError, http.client.HTTPException):
            # Preparation can have finished before its reply was lost. Only recover
            # the same unprompted worker; never create another or replay a prompt.
            if self._stop.is_set():
                raise
            result = self.host.request(
                "prepared-analysis", context=root.context, checkpoint_id=checkpoint
            )
        if result.get("checkpoint_id") != checkpoint or result.get("status") not in {
            "prepared",
            "pending",
            "covered-by-input",
        }:
            raise SchedulerUnavailable("Exact prepared input result required")
        root.input_scheduling[checkpoint] = {
            key: result.get(key)
            for key in (
                "status",
                "reason",
                "input_kind",
                "in_flight",
                "prior_input_refs",
            )
        }
        if result["status"] != "prepared":
            # Deterministic preparation has attempted no native prompt. This input
            # remains pending/covered; later bounded items can still be scheduled.
            root.stage = str(result["status"])
            return
        root.active = _Analysis(
            _text(result.get("analysis")),
            _text(result.get("worker_id")),
            checkpoint,
            time.monotonic() + self._timeout,
        )
        root.stage = "registration-pending"
        self._emit({"event": "registration", **result})


def main() -> None:
    """Run fixed private stdio protocol for descriptor argv[1]; return None.

    No shell, arbitrary command or model admin operations. Invalid/oversize input
    stops the process. JSON/transport/cleanup failures propagate with safe text only.
    """
    if len(sys.argv) != 2:
        raise SchedulerUnavailable("Fixed descriptor argument required")
    with BackgroundScheduler(Path(sys.argv[1])) as scheduler:

        def publish() -> None:
            while not scheduler._stop.is_set():
                try:
                    response = scheduler.receive(timeout=0.1)
                except queue.Empty:
                    continue
                sys.stdout.write(json.dumps(response, allow_nan=False) + "\n")
                sys.stdout.flush()

        publisher = Thread(target=publish, name="memory-host-pipe", daemon=True)
        publisher.start()
        for line in sys.stdin:
            if len(line.encode()) > 65536:
                raise SchedulerUnavailable("Host pipe input overflow")
            scheduler.submit(_object(json.loads(line, object_pairs_hook=_pairs)))
        scheduler.close()
        publisher.join(timeout=1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TimeoutError, http.client.HTTPException):
        sys.stderr.write(
            "Memory scheduler unavailable; retained input/job state unchanged.\n"
        )
        sys.exit(1)
