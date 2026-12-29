"""Public predicates and attested stock OpenCode Full TUI regressions."""

import base64
import fcntl
import json
import os
import pty
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta, tzinfo
from hashlib import sha256
from pathlib import Path
from threading import Event
from typing import Self
from zoneinfo import ZoneInfo

import pytest
from test_native_capture import CANDIDATE, CANDIDATE_BINARY

from work_memory_runtime import capture_service as service_clock
from work_memory_runtime import deployment_config as release_module
from work_memory_runtime import native_capture as native_module
from work_memory_runtime.capture_authority import CaptureAuthority, CaptureDenied
from work_memory_runtime.capture_service import (
    CaptureService,
    ClientDeliveryPolicy,
    ServiceContext,
)
from work_memory_runtime.memory import NoteRef, ReadAccess, Router, TaskFacts
from work_memory_runtime.memory.publication import _draft_topic
from work_memory_runtime.native_capture import (
    NativeAccess,
    NativeOrigin,
    NativeRuntimeProfile,
)
from work_memory_runtime.preparation import prepare
from work_memory_runtime.support import Deadline, JSONValue, ProviderReply
from work_memory_runtime.worker_runtime import (
    object_list,
    object_value,
    start_runtime,
    text_field,
)

OBSOLETE_225 = Path(
    "/tmp/opencode/vault-spec-1/pinned-runtime-2.2.5/opencode-recovered"
)
UNKNOWN_LABEL = "Memory: unknown | Capture: unknown | Pause: unknown"
UNAVAILABLE_LABEL = "Memory: unavailable | Capture: unknown | Pause: unknown"
REQUEST_UNAVAILABLE = "Request unavailable; check service and work routing."
CLIENT_UNAVAILABLE = "Client unavailable; check service setup."
AVAILABLE_OFF_LABEL = "Memory: available | Capture: off | Pause: no"


@pytest.fixture
def tui_fixture(tmp_path: Path) -> tuple[Path, Path]:
    """Return isolated Bun/module directory; skip if private dependencies absent."""
    configured = os.environ.get("WORK_MEMORY_TUI_FIXTURE")
    opentui = CANDIDATE.family.rsplit("-", 1)[-1]
    if not configured:
        pytest.skip(
            f"set WORK_MEMORY_TUI_FIXTURE to isolated OpenTUI {opentui} fixture"
        )
    fixture = Path(configured).resolve(strict=True)
    for name in ("core", "solid"):
        manifest = fixture / "node_modules" / "@opentui" / name / "package.json"
        if json.loads(manifest.read_text())["version"] != opentui:
            pytest.fail(f"OpenCode {CANDIDATE.version} requires OpenTUI {opentui}")
    bun = fixture / "node_modules/.bin/bun"
    if not bun.is_file():
        pytest.fail("private fixture has no Bun executable")
    (tmp_path / "node_modules").symlink_to(fixture / "node_modules", True)
    production = Path(__file__).parent.parent / "background/capture-client/tui.tsx"
    shutil.copyfile(production, tmp_path / "tui.tsx")
    return bun, tmp_path


def run_tui(tui_fixture: tuple[Path, Path], script: str) -> str:
    """Run public predicate script; return stdout or raise on native/test failure."""
    bun, directory = tui_fixture
    source = directory / "case.tsx"
    source.write_text(script)
    result = subprocess.run(
        [str(bun), "--preload", "@opentui/solid/preload", str(source)],
        cwd=directory,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_topic_draft_never_uses_a_clipped_conclusion_as_a_title() -> None:
    conclusion = "The marker changed after restarting the synthetic runner."
    assert _draft_topic((conclusion,), "New session - 2026-12-02") is None
    assert _draft_topic((conclusion,), "Unrelated packaging work") is None
    draft = _draft_topic(
        (f"{conclusion}\n\n{'Overlong evidence. ' * 150}",), "Runner restart marker"
    )
    assert draft is not None
    assert draft.topic == "Runner restart marker" and draft.quote == conclusion
    assert draft.omitted and not draft.details


def test_pending_capture_view_distinguishes_saved_and_remaining_paths(
    tui_fixture: tuple[Path, Path],
) -> None:
    output = run_tui(
        tui_fixture,
        r"""
import assert from "node:assert/strict";
import {pendingCaptureJobs} from "./tui.tsx";
const reply = {status: "listed", paused: true, jobs: [{
  job_id: "a".repeat(64), saved: ["dev/daily/2026-11-05.md"],
  remaining: ["dev/projects/Fixture.md"],
}]};
const {paused, jobs} = pendingCaptureJobs(reply);
assert.equal(paused, true);
assert.equal(jobs[0].id, reply.jobs[0].job_id);
assert.match(jobs[0].detail, /Saved: dev\/daily\/2026-11-05\.md/);
assert.match(jobs[0].detail, /Remaining: dev\/projects\/Fixture\.md/);
assert.throws(() => pendingCaptureJobs({...reply, jobs: [{...reply.jobs[0],
  remaining: ["/private/not-a-vault-path"],
}]}));
console.log("scoped-progress-ok");
""",
    )
    assert "scoped-progress-ok" in output


def test_literal_cells_require_exact_source_rectangle(
    tui_fixture: tuple[Path, Path],
) -> None:
    """Actual native final cells must match the retained row, not text elsewhere."""
    output = run_tui(
        tui_fixture,
        r"""
import assert from "node:assert/strict";
import {TextRenderable} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {verifyLiteralCells} from "./tui.tsx";
const test = await createTestRenderer({width: 40, height: 8});
try {
  const row = new TextRenderable(test.renderer, {
    id: "literal", content: "  [[Synthetic]] job_7 pending  ",
    width: 38, height: 1, wrapMode: "none", fg: "#ffffff", bg: "#000000",
  });
  test.renderer.root.add(row);
  await test.renderOnce();
  assert.equal(verifyLiteralCells(test.renderer, [row], row.plainText), true);
  assert.equal(verifyLiteralCells(test.renderer, [row],
    "[[Synthetic]] job_7 pending"), false);
  assert.equal(verifyLiteralCells(test.renderer, [row], "other"), false);
  row.visible = false;
  assert.equal(verifyLiteralCells(test.renderer, [row], row.plainText), false);
  console.log("native-literal-ok");
} finally { await test.dispose(); }
""",
    )
    assert "native-literal-ok" in output


def test_memory_renderer_never_observes_terminal_delivery(
    tui_fixture: tuple[Path, Path],
) -> None:
    """A real native memory renderer is not a host terminal output destination."""
    output = run_tui(
        tui_fixture,
        r"""
import assert from "node:assert/strict";
import {TextRenderable} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {FrameDeliveryObserver} from "./tui.tsx";
const test = await createTestRenderer({width: 40, height: 8});
let observed = 0;
const row = new TextRenderable(test.renderer, {
  content: "pending", width: 38, height: 1, wrapMode: "none",
  fg: "#ffffff", bg: "#000000",
});
test.renderer.root.add(row);
const observer = new FrameDeliveryObserver(test.renderer, () => ({
  root: "synthetic-root", session: "synthetic-root", selected: true,
  generation: 1, connected: true, summary: "pending", rows: [row],
}), () => { observed++; });
try {
  await test.renderOnce();
  await test.renderer.nativeScene.driver.idle();
  assert.equal(observed, 0);
  console.log("memory-denied");
} finally { observer.dispose(); await test.dispose(); }
""",
    )
    assert "memory-denied" in output


@pytest.mark.parametrize("destroy_first", [False, True])
def test_observer_release_uncertainty_survives_repeated_disposal(
    tui_fixture: tuple[Path, Path], destroy_first: bool
) -> None:
    """A real native observer cannot turn a failed release into later success."""
    script = r"""
import assert from "node:assert/strict";
import {CliRenderEvents} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {FrameDeliveryObserver} from "./tui.tsx";
const test = await createTestRenderer({width: 40, height: 8});
let failed = false, removedHook = false;
const renderer = new Proxy(test.renderer, {get(target, key) {
  if(key === "off") return (event, handler) => {
    if(event === CliRenderEvents.FOCUS && !failed) {
      failed = true; throw new Error("synthetic-private release detail");
    }
    return target.off(event, handler);
  };
  if(key === "removePostProcessFn") return fn => {
    removedHook = true; return target.removePostProcessFn(fn);
  };
  const value = target[key];
  return typeof value === "function" ? value.bind(target) : value;
}});
const observer = new FrameDeliveryObserver(renderer, () => undefined, () => {
  throw new Error("no delivery allowed");
});
try {
  if(DESTROY_FIRST) await test.dispose();
  else assert.throws(() => observer.dispose(), /Native observer cleanup uncertain/);
  assert.equal(failed, true);
  assert.equal(removedHook, true);
  assert.throws(() => observer.dispose(), /Native observer cleanup uncertain/);
  assert.throws(() => observer.dispose(), /Native observer cleanup uncertain/);
  assert.equal(observer.lastObservation, undefined);
  console.log("persistent-cleanup-uncertainty");
} finally { await test.dispose(); }
"""
    output = run_tui(
        tui_fixture, script.replace("DESTROY_FIRST", json.dumps(destroy_first))
    )
    assert "persistent-cleanup-uncertainty" in output


@pytest.mark.parametrize("summary", ["two\n\n  rows  \n", "界 e\u0301 👩‍💻", "a  b"])
def test_native_literal_unicode_and_newlines_are_not_normalized(
    tui_fixture: tuple[Path, Path], summary: str
) -> None:
    """Preserve source spaces/newlines/graphemes through native span decoding."""
    script = r"""
import assert from "node:assert/strict";
import {TextRenderable, BoxRenderable} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {verifyLiteralCells} from "./tui.tsx";
const summary = SUMMARY;
const test = await createTestRenderer({width: 40, height: 8});
try {
  const box = new BoxRenderable(test.renderer, {width: 38, flexDirection: "column"});
  const rows = summary.split("\n").map(content => new TextRenderable(test.renderer, {
    content, width: 38, height: 1, flexShrink: 0, wrapMode: "none",
    fg: "#ffffff", bg: "#000000",
  }));
  rows.forEach(row => box.add(row));
  test.renderer.root.add(box);
  await test.renderOnce();
  assert.equal(verifyLiteralCells(test.renderer, rows, summary), true);
  box.opacity = 0.5;
  assert.equal(verifyLiteralCells(test.renderer, rows, summary), false);
  console.log("native-unicode-ok");
} finally { await test.dispose(); }
"""
    assert "native-unicode-ok" in run_tui(
        tui_fixture, script.replace("SUMMARY", json.dumps(summary))
    )


def test_production_jsx_literal_rows_fit_native_frame(
    tui_fixture: tuple[Path, Path],
) -> None:
    """Compile actual production JSX, retain real text refs and verify final cells."""
    output = run_tui(
        tui_fixture,
        r"""
import assert from "node:assert/strict";
import {testRender} from "@opentui/solid";
import {LiteralDigestRows, verifyLiteralCells} from "./tui.tsx";
const summary = "  [[Synthetic]] job_7 pending\n界 e\u0301 👩‍💻\n";
let rows = [];
const test = await testRender(() => <LiteralDigestRows
  summary={summary} width={38} retain={value => {rows = value}} />,
  {width: 80, height: 24});
try {
  await test.renderOnce();
  assert.equal(rows.length, 3);
  assert.equal(verifyLiteralCells(test.renderer, rows, summary), true);
  assert.equal(rows[1].screenY, rows[0].screenY + 1);
  console.log("production-jsx-ok");
} finally { await test.dispose(); }
""",
    )
    assert "production-jsx-ok" in output


def test_nonpainting_native_layout_box_does_not_occlude_literal(
    tui_fixture: tuple[Path, Path],
) -> None:
    """Native Box renderSelf draws nothing for a borderless unfilled layout box."""
    assert "layout-only-ok" in run_tui(
        tui_fixture,
        r"""
import assert from "node:assert/strict";
import {TextRenderable, BoxRenderable, RGBA} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {verifyLiteralCells} from "./tui.tsx";
const test = await createTestRenderer({width:40,height:8});
try {
 const row=new TextRenderable(test.renderer,{content:"literal",width:38,height:1,
   wrapMode:"none",fg:"#ffffff",bg:"#000000"});
 test.renderer.root.add(row);
 const container=new BoxRenderable(test.renderer,{position:"absolute",
   left:0,top:0,width:38,height:1,shouldFill:false,border:false});
 test.renderer.root.add(container);
 await test.renderOnce();
 assert.equal(verifyLiteralCells(test.renderer,[row],"literal"),true);
 container.renderAfter=buffer => buffer.drawText("literal",0,0,
   RGBA.fromHex("#ffffff"),RGBA.fromHex("#000000"));
 await test.renderOnce();
 assert.equal(verifyLiteralCells(test.renderer,[row],"literal"),false);
 console.log("layout-only-ok");
} finally {await test.dispose();}
""",
    )


@pytest.mark.parametrize(
    "case", ["clipped", "overlay", "same-overlay", "contrast", "scroll"]
)
def test_native_partial_or_occluded_cells_deny(
    tui_fixture: tuple[Path, Path], case: str
) -> None:
    """Reject actual native clipping/occlusion, including identical-text overlays."""
    script = r"""
import assert from "node:assert/strict";
import {TextRenderable} from "@opentui/core";
import {createTestRenderer} from "@opentui/core/testing";
import {verifyLiteralCells} from "./tui.tsx";
const test = await createTestRenderer({width: 40, height: 8});
const content = "[[Synthetic]] job_7 pending";
const row = new TextRenderable(test.renderer, {content, width: 38, height: 1,
  wrapMode: "none", fg: "#ffffff", bg: "#000000"});
test.renderer.root.add(row);
try {
  await test.renderOnce();
  assert.equal(verifyLiteralCells(test.renderer, [row], content), true);
  const scenario = CASE;
  if (scenario === "clipped") row.width = 5;
  if (scenario === "contrast") row.fg = "#000000";
  if (scenario === "scroll") {
    row.width = 5;
    await test.renderOnce();
    row.scrollX = 2;
    assert.equal(row.scrollX, 2);
  }
  if (scenario.endsWith("overlay")) test.renderer.root.add(new TextRenderable(
    test.renderer, {content: scenario === "same-overlay" ? content : "occluded",
      position: "absolute", top: 0, left: 0, width: 38, height: 1, zIndex: 100,
      fg: "#ffffff", bg: "#000000", wrapMode: "none"}));
  await test.renderOnce();
  assert.equal(verifyLiteralCells(test.renderer, [row], content), false);
  console.log("native-denial-ok");
} finally { await test.dispose(); }
"""
    assert "native-denial-ok" in run_tui(
        tui_fixture, script.replace("CASE", json.dumps(case))
    )


@pytest.mark.parametrize("suspend_during_drain", [False, True])
def test_direct_native_tty_requires_actual_focus_and_written_cells(
    tui_fixture: tuple[Path, Path], suspend_during_drain: bool
) -> None:
    """Reconstruct actual PTY output before accepting the local write observation.

    This isolated OpenTUI fixture is not the OpenCode host/service integration.
    Synthetic CSI focus is a truthful test-terminal report, not inferred focus.
    """
    configured = os.environ["WORK_MEMORY_TUI_FIXTURE"]
    sys.path.insert(0, str(Path(configured) / "python"))
    try:
        pyte = pytest.importorskip("pyte")
    finally:
        sys.path.pop(0)
    bun, directory = tui_fixture
    source = directory / "tty.ts"
    script = r"""
import {createCliRenderer, TextRenderable, CliRenderEvents} from "@opentui/core";
import {FrameDeliveryObserver} from "./tui.tsx";
const renderer = await createCliRenderer({
  width: 80, height: 24, consoleMode: "disabled", useMouse: false,
  exitOnCtrlC: false, exitSignals: [], screenMode: "alternate-screen",
});
const summary = "[[Synthetic]] job_7 pending";
const row = new TextRenderable(renderer, {content: "waiting",
  width: 38, height: 1, wrapMode: "none", fg: "#ffffff", bg: "#000000"});
renderer.root.add(row);
let generation = 1;
let observationCount = 0;
const observer = new FrameDeliveryObserver(renderer, () => ({
  root: "synthetic-root", session: "synthetic-root", generation,
  selected: generation === 1, connected: true, summary, rows: [row],
}), observation => {
  observationCount++;
  if (!observation.presentationObservedAt || !observation.outputSettledAt)
    throw new Error("missing historical presentation timestamps");
  process.stderr.write("OBSERVED:" + JSON.stringify(observation) + "\n");
});
renderer.on(CliRenderEvents.FOCUS, () => {
  row.content = summary;
  if (SUSPEND_DURING_DRAIN) renderer.once(CliRenderEvents.FRAME, () => {
    // Observer's earlier synchronous listener already qualified the successful
    // native endpoint/cells. Invalidate only after that genuine historical write.
    const suspended = renderer.suspend();
    generation = 2;
    observer.invalidate();
    process.stderr.write("AFTER_ENDPOINT_SUSPEND\n");
    void suspended.then(() => renderer.resume()).then(() => {
      process.stderr.write("POST_ENDPOINT_RESUMED\n");
    });
  });
  renderer.requestRender();
});
renderer.once(CliRenderEvents.FRAME, () => process.stderr.write("UNKNOWN_FRAME\n"));
renderer.requestRender();
process.stdin.on("data", data => {
  if (data.toString().includes("n")) {
    const historical = observer.lastObservation;
    renderer.once(CliRenderEvents.FRAME, () => {
      if (renderer.getNativeStats().cellsUpdated !== 0 ||
        observer.lastObservation !== historical || observationCount !== 1)
        throw new Error("no-data frame manufactured historical delivery");
      process.stderr.write("NO_DATA_DENIED\n");
    });
    renderer.requestRender();
  }
  if (data.toString().includes("s")) {
    void (async () => {
      const delivered = observer.lastObservation;
      await renderer.suspend();
      observer.invalidate();
      if (!delivered || observer.lastObservation !== delivered ||
        !Object.isFrozen(delivered)) throw new Error("historical delivery erased");
      process.stderr.write("HISTORICAL:" + JSON.stringify(delivered) + "\n");
      await renderer.resume();
      process.stderr.write("HISTORICAL_RESUMED\n");
    })();
  }
  if (data.toString().includes("q")) {
    observer.dispose(); renderer.destroy(); renderer.closed.then(() => process.exit(0));
  }
});
process.stderr.write("READY\n");
"""
    source.write_text(
        script.replace("SUSPEND_DURING_DRAIN", str(suspend_during_drain).lower())
    )
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    environment = dict(os.environ)
    for name in ("SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"):
        environment.pop(name, None)
    environment["TERM"] = "xterm-256color"
    screen = pyte.Screen(80, 24)
    stream = pyte.ByteStream(screen)
    errors = b""
    focused = False
    independently_displayed = False
    process = subprocess.Popen(
        [str(bun), "--preload", "@opentui/solid/preload", str(source)],
        cwd=directory,
        stdin=slave,
        stdout=slave,
        stderr=subprocess.PIPE,
        env=environment,
    )
    os.close(slave)
    assert process.stderr is not None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ, "terminal")
            selector.register(process.stderr, selectors.EVENT_READ, "diagnostic")
            deadline = time.monotonic() + 15
            while b"OBSERVED:" not in errors:
                assert time.monotonic() < deadline, errors.decode(errors="replace")
                for key, _ in selector.select(0.05):
                    data = os.read(key.fd, 65536)
                    assert data, errors.decode(errors="replace")
                    if key.data == "terminal":
                        # Reconstruct every cell state, including a frame followed
                        # by alternate-screen teardown within the same read chunk.
                        for byte in data:
                            stream.feed(bytes([byte]))
                            independently_displayed |= screen.display[0].startswith(
                                "[[Synthetic]] job_7 pending"
                            )
                    else:
                        errors += data
                if not focused and b"UNKNOWN_FRAME" in errors:
                    assert b"OBSERVED:" not in errors
                    os.write(master, b"\x1b[I")
                    focused = True
            # Independently drain bytes already successfully written to the PTY.
            os.set_blocking(master, False)
            while True:
                try:
                    for byte in os.read(master, 65536):
                        stream.feed(bytes([byte]))
                        independently_displayed |= screen.display[0].startswith(
                            "[[Synthetic]] job_7 pending"
                        )
                except BlockingIOError:
                    break
            assert focused
            assert independently_displayed
            observed = json.loads(errors.split(b"OBSERVED:", 1)[1].splitlines()[0])
            assert observed["summary"] == "[[Synthetic]] job_7 pending"
            assert observed["generation"] == 1
            assert observed["presentationObservedAt"] <= observed["outputSettledAt"]
            if not suspend_during_drain:
                os.write(master, b"n")
                while b"NO_DATA_DENIED" not in errors:
                    assert time.monotonic() < deadline, errors.decode(errors="replace")
                    for key, _ in selector.select(0.05):
                        data = os.read(key.fd, 65536)
                        assert data, errors.decode(errors="replace")
                        if key.data == "terminal":
                            stream.feed(data)
                        else:
                            errors += data
            if suspend_during_drain:
                while b"POST_ENDPOINT_RESUMED" not in errors:
                    assert time.monotonic() < deadline, errors.decode(errors="replace")
                    for key, _ in selector.select(0.05):
                        data = os.read(key.fd, 65536)
                        assert data, errors.decode(errors="replace")
                        if key.data == "terminal":
                            stream.feed(data)
                        else:
                            errors += data
                assert b"AFTER_ENDPOINT_SUSPEND" in errors
            os.write(master, b"s")
            while b"HISTORICAL_RESUMED" not in errors:
                assert time.monotonic() < deadline, errors.decode(errors="replace")
                for key, _ in selector.select(0.05):
                    data = os.read(key.fd, 65536)
                    assert data, errors.decode(errors="replace")
                    if key.data == "terminal":
                        stream.feed(data)
                    else:
                        errors += data
            historical = json.loads(errors.split(b"HISTORICAL:", 1)[1].splitlines()[0])
            assert historical == observed
            os.write(master, b"q")
            assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stderr.close()
        os.close(master)


@pytest.mark.parametrize(
    "case",
    [
        "delivered",
        "unknown-focus",
        "clipped",
        "personal",
        "root-before-write",
        "resize-retry",
        "blur-retry",
        "backlog-before-ack",
        "read-before-ack",
        "disconnect-retry",
        "lost-disconnect-response",
        "lost-delivered-response",
        "lost-delivered-response-http-error",
        "lost-recovery-response",
        "recovery-response-budget",
        "lost-delivered-before-acceptance",
        "rendered-capture-state",
        "expiry-interaction",
        "expiry-registration-latency",
        "expiry-acceptance-latency",
        "expiry-descriptor-crossing",
        "expiry-root-interaction",
        "next-local-day-interaction",
        "candidate-226-missing-bootstrap",
        "legacy-app-candidate-bootstrap",
        "candidate-226-delivered",
        "candidate-226-unicode",
        "candidate-226-bootstrap-revision-drift",
        "candidate-226-executable-selection-drift",
        "candidate-226-bootstrap-schema-drift",
        "candidate-226-bootstrap-envelope-drift",
        "candidate-226-verifier-source-drift",
        "candidate-226-policy-drift",
        "candidate-226-read-denied",
        "candidate-226-kernel-backpressure",
        "candidate-226-kernel-write-failure",
        "candidate-226-rendered-capture-state",
        "candidate-226-lost-delivered-before-acceptance",
        "candidate-226-topic-review",
        "candidate-226-vault-search",
        "obsolete-app-225",
        "obsolete-client-v1-descriptor",
        "mixed-client-family-descriptor",
        "stale-client-family-revision",
        "startup-runtime-unavailable",
        "startup-service-unavailable",
        "startup-sdk-unavailable",
        "startup-sdk-panel-unavailable",
        "startup-fallback-unavailable",
        "startup-observer-unavailable",
        "startup-controller-unavailable",
        "startup-observer-cleanup-unavailable",
        "startup-sdk-cleanup-unavailable",
        "startup-fallback-cleanup-unavailable",
        "request-diagnostic-selection",
        "request-diagnostic-stale-selection",
    ],
)
def test_full_opencode_private_client_records_only_after_native_display(
    tui_fixture: tuple[Path, Path], case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Load actual SDK plugin in pinned Full TUI; observe cells before durable ACK."""
    obsolete_app = case in ("obsolete-app-225", "legacy-app-candidate-bootstrap")
    early_denial = obsolete_app or case in (
        "candidate-226-missing-bootstrap",
        "startup-runtime-unavailable",
    )
    startup_diagnostic = case.startswith("startup-")
    topic_case = case == "candidate-226-topic-review"
    search_case = case == "candidate-226-vault-search"
    setup_released_slots = {
        "startup-sdk-panel-unavailable": 0,
        "startup-observer-unavailable": 0,
        "startup-controller-unavailable": 2,
    }.get(case, 1)
    state_case = case in (
        "rendered-capture-state",
        "candidate-226-rendered-capture-state",
    )
    partial_state_case = case == "candidate-226-rendered-capture-state"
    if partial_state_case:
        status = CaptureService.status

        def status_with_coverage(
            owner: CaptureService, context: ServiceContext, deadline: Deadline
        ) -> dict[str, JSONValue]:
            return {
                **status(owner, context, deadline),
                "coverage": {
                    "omitted": 6,
                    "pending": 1,
                    "read_limited": False,
                },
            }

        monkeypatch.setattr(CaptureService, "status", status_with_coverage)
    preaccept_case = case in (
        "lost-delivered-before-acceptance",
        "candidate-226-lost-delivered-before-acceptance",
    )
    hold_case = case in (
        "root-before-write",
        "blur-retry",
        "backlog-before-ack",
        "read-before-ack",
        "disconnect-retry",
        "lost-disconnect-response",
    )
    kernel_case = case in (
        "candidate-226-kernel-backpressure",
        "candidate-226-kernel-write-failure",
    )
    binary = (OBSOLETE_225 if obsolete_app else CANDIDATE_BINARY).resolve(strict=True)
    fixture = Path(os.environ["WORK_MEMORY_TUI_FIXTURE"])
    sys.path.insert(0, str(fixture / "python"))
    try:
        pyte = pytest.importorskip("pyte")
    finally:
        sys.path.pop(0)
    _, module_dir = tui_fixture
    display_seen = Event()
    denied_reply_started = Event()
    release_denied_reply = Event()
    delivered_requests: list[bytes] = []
    lost_responses: list[bytes] = []
    lost_disconnect_responses: list[bytes] = []
    recovery_requests: list[bytes] = []
    recovery_responses: list[bytes] = []
    cadence_before_recovery: list[bytes] = []
    altered_headers: list[bytes] = []
    wire_responses: list[bytes] = []
    wire_requests: list[dict[str, object]] = []
    clock_advance = 0.0
    wall_advance = 0.0
    registration_reply_started: list[float] = []
    registration_request_times: list[float] = []
    expiry_case = case in (
        "expiry-interaction",
        "expiry-registration-latency",
        "expiry-acceptance-latency",
        "expiry-descriptor-crossing",
        "expiry-root-interaction",
        "next-local-day-interaction",
    )
    if expiry_case:
        host_monotonic = service_clock.monotonic
        monkeypatch.setattr(
            service_clock, "monotonic", lambda: host_monotonic() + clock_advance
        )
        if case == "next-local-day-interaction":

            class HostClockDate(datetime):
                """Fixture's actual service wall-clock leaf, not an ingress field."""

                @classmethod
                def now(cls, tz: tzinfo | None = None) -> Self:
                    return cls.fromtimestamp(
                        datetime.now(tz).timestamp() + wall_advance, tz
                    )

            monkeypatch.setattr(service_clock, "datetime", HostClockDate)

    def observe_transport() -> None:
        """Capture real Unix bytes and apply only each named transport fault.

        Return nothing; original socket I/O failures propagate. No native profile,
        version, loader, FRAME or successful service result is substituted.
        """
        receive = socket.socket.recv_into
        send = socket.socket.sendall

        def receive_before_acceptance(
            connection: socket.socket,
            buffer: bytearray | memoryview,
            nbytes: int = 0,
            flags: int = 0,
        ) -> int:
            """Hold actual delivered bytes until independent PTY reconstruction."""
            size = receive(connection, buffer, nbytes, flags)
            raw = bytes(buffer[:size])
            if connection.family == socket.AF_UNIX and b'"command":' in raw:
                wire_requests.append(json.loads(raw.split(b"\r\n\r\n")[-1]))
                if expiry_case and wire_requests[-1].get("command") == "register":
                    registration_request_times.append(host_monotonic() + clock_advance)
                    if (
                        case == "expiry-acceptance-latency"
                        and len(registration_request_times) == 1
                    ):
                        # Delay actual first bytes BEFORE HTTP parsing/acceptance.
                        # No fabricated lease timestamp or application result.
                        Event().wait(2.0)
            if connection.family == socket.AF_UNIX and b'"command":"recover"' in raw:
                recovery_requests.append(raw)
            if connection.family == socket.AF_UNIX and b'"command":"delivered"' in raw:
                delivered_requests.append(raw)
                assert display_seen.wait(5), "no complete focused PTY digest before ACK"
                if preaccept_case and len(delivered_requests) == 1:
                    # Actual bytes reached this socket but have NOT been returned
                    # to the HTTP parser. Disconnect here, never invent a denial.
                    assert not cadence.exists()
                    display_seen.clear()
                    connection.shutdown(socket.SHUT_RDWR)
                    return 0
            return size

        def lose_recorded_body(
            connection: socket.socket, data: bytes, flags: int = 0
        ) -> None:
            """Truncate only an authentic recorded HTTP body, never invent a result."""
            if (
                case == "request-diagnostic-stale-selection"
                and connection.family == socket.AF_UNIX
                and data == b'{"status":"denied"}'
                and wire_requests[-1].get("command") == "bind"
            ):
                assert json.loads(data) == {"status": "denied"}
                denied_reply_started.set()
                assert release_denied_reply.wait(5), (
                    "selection did not change during denial"
                )
            if (
                case == "lost-disconnect-response"
                and connection.family == socket.AF_UNIX
                and data.startswith(b"{")
                and json.loads(data).get("status") == "effective"
                and wire_requests[-1].get("command") == "disconnect"
                and not lost_disconnect_responses
            ):
                lost_disconnect_responses.append(data)
                send(connection, data[:-1], flags)
                connection.shutdown(socket.SHUT_WR)
                return
            if (
                case == "lost-delivered-response-http-error"
                and connection.family == socket.AF_UNIX
                and delivered_requests
                and not lost_responses
                and data.startswith(b"HTTP/")
            ):
                # Corrupt actual status bytes and frame the truncated body at its
                # shorter length. This is malformed JSON after a complete HTTP
                # response, not a manufactured service result or native event.
                damaged = data.replace(b" 200 ", b" 500 ", 1)
                damaged = re.sub(
                    rb"(Content-Length: )(\d+)",
                    lambda match: match[1] + str(int(match[2]) - 1).encode(),
                    damaged,
                    flags=re.IGNORECASE,
                )
                altered_headers.append(damaged)
                send(connection, damaged, flags)
                return
            if (
                case
                in (
                    "lost-delivered-response",
                    "lost-delivered-response-http-error",
                    "lost-recovery-response",
                    "recovery-response-budget",
                )
                and connection.family == socket.AF_UNIX
                and data.startswith(b'{"status": "recorded"')
            ):
                lost_responses.append(data)
                cadence_before_recovery.append(cadence.read_bytes())
                send(connection, data[:-1], flags)
                connection.shutdown(socket.SHUT_WR)
            else:
                if connection.family == socket.AF_UNIX and data.startswith(b"{"):
                    wire_responses.append(data)
                    if (
                        case
                        in (
                            "expiry-registration-latency",
                            "expiry-acceptance-latency",
                            "expiry-descriptor-crossing",
                        )
                        and json.loads(data).get("status") == "registered"
                        and not registration_reply_started
                    ):
                        # Only delay authentic network bytes. This interval is a
                        # latency fault, never a sleep used as delivery evidence.
                        registration_reply_started.append(host_monotonic())
                        if case == "expiry-registration-latency":
                            Event().wait(2.0)
                if (
                    connection.family == socket.AF_UNIX
                    and recovery_requests
                    and data.startswith(b"{")
                    and json.loads(data).get("status") in ("recovered", "denied")
                ):
                    recovery_responses.append(data)
                    if case == "recovery-response-budget" or (
                        case == "lost-recovery-response"
                        and len(recovery_responses) == 1
                    ):
                        # Lose authentic accepted replacement body, not a fake
                        # success/denial. The next bootstrap must replace it.
                        send(connection, data[:-1], flags)
                        connection.shutdown(socket.SHUT_WR)
                        return
                send(connection, data, flags)

        monkeypatch.setattr(socket.socket, "recv_into", receive_before_acceptance)
        monkeypatch.setattr(socket.socket, "sendall", lose_recorded_body)

    observe_transport()
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(binary))
    with start_runtime(plugin=True) as runtime:
        bootstrap = runtime.directory / "client"
        bootstrap.mkdir(mode=0o700)
        source = bootstrap / "tui.tsx"
        source.write_bytes((module_dir / "tui.tsx").read_bytes())
        source.chmod(0o600)
        entry = bootstrap / "entry.mjs"
        entry.write_text(
            "import fs from 'node:fs';\n"
            "import {dirname} from 'node:path';\n"
            "import {fileURLToPath} from 'node:url';\n"
            "const dir=dirname(fileURLToPath(import.meta.url));\n"
            "let elapsed=0;const nativeNow=performance.now.bind(performance);\n"
            "let wall=0;const HostDate=Date;\n"
            "if(process.env.TUI_FIXTURE_CLOCK==='1') Object.defineProperty(\n"
            " performance,'now',{value:()=>nativeNow()+elapsed});\n"
            "if(process.env.TUI_FIXTURE_CLOCK==='1') "
            "globalThis.Date=class extends HostDate{\n"
            " constructor(...args){if(args.length) super(...args);\n"
            " else super(HostDate.now()+wall);}\n"
            " static now(){return HostDate.now()+wall;} };\n"
            "fs.writeFileSync(dir+'/entry-ready',String(process.pid),{mode:0o600});\n"
            # The host re-executes this entry when it reloads edited client source;
            # only the first execution waits for the one-shot startup barrier.
            "if(!globalThis.tuiFixtureBarrierPassed){\n"
            " globalThis.tuiFixtureBarrierPassed=true;\n"
            " fs.readSync(Number(process.env.TUI_FIXTURE_BARRIER_FD),\n"
            " Buffer.alloc(1),0,1,null);}\n"
            "const module=await import('./tui.tsx');\n"
            "export default {...module.default,async setup(ctx){\n"
            " fs.writeFileSync(dir+'/actual-app-version',\n"
            " ctx.app.version,{mode:0o600});\n"
            " ctx.renderer.on('render:error',event=>fs.writeFileSync(\n"
            " dir+'/native-render-error',String(event.error),{mode:0o600}));\n"
            " let rejectedSlots=0,releasedSlots=0,releaseFailed=false;\n"
            " let failedHook,hookAdds=0,hookRemoves=0,offFailed=false,onFailed=false;\n"
            " const renderer=new Proxy(ctx.renderer,{get(target,key){\n"
            " if(key==='on')return (event,handler)=>{\n"
            " target.on(event,handler);if(!onFailed&&handler.name==='focus'&&\n"
            " process.env.TUI_FIXTURE_ON_FAILURE==='1'){\n"
            " onFailed=true;throw new Error('synthetic-private '+\n"
            " 'controller listener');}\n"
            " return target;};\n"
            " if(key==='addPostProcessFn')return fn=>{\n"
            " target.addPostProcessFn(fn);if(!failedHook&&\n"
            " process.env.TUI_FIXTURE_HOOK_FAILURE==='1'){\n"
            " failedHook=fn;hookAdds++;throw new Error('synthetic-private hook');}};\n"
            " if(key==='removePostProcessFn')return fn=>{\n"
            " target.removePostProcessFn(fn);if(fn===failedHook)hookRemoves++;};\n"
            " if(key==='off')return (event,handler)=>{if(failedHook&&\n"
            " process.env.TUI_FIXTURE_OFF_FAILURE==='1'&&\n"
            " event==='focus'&&!offFailed){\n"
            " offFailed=true;throw new Error('synthetic-private off');}\n"
            " return target.off(event,handler);};\n"
            " const value=target[key];return typeof value==='function'?\n"
            " value.bind(target):value;}});\n"
            " const ui=new Proxy(ctx.ui,{get(target,key){\n"
            " if(key!=='slot')return target[key];\n"
            " return config=>{if(config.append===process.env.TUI_FIXTURE_SLOT&&\n"
            " rejectedSlots<Number(process.env.TUI_FIXTURE_SLOT_FAILURE)){\n"
            " rejectedSlots++;throw new Error('synthetic-private '+\n"
            " '/private/account secret=not-a-secret');}\n"
            " const release=target.slot(config);return ()=>{\n"
            " if(!releaseFailed&&\n"
            " config.append===process.env.TUI_FIXTURE_RELEASE_SLOT){\n"
            " releaseFailed=true;fs.writeFileSync(dir+'/slot-release-error',\n"
            " 'ready',{mode:0o600});throw new Error('synthetic-private release');}\n"
            " releasedSlots++;release();};};}});\n"
            " const context=new Proxy(ctx,{get(target,key){\n"
            " return key==='ui'?ui:key==='renderer'?renderer:target[key];}});\n"
            " const setup=process.env.TUI_FIXTURE_STRICT_ACTIVATION==='1'?\n"
            " module.activateCaptureClient:module.default.setup;\n"
            " const events=['focus','blur','resize','destroy','render:error',\n"
            " 'frame'];const listenersBefore=events.map(\n"
            " event=>ctx.renderer.listenerCount(event));\n"
            " let cleanup; try {cleanup=await setup(context)}\n"
            " catch(error){\n"
            " fs.writeFileSync(dir+'/plugin-failure',String(error),{mode:0o600});\n"
            " throw error; }\n"
            " if(cleanup.state().startup) fs.writeFileSync(dir+'/startup-listeners',\n"
            " JSON.stringify({before:listenersBefore,after:events.map(\n"
            " event=>ctx.renderer.listenerCount(event)),hookAdds,hookRemoves}),\n"
            " {mode:0o600});\n"
            " let crossNextKey=false;\n"
            " const crossDescriptor=()=>{if(!crossNextKey)return;crossNextKey=false;\n"
            " queueMicrotask(()=>{elapsed+=7000;fs.writeFileSync(\n"
            " dir+'/clock-crossed','ready',{mode:0o600});});};\n"
            " ctx.renderer.keyInput.on('keypress',crossDescriptor);\n"
            " const root=fs.readFileSync(dir+(fs.existsSync(dir+'/selected-root')?\n"
            " '/selected-root':'/diagnostic-root'),'utf8');\n"
            " await ctx.data.session.sync(root);\n"
            " ctx.ui.router.navigate({type:'session',sessionID:root});\n"
            " let incoming='';\n"
            " const controls=fs.createReadStream('',{fd:Number(\n"
            " process.env.TUI_FIXTURE_CONTROL_FD),autoClose:false});\n"
            " controls.on('data',chunk=>{incoming+=chunk.toString();\n"
            " let end;while((end=incoming.indexOf('\\n'))>=0){\n"
            " const action=incoming.slice(0,end);incoming=incoming.slice(end+1);\n"
            " if(action==='home') ctx.ui.router.navigate({type:'home'});\n"
            " else if(action==='advance-clock') elapsed+=fs.existsSync(\n"
            " dir+'/clock-gap-ms')?Number(fs.readFileSync(\n"
            " dir+'/clock-gap-ms','utf8')):301000;\n"
            " else if(action==='advance-day') {elapsed+=301000;wall+=86400000;}\n"
            " else if(action==='arm-descriptor-crossing') crossNextKey=true;\n"
            " else if(action==='route-current') {const next=fs.readFileSync(\n"
            " dir+'/selected-root','utf8');"
            "void ctx.data.session.sync(next).then(()=>{\n"
            " ctx.ui.router.navigate({type:'session',sessionID:next});\n"
            " fs.writeFileSync(dir+'/route-ready','ready',{mode:0o600});});}\n"
            " else if(action==='disconnect') {cleanup();cleanup();\n"
            " ctx.renderer.once('blur',()=>fs.writeFileSync(\n"
            " dir+'/native-blurred','ready',{mode:0o600}));\n"
            " const completion=cleanup.settled();\n"
            " if(completion!==cleanup.settled()) throw new Error('settled identity');\n"
            " void completion.then(result=>{fs.writeFileSync(\n"
            " dir+'/disconnected.next',JSON.stringify(result),{mode:0o600});\n"
            " fs.renameSync(dir+'/disconnected.next',dir+'/disconnected');});}\n"
            " else if(action==='restart') {void module.default.setup(context).then(\n"
            " next=>{cleanup=next;fs.writeFileSync(dir+'/restarted','ready',\n"
            " {mode:0o600});}).catch(error=>fs.writeFileSync(\n"
            " dir+'/restart-failure',String(error),{mode:0o600}));}\n"
            " else throw new Error('unknown fixture control');\n"
            " fs.writeFileSync(dir+'/control-ack',action,{mode:0o600}); }});\n"
            " fs.writeFileSync(dir+'/plugin-mounted','ready',{mode:0o600});\n"
            " const diagnostic=setInterval(()=>{fs.writeFileSync(\n"
            " dir+'/controller-state.next',\n"
            " JSON.stringify({...cleanup.state(),releasedSlots}),{mode:0o600});\n"
            " fs.renameSync(dir+'/controller-state.next',\n"
            " dir+'/controller-state');},100);\n"
            " return ()=>{controls.destroy();clearInterval(diagnostic);\n"
            " ctx.renderer.keyInput.off('keypress',crossDescriptor);\n"
            " cleanup();}; }};\n"
        )
        entry.chmod(0o600)
        manifest = bootstrap / "package.json"
        manifest.write_text(
            '{"name":"synthetic-capture-client","type":"module",'
            '"exports":{"./tui":"./entry.mjs"}}'
        )
        manifest.chmod(0o600)
        cli = runtime.directory / "config/cli.json"
        cli.write_text(json.dumps({"plugins": [str(bootstrap)]}))
        cli.chmod(0o600)
        vault = runtime.directory / "read-vault"
        (vault / "wiki/allowed").mkdir(parents=True)
        uncertain_name = (
            "Uncertain-界-e\u0301-👩‍💻"
            if case == "candidate-226-unicode"
            else "Uncertain"
        )
        (vault / f"wiki/allowed/{uncertain_name}.md").write_text(
            "---\ntitle: Synthetic\ntype: concept\ntags: "
            + (
                "[]"
                if state_case
                or topic_case
                or search_case
                or startup_diagnostic
                or case == "request-diagnostic-selection"
                else "[technical-observation]"
            )
            + "\nsources: []\nconfirmation: "
            + (
                "confirmed"
                if state_case
                or topic_case
                or search_case
                or startup_diagnostic
                or case == "request-diagnostic-selection"
                else "provisional"
            )
            + "\n---\n# Synthetic\n"
        )
        profile = runtime.directory / "protected-read.json"
        profile.write_text('{"synthetic":"operator-selected-loopback"}')
        profile.chmod(0o600)
        access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.project,),
            actor_id="synthetic-agent",
        )
        read = ReadAccess(
            vault,
            "verified-work",
            access.routing_profile,
            lexical_roots=("wiki/allowed",),
        )
        if search_case:
            searched_note = vault / "raw/clippings/Spindle report.md"
            searched_note.parent.mkdir(parents=True)
            search_bytes = (
                b"# Spindle report\n\nThe fixture spindle counts all 18 samples.\n"
            )
            searched_note.write_bytes(search_bytes)
            read = replace(
                read, note_scope=("wiki/allowed/Uncertain.md",), allow_vault_search=True
            )
        if topic_case:
            (vault / "wiki/concepts").mkdir()
            (vault / "AGENTS.md").write_text(
                "---\nowner: human\n---\n# Synthetic safeguards\n"
            )
            read = replace(
                read,
                routers=(
                    Router(NoteRef("wiki/allowed/Uncertain.md"), "subject", "fixture"),
                ),
            )
        read_allowed = True
        read_selections: list[NativeOrigin] = []

        def select_read(origin: NativeOrigin) -> ReadAccess:
            """Return operator read scope only for this actual project/actor."""
            read_selections.append(origin)
            assert origin.location == str(runtime.project)
            assert origin.actor_id == "synthetic-agent"
            if case == "personal" or not read_allowed:
                return ReadAccess(
                    vault,
                    "personal",
                    access.routing_profile,
                    lexical_roots=("wiki/allowed",),
                )
            return read

        environment = {"PATH": os.environ.get("PATH", os.defpath)}
        for name, relative in {
            "HOME": "home",
            "XDG_CONFIG_HOME": "config",
            "XDG_DATA_HOME": "data",
            "XDG_STATE_HOME": "state",
            "XDG_CACHE_HOME": "cache",
            "XDG_RUNTIME_DIR": "runtime",
            "TMPDIR": "tmp",
        }.items():
            environment[name] = str(runtime.directory / relative)
        password = (
            base64.b64decode(runtime.client.authorization.split(" ")[1])
            .decode()
            .split(":", 1)[1]
        )
        environment.update(
            {
                "OPENCODE_TEST_HOME": environment["HOME"],
                "OPENCODE_CONFIG_DIR": str(runtime.directory / "config"),
                "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS": "1",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_MODELS_FETCH": "1",
                "OPENCODE_DISABLE_FREE_MODELS": "1",
                "OPENCODE_PASSWORD": password,
                "OPENCODE_SERVER_PASSWORD": password,
                "OPENCODE_DB": str(runtime.directory / "data/gate.db"),
                "OPENCODE_PTY_SOCKET_DIR": str(runtime.directory / "tmp/pty"),
                "TERM": "xterm-256color",
                "COLORTERM": "truecolor",
            }
        )
        gate_read, gate_write = os.pipe()
        control_read, control_write = os.pipe()
        environment["TUI_FIXTURE_BARRIER_FD"] = str(gate_read)
        environment["TUI_FIXTURE_CONTROL_FD"] = str(control_read)
        environment["TUI_FIXTURE_CLOCK"] = "1" if expiry_case else "0"
        environment["TUI_FIXTURE_STRICT_ACTIVATION"] = (
            "1"
            if topic_case
            or early_denial
            and not startup_diagnostic
            or case
            in (
                "candidate-226-bootstrap-revision-drift",
                "candidate-226-executable-selection-drift",
                "candidate-226-bootstrap-schema-drift",
                "candidate-226-bootstrap-envelope-drift",
                "candidate-226-policy-drift",
                "obsolete-client-v1-descriptor",
                "mixed-client-family-descriptor",
                "stale-client-family-revision",
            )
            else "0"
        )
        environment["TUI_FIXTURE_SLOT_FAILURE"] = (
            "2"
            if case == "startup-fallback-unavailable"
            else "1"
            if case
            in (
                "startup-sdk-unavailable",
                "startup-sdk-panel-unavailable",
                "startup-sdk-cleanup-unavailable",
                "startup-fallback-cleanup-unavailable",
            )
            else "0"
        )
        environment["TUI_FIXTURE_SLOT"] = (
            "session.panel"
            if case == "startup-sdk-panel-unavailable"
            else "session.composer.top"
        )
        environment["TUI_FIXTURE_HOOK_FAILURE"] = (
            "1"
            if case
            in (
                "startup-observer-unavailable",
                "startup-observer-cleanup-unavailable",
            )
            else "0"
        )
        environment["TUI_FIXTURE_OFF_FAILURE"] = (
            "1" if case == "startup-observer-cleanup-unavailable" else "0"
        )
        environment["TUI_FIXTURE_ON_FAILURE"] = (
            "1" if case == "startup-controller-unavailable" else "0"
        )
        environment["TUI_FIXTURE_RELEASE_SLOT"] = (
            "session.panel"
            if case == "startup-sdk-cleanup-unavailable"
            else "session.composer.top"
            if case == "startup-fallback-cleanup-unavailable"
            else "none"
        )
        master, slave = pty.openpty()
        input_master, input_slave = (
            pty.openpty()
            if case == "candidate-226-kernel-write-failure"
            else (master, slave)
        )
        fill_fd = (
            os.open(os.ttyname(slave), os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY)
            if hold_case or kernel_case
            else None
        )
        columns = 80 if case in ("clipped", "resize-retry") else 120
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, columns, 0, 0))
        if input_slave != slave:
            fcntl.ioctl(
                input_slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, columns, 0, 0)
            )
        diagnostic = runtime.directory / "tui-diagnostic"
        command = [str(binary), "--server", f"http://127.0.0.1:{runtime.client.port}"]
        syscall_log = module_dir / "kernel-write-syscalls.log"
        if case == "candidate-226-kernel-write-failure":
            tracer = shutil.which("strace")
            assert tracer is not None, (
                "real failed-write proof requires syscall evidence"
            )
            # -D keeps the official CLI as our direct child with the same actual
            # PID used by the protected policy; the tracer only observes syscalls.
            command = [
                tracer,
                "-D",
                "-f",
                "-s",
                "32",
                "-e",
                "trace=write,writev",
                "-o",
                str(syscall_log),
                "--",
                *command,
            ]
        with diagnostic.open("wb") as error_stream:
            process = subprocess.Popen(
                command,
                cwd=runtime.project,
                env=environment,
                stdin=input_slave,
                stdout=slave,
                stderr=error_stream,
                pass_fds=(gate_read, control_read),
            )
        os.close(slave)
        if input_slave != slave:
            os.close(input_slave)
        os.close(gate_read)
        os.close(control_read)
        screen = pyte.Screen(columns, 32)
        stream = pyte.ByteStream(screen)
        selected_profile: NativeRuntimeProfile | None = None

        def fill_output_queue() -> int:
            """Fill this real PTY until EAGAIN without changing the CLI's FD flags.

            Return bytes enqueued; assert the bound and nonempty kernel block.
            Original filesystem/write errors other than EAGAIN propagate.
            """
            assert fill_fd is not None
            filled = 0
            while True:
                assert filled < 1048576
                try:
                    filled += os.write(fill_fd, b"\0" * 4096)
                except BlockingIOError:
                    break
            assert filled > 0
            return filled

        def blocked_output_writes() -> list[tuple[str, str]]:
            """Read actual non-main Linux x86_64 worker write(1) syscalls.

            Return observed thread/count pairs, not FRAME/delivery authority.
            Ignore threads disappearing during enumeration; other I/O propagates.
            """
            blocked = []
            with os.scandir(f"/proc/{process.pid}/task") as tasks:
                for task in tasks:
                    try:
                        syscall = (Path(task.path) / "syscall").read_text().split()
                    except FileNotFoundError:
                        continue
                    if (
                        len(syscall) >= 4
                        and syscall[:2] == ["1", "0x1"]
                        and int(task.name) != process.pid
                    ):
                        blocked.append((task.name, syscall[3]))
            return blocked

        try:
            deadline = time.monotonic() + 25
            while not (bootstrap / "entry-ready").exists():
                assert process.poll() is None, diagnostic.read_text()
                assert time.monotonic() < deadline, diagnostic.read_text()
                time.sleep(0.02)
            if early_denial:
                if startup_diagnostic:
                    diagnostic_root = text_field(runtime.create_root("plan"), "id")
                    (bootstrap / "diagnostic-root").write_text(diagnostic_root)
                if case == "legacy-app-candidate-bootstrap":
                    # Deliberate mixed selection, never a successful profile or
                    # descriptor. Exact obsolete app admission must fail first.
                    selection = bootstrap / "client-runtime-bootstrap.json"
                    selection.write_text("{}")
                    selection.chmod(0o600)
                info = runtime.api("/api/info", deadline=Deadline.after(5))
                assert isinstance(info, dict)
                assert info["version"] == (
                    "2.2.5" if obsolete_app else CANDIDATE.version
                )
                os.write(gate_write, b"x")
                with selectors.DefaultSelector() as denial_selector:
                    denial_selector.register(master, selectors.EVENT_READ)
                    while not (bootstrap / "plugin-failure").exists():
                        assert process.poll() is None, diagnostic.read_text()
                        assert time.monotonic() < deadline, diagnostic.read_text()
                        for key, _ in denial_selector.select(0.02):
                            data = os.read(key.fd, 65536)
                            stream.feed(data)
                            if b"\x1b[6n" in data:
                                os.write(input_master, b"\x1b[1;1R")
                        if (
                            startup_diagnostic
                            and (bootstrap / "controller-state").is_file()
                            and any(
                                "Runtime verification failed; check approved setup."
                                in row
                                for row in screen.display
                            )
                        ):
                            observed = json.loads(
                                (bootstrap / "controller-state").read_text()
                            )
                            assert observed["startup"] is True
                            assert (
                                observed["unavailableReason"] == "runtime-verification"
                            )
                            assert any(
                                UNAVAILABLE_LABEL in row for row in screen.display
                            )
                            assert not wire_requests and not read_selections
                            assert not delivered_requests
                            assert not (bootstrap / "selected-root").exists()
                            assert not (bootstrap / "client-ingress.json").exists()
                            assert not (runtime.directory / "delivery-state").exists()
                            assert not (bootstrap / "plugin-failure").exists()
                            return
                assert not startup_diagnostic, (
                    "default setup threw before rendering a safe unavailable reason"
                )
                assert (bootstrap / "actual-app-version").read_text() == (
                    "2.2.5" if obsolete_app else CANDIDATE.version
                )
                expected_error = (
                    "Supported native Full TUI required"
                    if obsolete_app
                    else "client-runtime-bootstrap.json"
                )
                assert expected_error in (bootstrap / "plugin-failure").read_text()
                assert not read_selections
                assert not wire_requests
                assert not delivered_requests
                assert not (bootstrap / "selected-root").exists()
                assert not (bootstrap / "client-ingress.json").exists()
                assert not (runtime.directory / "delivery-state").exists()
                return
            policy = bootstrap / "policy.json"
            selected_sources = (entry, source, manifest, cli)

            def attest_runtime() -> tuple[NativeAccess, NativeRuntimeProfile, Path]:
                """Cold-attest final ordinary target config and current source bytes.

                Uses this actual fixture's owned server PID/listener. Return selected
                access/profile/config; I/O, deadline and admission errors propagate.
                Behavioral labels never select a different runtime or bypass pins.
                """
                config_path = runtime.directory / "config/opencode.json"
                config = json.loads(config_path.read_text())
                config["compaction"] = {"auto": False, "background": False}
                config["warming"] = False
                settings = config["providers"]["synthetic"]["settings"]
                settings.update(
                    {"compaction": {"type": "summary"}, "cache": {"warming": False}}
                )
                config["providers"]["synthetic"]["models"]["synthetic"]["settings"] = {
                    "compaction": {"type": "summary"},
                    "cache": {"warming": False},
                }
                config_path.write_text(json.dumps(config))
                runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
                index = runtime.project / "gate-plugin/index.js"
                plugin_manifest = index.parent / "package.json"
                index.chmod(0o600)
                plugin_manifest.chmod(0o600)
                selected_access = replace(
                    access,
                    runtime_version=CANDIDATE.version,
                    compaction_config=config_path,
                    compaction_config_revision=sha256(
                        config_path.read_bytes()
                    ).hexdigest(),
                    compaction_plugin_revisions=tuple(
                        (path, sha256(path.read_bytes()).hexdigest())
                        for path in (index, plugin_manifest)
                    ),
                )
                server_pids = []
                deadline_pid = Deadline.after(3)
                with os.scandir("/proc") as entries:
                    for count, entry_proc in enumerate(entries):
                        deadline_pid.remaining()
                        assert count < 8192
                        if not entry_proc.name.isdecimal():
                            continue
                        proc = Path(entry_proc.path)
                        try:
                            if (
                                proc.stat().st_uid == os.getuid()
                                and (proc / "exe").readlink() == binary
                                and (proc / "cwd").readlink() == runtime.project
                                and (proc / "cmdline").read_bytes().split(b"\0")[1]
                                == b"serve"
                            ):
                                server_pids.append(int(entry_proc.name))
                        except (FileNotFoundError, PermissionError):
                            continue
                assert len(server_pids) == 1
                verifier_sources = (
                    ("release-profile", Path(str(release_module.__file__)).resolve()),
                    ("capture-service", Path(str(service_clock.__file__)).resolve()),
                    ("native-observer", Path(str(native_module.__file__)).resolve()),
                    ("ui-verifier", source),
                )
                selected_profile = NativeRuntimeProfile.attest(
                    selected_access,
                    executable=binary,
                    server_pid=server_pids[0],
                    verifier_revisions=tuple(
                        (role, path, sha256(path.read_bytes()).hexdigest())
                        for role, path in verifier_sources
                    ),
                    deadline=Deadline.after(15),
                )
                return (
                    replace(selected_access, runtime_profile=selected_profile),
                    selected_profile,
                    config_path,
                )

            access, selected_profile, config_path = attest_runtime()
            selection = bootstrap / "client-runtime-bootstrap.json"
            data = {
                "version": 1,
                "purpose": "native-runtime-bootstrap",
                "app_version": CANDIDATE.version,
                "family": CANDIDATE.family,
                "family_revision": selected_profile.family_revision,
                "loading": "official-embedded",
                "executable_path": str(binary),
                "executable_sha256": CANDIDATE.sha256,
            }
            selection.write_text(
                json.dumps(
                    {
                        "data": data,
                        "sha256": sha256(
                            json.dumps(data, sort_keys=True).encode()
                        ).hexdigest(),
                    }
                )
            )
            selection.chmod(0o600)
            selected_sources += (selection, config_path)
            policy.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "purpose": "native-digest-delivery",
                        "pid": process.pid,
                        "command_revision": sha256(
                            Path(f"/proc/{process.pid}/cmdline").read_bytes()
                        ).hexdigest(),
                        "sources": [
                            {
                                "path": str(path),
                                "revision": sha256(path.read_bytes()).hexdigest(),
                            }
                            for path in selected_sources
                        ],
                    }
                )
            )
            policy.chmod(0o600)
            state = runtime.directory / "delivery-state"
            state.mkdir(mode=0o700)
            control = runtime.directory / "control"
            control.mkdir(mode=0o700)
            local_zone = (
                ZoneInfo(
                    "Pacific/Honolulu"
                    if datetime.now(UTC).hour < 10
                    else "Pacific/Kiritimati"
                )
                if expiry_case
                else ZoneInfo("UTC")
            )
            with CaptureService(
                CaptureAuthority(vault),
                read,
                access,
                state_directory=state,
                control_directory=control,
                select_read=select_read,
                timezone=local_zone,
                client_policy=ClientDeliveryPolicy(
                    policy,
                    sha256(policy.read_bytes()).hexdigest(),
                    bootstrap,
                    runtime_profile=selected_profile,
                ),
            ) as owner:
                cadence = state / "review-delivery.json"
                assert not cadence.exists()
                envelope = json.loads((bootstrap / "client-ingress.json").read_text())
                descriptor = envelope["data"]
                assert set(envelope) == {"data", "sha256"}
                assert (
                    envelope["sha256"]
                    == sha256(
                        json.dumps(descriptor, sort_keys=True).encode()
                    ).hexdigest()
                )
                assert set(descriptor) == {
                    "version",
                    "purpose",
                    "endpoint",
                    "client_token",
                    "family",
                    "family_revision",
                }
                assert descriptor["version"] == 2
                assert descriptor["purpose"] == "native-digest-delivery"
                assert descriptor["family"] == CANDIDATE.family
                assert descriptor["family_revision"] == selected_profile.family_revision
                bootstrap_data = json.loads(selection.read_text())["data"]
                assert (
                    descriptor["family_revision"] == bootstrap_data["family_revision"]
                )
                pinned = {
                    item["path"]: item["revision"]
                    for item in json.loads(policy.read_text())["sources"]
                }
                for path in (entry, source, manifest, cli, selection, config_path):
                    assert pinned[str(path)] == sha256(path.read_bytes()).hexdigest()
                selected_profile.check(access, Deadline.after(3))
                if case == "delivered" or topic_case or search_case:
                    # Copying the client token is not authority: this Python PID is
                    # not the operator-selected actual native TUI SO_PEERCRED PID.
                    descriptor = json.loads(
                        (bootstrap / "client-ingress.json").read_text()
                    )["data"]
                    body = (
                        b'{"command":"topic-approve","approval":"fixture-copy"}'
                        if topic_case
                        else b'{"command":"vault-search","query":"spindle"}'
                        if search_case
                        else b'{"command":"register"}'
                    )
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as impostor:
                        impostor.settimeout(2)
                        impostor.connect(descriptor["endpoint"][5:])
                        impostor.sendall(
                            b"POST /client HTTP/1.0\r\nAuthorization: Bearer "
                            + descriptor["client_token"].encode()
                            + f"\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                            + body
                        )
                        assert b" 403 " in impostor.recv(2048).split(b"\r\n", 1)[0]
                    assert not cadence.exists()
                # Actual native birth occurs while the service's observer is live.
                root_data = (
                    object_value(
                        runtime.api(
                            "/api/session",
                            {
                                "title": "Runner restart marker",
                                "agent": "plan",
                                "location": {"directory": str(runtime.project)},
                            },
                            deadline=Deadline.after(15),
                        )
                    )
                    if topic_case
                    else runtime.create_root("plan")
                )
                root = text_field(root_data, "id")
                if search_case:
                    owner.control(owner.control_capability, "pause-all")
                if state_case or topic_case:
                    writer = owner.observe(root, Deadline.after(15))
                    owner.enable(
                        owner.control_capability,
                        writer,
                        destinations=("wiki/allowed/Result.md",),
                        mode="work-plan",
                        deadline=Deadline.after(15),
                    )
                    reader = owner.observe(root, Deadline.after(15))
                    assert owner.status(reader, Deadline.after(15))["capture"] is True
                    with pytest.raises(CaptureDenied):
                        owner.checkpoint(reader, Deadline.after(15))
                    with pytest.raises(CaptureDenied):
                        owner.apply(reader, "unadmitted-job")
                if topic_case:

                    def post_topic(prompt: str, reply: str) -> str:
                        """Save one real completed reply and return its checkpoint."""
                        runtime.scripts[prompt] = lambda _request, _limit: (
                            ProviderReply(content=reply)
                        )
                        idle = Deadline.after(15)
                        runtime.api(
                            f"/api/session/{root}/prompt",
                            {"text": prompt},
                            deadline=idle,
                        )
                        while True:
                            messages = object_list(
                                runtime.api(
                                    f"/api/session/{root}/context", deadline=idle
                                )
                            )
                            if (
                                messages
                                and messages[-1].get("type") == "idle"
                                and any(
                                    row.get("type") == "user"
                                    and row.get("text") == prompt
                                    for row in messages[:-1]
                                )
                            ):
                                break
                            Event().wait(min(0.025, idle.remaining()))
                        saved = owner.checkpoint(writer, Deadline.after(15))
                        assert saved is not None
                        return saved.checkpoint_id

                    excerpt = "The synthetic runner keeps the marker across restarts."
                    cold_link = "https://example.test/logs/cold-start"
                    warm_link = "https://example.test/logs/warm-restart"
                    cold_detail = "Channel A stopped at step 22 after a reset."
                    warm_detail = (
                        "Channel B timed out at step 21. No reset was observed."
                    )
                    caveat = (
                        "The reset codes differ. A shared root cause is not confirmed."
                    )
                    checkpoint = post_topic(
                        "Investigate the synthetic runner.",
                        f"**{excerpt}**\n\n"
                        f"- **Cold start ([trace]({cold_link})):** {cold_detail}\n"
                        f"- **Warm restart ([trace]({warm_link})):** {warm_detail}\n\n"
                        f"{caveat}",
                    )
                selected_root = bootstrap / "selected-root"
                selected_root.write_text(root)
                selected_root.chmod(0o600)
                if case in (
                    "obsolete-client-v1-descriptor",
                    "mixed-client-family-descriptor",
                    "stale-client-family-revision",
                ):
                    # Mutate the ACTUAL issued descriptor, never manufacture an
                    # accepted service response/profile. Bootstrap expectations
                    # remain independently cold-issued and source-pinned.
                    damaged_descriptor = dict(descriptor)
                    if case == "obsolete-client-v1-descriptor":
                        damaged_descriptor["version"] = 1
                        damaged_descriptor.pop("family")
                        damaged_descriptor.pop("family_revision")
                    elif case == "mixed-client-family-descriptor":
                        damaged_descriptor["family"] = "opencode-2.2.5-opentui-0.8.0"
                    else:
                        damaged_descriptor["family_revision"] = "0" * 64
                    (bootstrap / "client-ingress.json").write_text(
                        json.dumps(
                            {
                                "data": damaged_descriptor,
                                "sha256": sha256(
                                    json.dumps(
                                        damaged_descriptor, sort_keys=True
                                    ).encode()
                                ).hexdigest(),
                            }
                        )
                    )
                if case in (
                    "candidate-226-bootstrap-revision-drift",
                    "candidate-226-executable-selection-drift",
                    "candidate-226-bootstrap-schema-drift",
                    "candidate-226-bootstrap-envelope-drift",
                ):
                    # Tamper only after real profile/bootstrap/policy snapshots and
                    # authentic descriptor publication, before releasing the CLI.
                    # The descriptor and its independently selected profile stay
                    # unchanged. Never invent a service-side v2 or family result.
                    damaged = json.loads(selection.read_text())["data"]
                    if case == "candidate-226-bootstrap-revision-drift":
                        damaged["family_revision"] = "0" * 64
                    elif case == "candidate-226-executable-selection-drift":
                        damaged["executable_path"] = str(
                            Path(sys.executable).resolve(strict=True)
                        )
                    elif case == "candidate-226-bootstrap-schema-drift":
                        damaged["unapproved"] = "extra-field"
                    damaged_envelope = {
                        "data": damaged,
                        "sha256": sha256(
                            json.dumps(damaged, sort_keys=True).encode()
                        ).hexdigest(),
                    }
                    if case == "candidate-226-bootstrap-envelope-drift":
                        damaged_envelope["unapproved"] = "extra-field"
                    selection.write_text(json.dumps(damaged_envelope))
                elif case in (
                    "candidate-226-policy-drift",
                    "startup-service-unavailable",
                ):
                    with policy.open("a") as changed:
                        changed.write("\n")
                elif case in (
                    "candidate-226-read-denied",
                    "request-diagnostic-selection",
                    "request-diagnostic-stale-selection",
                ):
                    read_allowed = False
                os.write(gate_write, b"x")
                with selectors.DefaultSelector() as selector:
                    selector.register(master, selectors.EVENT_READ)
                    if topic_case or search_case:

                        def painted(text: str, *, present: bool = True) -> None:
                            """Wait for text to appear or clear on the actual PTY."""
                            until = time.monotonic() + 10
                            while (
                                any(text in line for line in screen.display) != present
                            ):
                                if (
                                    process.poll() is not None
                                    or time.monotonic() >= until
                                ):
                                    state = bootstrap / "controller-state"
                                    pytest.fail(
                                        f"Expected {text!r}, present={present}\n"
                                        + "\n".join(screen.display)
                                        + (
                                            state.read_text()
                                            if state.exists()
                                            else diagnostic.read_text()
                                        )
                                        + (
                                            (bootstrap / "plugin-failure").read_text()
                                            if (bootstrap / "plugin-failure").exists()
                                            else ""
                                        )
                                    )
                                for key, _events in selector.select(0.1):
                                    data = os.read(key.fd, 65536)
                                    stream.feed(data)
                                    if b"\x1b[6n" in data:
                                        os.write(input_master, b"\x1b[1;1R")

                        if search_case:
                            painted("Memory: unknown")
                            os.write(master, b"\x1b[I")
                            painted("Memory: available | Capture: off | Pause: yes")
                            provider_requests = len(runtime.provider.receipts)
                            os.write(master, b"\x10")
                            painted("Search commands")
                            os.write(master, b"Search work vault")
                            painted("Work memory")
                            os.write(master, b"\r")
                            painted("Topic or term")
                            os.write(master, b"spindle")
                            painted("spindle")
                            os.write(master, b"\r")
                            painted("Work vault search results")
                            painted("raw/clippings/Spindle report.md:3-3")
                            painted("The fixture spindle counts all 18 samples.")
                            assert searched_note.read_bytes() == search_bytes
                            assert len(runtime.provider.receipts) == provider_requests
                            assert not (state / "inputs.json").exists()
                            assert not list((state / "jobs").glob("*.json"))
                            searches = [
                                r
                                for r in wire_requests
                                if r.get("command") == "vault-search"
                                and "instance" in r
                            ]
                            assert (
                                len(searches) == 1 and searches[0]["query"] == "spindle"
                            )
                            return

                        def review() -> None:
                            """Choose the command through the real palette."""
                            os.write(master, b"\x10")
                            painted("Search commands")
                            os.write(master, b"Suggest topic note")
                            painted("Work memory")
                            os.write(master, b"\r")
                            painted("Review topic suggestion")

                        painted("Memory: unknown")
                        os.write(master, b"\x1b[I")
                        painted("Memory: available | Capture: on")
                        target = vault / "wiki/concepts/Runner restart marker.md"
                        review()
                        painted("[A] Approve")
                        assert not target.exists()
                        painted("Saved reply (")
                        painted(excerpt)
                        painted("+++ wiki/concepts/Runner restart marker.md")
                        os.write(master, b"j" * 25)
                        painted("+Limitations:")
                        os.write(master, b"\x1b")
                        painted("Review topic suggestion", present=False)
                        assert not target.exists()

                        owner.control(owner.control_capability, "pause-all")
                        review()
                        painted("[A] Approve")
                        os.write(master, b"a")
                        painted("Capture is off or paused. No note saved.")
                        assert not target.exists()
                        owner.control(owner.control_capability, "resume-all")
                        owner.enable(
                            owner.control_capability,
                            writer,
                            destinations=("wiki/allowed/Result.md",),
                            mode="work-plan",
                            deadline=Deadline.after(15),
                        )
                        review()
                        painted("[A] Approve")
                        os.write(master, b"a")
                        painted("Topic note saved.")
                        content = target.read_text()
                        assert excerpt in content and checkpoint in content
                        assert "no independent verification" in content
                        for retained in (
                            cold_detail,
                            warm_detail,
                            caveat,
                            f"<{cold_link}>",
                            f"<{warm_link}>",
                        ):
                            assert retained in content
                        question = (
                            "For fixture, what do cold start and warm restart "
                            "show about the marker reset codes?"
                        )
                        fresh = prepare(
                            read, question, task=TaskFacts("general", "fixture")
                        )
                        relative = target.relative_to(vault).as_posix()
                        assert fresh.request.subject == "fixture"
                        (promoted,) = (
                            item
                            for item in fresh.recall_result.items
                            if item.citation.ref.path == relative
                        )
                        assert promoted.citation.ref.selector.startswith("Finding ")
                        assert promoted.provisional
                        for retained in (
                            cold_detail,
                            warm_detail,
                            caveat,
                            cold_link,
                            warm_link,
                        ):
                            assert retained in promoted.text
                        for avoided in (
                            prepare(
                                read,
                                "How do we budget for packaging?",
                                task=TaskFacts("general", "fixture"),
                            ),
                            prepare(
                                replace(read, lexical_roots=("wiki",)),
                                question,
                                task=TaskFacts("general", "other-project"),
                            ),
                        ):
                            assert all(
                                item.citation.ref.path != relative
                                for item in avoided.recall_result.items
                            )
                        review()
                        painted("This finding is already in the topic note.")
                        assert target.read_text() == content
                        os.write(master, b"\x1b")
                        painted("Review topic suggestion", present=False)
                        followup = (
                            "The marker is retained only for the synthetic runner."
                        )
                        newer = post_topic("Check the marker scope again.", followup)
                        review()
                        painted(followup)
                        painted("--- wiki/concepts/Runner restart marker.md")
                        assert target.read_text() == content
                        painted("Topic note saved.", present=False)
                        os.write(master, b"a")
                        painted("Review topic suggestion", present=False)
                        painted("Topic note saved.")
                        content = target.read_text()
                        assert (
                            excerpt in content
                            and followup in content
                            and newer in content
                        )
                        (target.parent / "Another marker.md").write_text(
                            "---\ntitle: Another marker\n"
                            "aliases: [Runner restart marker]\n---\n"
                        )
                        review()
                        painted("More than one topic matches")
                        painted("wiki/concepts/Another marker.md")
                        painted("wiki/concepts/Runner restart marker.md")
                        assert not any("[A] Approve" in row for row in screen.display)
                        assert target.read_text() == content
                        assert [
                            item["command"]
                            for item in wire_requests
                            if str(item["command"]).startswith("topic-")
                            and item.get("approval") != "fixture-copy"
                        ] == [
                            "topic-preview",
                            "topic-dismiss",
                            "topic-preview",
                            "topic-approve",
                            "topic-preview",
                            "topic-approve",
                            "topic-preview",
                            "topic-preview",
                            "topic-approve",
                            "topic-preview",
                        ]
                        return
                    focused = False
                    displayed = False
                    changed_root = False
                    released_frame = -1
                    resized = False
                    blurred = False
                    refocused = False
                    backlog_changed = False
                    disconnected = False
                    restarting = False
                    retry_reconstruction = False
                    state_step = 0
                    state_unknown_seen = False
                    pty_output = bytearray()
                    kernel_blocked = False
                    hold_started = False
                    output_held = False
                    held_write_seen = False
                    held_fill_bytes = 0
                    startup_label_seen = False
                    startup_cleaned = False
                    while not cadence.exists():
                        if case == "request-diagnostic-stale-selection":
                            if denied_reply_started.is_set() and not changed_root:
                                other = text_field(runtime.create_root("plan"), "id")
                                selected_root.write_text(other)
                                os.write(control_write, b"route-current\n")
                                changed_root = True
                            if changed_root and (bootstrap / "route-ready").exists():
                                release_denied_reply.set()
                                if (bootstrap / "controller-state").exists():
                                    observed = json.loads(
                                        (bootstrap / "controller-state").read_text()
                                    )
                                    if (
                                        "uncertain: bind:" in observed["status"]
                                        and "unavailableReason" not in observed
                                        and any(
                                            UNKNOWN_LABEL in row
                                            for row in screen.display
                                        )
                                    ):
                                        assert not any(
                                            REQUEST_UNAVAILABLE in row
                                            for row in screen.display
                                        )
                                        assert (
                                            not cadence.exists()
                                            and not delivered_requests
                                        )
                                        assert (
                                            sum(
                                                item.get("command") == "bind"
                                                for item in wire_requests
                                            )
                                            == 1
                                        )
                                        return
                        if (
                            case
                            in (
                                "startup-fallback-unavailable",
                                "startup-sdk-cleanup-unavailable",
                                "startup-observer-cleanup-unavailable",
                            )
                            and (bootstrap / "plugin-failure").exists()
                        ):
                            assert (bootstrap / "plugin-failure").read_text() == (
                                "Error: Memory client unavailable; "
                                "check supported Full TUI setup"
                                if case == "startup-fallback-unavailable"
                                else "Error: Memory client unavailable"
                            )
                            assert [item["command"] for item in wire_requests] == [
                                "register",
                                "disconnect",
                            ]
                            assert not read_selections and not delivered_requests
                            assert not cadence.exists()
                            assert b"synthetic-private" not in pty_output
                            assert b"/private/account" not in pty_output
                            return
                        if startup_diagnostic:
                            label = CLIENT_UNAVAILABLE
                            if (
                                (bootstrap / "controller-state").is_file()
                                and (bootstrap / "startup-listeners").is_file()
                                and any(label in row for row in screen.display)
                            ):
                                startup_label_seen = True
                                observed = json.loads(
                                    (bootstrap / "controller-state").read_text()
                                )
                                assert observed["startup"] is True
                                assert (
                                    observed["unavailableReason"] == "client-connection"
                                )
                                listeners = json.loads(
                                    (bootstrap / "startup-listeners").read_text()
                                )
                                assert (
                                    listeners["before"][:-1] == listeners["after"][:-1]
                                )
                                # The host's preexisting once-FRAME handler can be
                                # consumed while real startup awaits registration.
                                assert listeners["after"][-1] <= listeners["before"][-1]
                                if case == "startup-observer-unavailable":
                                    assert (
                                        listeners["hookAdds"]
                                        == listeners["hookRemoves"]
                                        == 1
                                    )
                                assert any(
                                    UNAVAILABLE_LABEL in row for row in screen.display
                                )
                                assert not read_selections and not delivered_requests
                                assert not (bootstrap / "plugin-failure").exists()
                                assert b"synthetic-private" not in pty_output
                                assert b"/private/account" not in pty_output
                                assert b"secret=not-a-secret" not in pty_output
                                if case == "startup-service-unavailable":
                                    assert wire_requests == [{"command": "register"}]
                                    return
                                if not startup_cleaned:
                                    assert (
                                        observed["releasedSlots"]
                                        == setup_released_slots
                                    )
                                    assert [
                                        item["command"] for item in wire_requests
                                    ] == [
                                        "register",
                                        "disconnect",
                                    ]
                                    os.write(control_write, b"disconnect\n")
                                    startup_cleaned = True
                            if (
                                startup_cleaned
                                and (bootstrap / "disconnected").exists()
                            ):
                                assert json.loads(
                                    (bootstrap / "disconnected").read_text()
                                ) == {"status": "uncertain"}
                                observed = json.loads(
                                    (bootstrap / "controller-state").read_text()
                                )
                                if case == "startup-fallback-cleanup-unavailable":
                                    assert (bootstrap / "slot-release-error").exists()
                                    if not restarting:
                                        os.write(control_write, b"restart\n")
                                        restarting = True
                                    elif (bootstrap / "restart-failure").exists():
                                        assert (
                                            bootstrap / "restart-failure"
                                        ).read_text() == (
                                            "Error: Memory client unavailable"
                                        )
                                        assert [
                                            item["command"] for item in wire_requests
                                        ] == ["register", "disconnect"]
                                        assert (
                                            not read_selections
                                            and not delivered_requests
                                        )
                                        assert b"synthetic-private" not in pty_output
                                        assert any(
                                            label in row for row in screen.display
                                        )
                                        return
                                if not any(
                                    label in row for row in screen.display
                                ) and observed["releasedSlots"] == (
                                    setup_released_slots + 1
                                ):
                                    assert startup_label_seen
                                    if not restarting:
                                        assert not read_selections
                                        os.write(master, b"\x1b[O")
                                        if (bootstrap / "native-blurred").exists():
                                            os.write(control_write, b"restart\n")
                                            restarting = True
                                    elif (bootstrap / "restarted").exists():
                                        assert not (
                                            bootstrap / "restart-failure"
                                        ).exists()
                                        if not refocused:
                                            os.write(master, b"\x1b[I")
                                            refocused = True
                                        if any(
                                            AVAILABLE_OFF_LABEL in row
                                            for row in screen.display
                                        ):
                                            assert read_selections
                                            assert not delivered_requests
                                            assert not cadence.exists()
                                            assert (
                                                sum(
                                                    item["command"] == "register"
                                                    for item in wire_requests
                                                )
                                                == 2
                                            )
                                            return
                        if output_held:
                            held_workers = blocked_output_writes()
                            if held_workers and not held_write_seen:
                                (module_dir / "semantic-hold-kernel.json").write_text(
                                    json.dumps(
                                        {
                                            "case": case,
                                            "pid": process.pid,
                                            "eagain_fill_bytes": held_fill_bytes,
                                            "blocked_worker_write_fd1": held_workers,
                                            "cadence_exists": cadence.exists(),
                                            "delivered_attempts": len(
                                                delivered_requests
                                            ),
                                        }
                                    )
                                )
                                held_write_seen = True
                        if state_case:
                            labels = (
                                "Memory: available | Capture: on | Pause: no",
                                "Memory: available | Capture: off | Pause: no",
                                "Memory: available | Capture: off | Pause: yes",
                                (
                                    "Memory: unavailable | Capture: unknown | "
                                    "Pause: unknown"
                                ),
                            )
                            if any(labels[state_step] in row for row in screen.display):
                                assert not cadence.exists()
                                if partial_state_case and state_step < 3:
                                    assert any(
                                        "Partial: 6 omitted, 1 pending" in row
                                        for row in screen.display
                                    )
                                if state_step == 0:
                                    owner.control(
                                        owner.control_capability, "off", context=writer
                                    )
                                elif state_step == 1:
                                    owner.control(owner.control_capability, "pause-all")
                                elif state_step == 2:
                                    read_allowed = False
                                else:
                                    assert state_unknown_seen
                                    assert not (
                                        vault / "wiki/allowed/Result.md"
                                    ).exists()
                                    assert not any(
                                        "Pending memory review" in row
                                        for row in screen.display
                                    )
                                    return
                                state_step += 1
                                os.write(master, b"a")
                        if (
                            preaccept_case
                            and recovery_requests
                            and not retry_reconstruction
                        ):
                            assert not cadence.exists()
                            screen.reset()
                            displayed = False
                            display_seen.clear()
                            retry_reconstruction = True
                        if (bootstrap / "controller-state").exists():
                            observed_state = json.loads(
                                (bootstrap / "controller-state").read_text()
                            )
                            if case == "request-diagnostic-selection":
                                reason = REQUEST_UNAVAILABLE
                                if (
                                    not changed_root
                                    and observed_state.get("unavailableReason")
                                    == "request-unavailable"
                                    and any(reason in row for row in screen.display)
                                ):
                                    assert (
                                        observed_state["unavailableReason"]
                                        == "request-unavailable"
                                    )
                                    assert (
                                        not cadence.exists() and not delivered_requests
                                    )
                                    assert not any(
                                        "Memory: available" in row
                                        for row in screen.display
                                    )
                                    other = text_field(
                                        runtime.create_root("plan"), "id"
                                    )
                                    selected_root.write_text(other)
                                    os.write(control_write, b"route-current\n")
                                    changed_root = True
                                elif (
                                    changed_root
                                    and (bootstrap / "route-ready").exists()
                                    and "unavailableReason" not in observed_state
                                    and any(
                                        UNKNOWN_LABEL in row for row in screen.display
                                    )
                                    and not any(reason in row for row in screen.display)
                                ):
                                    assert "unavailableReason" not in observed_state
                                    assert (
                                        not cadence.exists() and not delivered_requests
                                    )
                                    assert (
                                        sum(
                                            item.get("command") == "bind"
                                            for item in wire_requests
                                        )
                                        == 1
                                    )
                                    return
                            if (
                                case == "personal"
                                and "denied: bind" in observed_state["status"]
                            ):
                                assert not cadence.exists()
                                break
                            if (
                                case == "candidate-226-read-denied"
                                and "Client command denied: bind"
                                in observed_state["status"]
                            ):
                                assert not cadence.exists()
                                assert not displayed
                                assert not delivered_requests
                                assert wire_requests
                                return
                            if (
                                case in ("backlog-before-ack", "read-before-ack")
                                and "denied: delivered" in observed_state["status"]
                            ):
                                assert backlog_changed and displayed
                                assert not cadence.exists()
                                break
                            assert "denied" not in observed_state["status"] or (
                                state_case
                                and state_step == 3
                                or case == "request-diagnostic-selection"
                                or case == "request-diagnostic-stale-selection"
                            ), (
                                observed_state,
                                [
                                    (path.name, sha256(path.read_bytes()).hexdigest())
                                    for path in (entry, source, manifest, cli)
                                ],
                                json.loads(policy.read_text())["sources"],
                            )
                            if case == "root-before-write":
                                if (
                                    not changed_root
                                    and held_write_seen
                                    and observed_state["status"] == "prepare:ready"
                                ):
                                    assert not cadence.exists()
                                    os.write(control_write, b"home\n")
                                    changed_root = True
                                elif (
                                    changed_root
                                    and released_frame < 0
                                    and observed_state["rows"] == 0
                                ):
                                    assert not cadence.exists()
                                    released_frame = observed_state["frame"]
                                    output_held = False
                                elif (
                                    released_frame >= 0
                                    and observed_state["frame"] > released_frame
                                ):
                                    assert observed_state["rows"] == 0
                                    assert not cadence.exists()
                                    break
                            if case == "blur-retry":
                                if (
                                    not blurred
                                    and held_write_seen
                                    and observed_state["status"] == "prepare:ready"
                                ):
                                    assert not cadence.exists()
                                    os.write(master, b"\x1b[O")
                                    blurred = True
                                elif (
                                    blurred
                                    and released_frame < 0
                                    and not observed_state["focused"]
                                    and observed_state["rows"] == 0
                                ):
                                    assert not cadence.exists()
                                    released_frame = observed_state["frame"]
                                    output_held = False
                                elif (
                                    released_frame >= 0
                                    and not refocused
                                    and observed_state["frame"] > released_frame
                                ):
                                    assert not cadence.exists()
                                    os.write(master, b"\x1b[I")
                                    refocused = True
                            if (
                                case == "backlog-before-ack"
                                and held_write_seen
                                and not backlog_changed
                                and observed_state["status"] == "prepare:ready"
                            ):
                                assert not cadence.exists()
                                note = vault / "wiki/allowed/Uncertain.md"
                                note.write_text(
                                    note.read_text().replace(
                                        "confirmation: provisional",
                                        "confirmation: disputed",
                                    )
                                )
                                backlog_changed = True
                                output_held = False
                            if (
                                case == "read-before-ack"
                                and held_write_seen
                                and not backlog_changed
                                and observed_state["status"] == "prepare:ready"
                            ):
                                assert not cadence.exists()
                                # This is the operator-owned public select_read gate,
                                # not a grant or a claim supplied by UI/worker JSON.
                                read_allowed = False
                                backlog_changed = True
                                output_held = False
                            if case in ("disconnect-retry", "lost-disconnect-response"):
                                if (
                                    not disconnected
                                    and held_write_seen
                                    and observed_state["status"] == "prepare:ready"
                                ):
                                    assert not cadence.exists()
                                    os.write(control_write, b"disconnect\n")
                                    disconnected = True
                                elif (
                                    disconnected
                                    and (bootstrap / "disconnected").exists()
                                    and not restarting
                                ):
                                    assert json.loads(
                                        (bootstrap / "disconnected").read_text()
                                    ) == {
                                        "status": (
                                            "uncertain"
                                            if case == "lost-disconnect-response"
                                            else "effective"
                                        )
                                    }
                                    if case == "lost-disconnect-response":
                                        assert len(lost_disconnect_responses) == 1
                                        assert len(recovery_requests) == 1
                                        assert len(recovery_responses) == 1
                                        assert (
                                            len(
                                                [
                                                    command
                                                    for command in wire_requests
                                                    if command.get("command")
                                                    == "disconnect"
                                                ]
                                            )
                                            == 2
                                        )
                                    assert not cadence.exists()
                                    if not blurred:
                                        # Focus reports are edge-triggered. Observe
                                        # native blur before focusing the new client.
                                        os.write(master, b"\x1b[O")
                                        blurred = True
                                    elif (bootstrap / "native-blurred").exists():
                                        output_held = False
                                        os.write(control_write, b"restart\n")
                                        restarting = True
                                elif (
                                    restarting
                                    and (bootstrap / "restarted").exists()
                                    and not refocused
                                ):
                                    assert not cadence.exists()
                                    screen.reset()
                                    displayed = False
                                    os.write(master, b"\x1b[I")
                                    refocused = True
                        if (
                            case
                            in (
                                "candidate-226-bootstrap-revision-drift",
                                "candidate-226-executable-selection-drift",
                                "candidate-226-bootstrap-schema-drift",
                                "candidate-226-bootstrap-envelope-drift",
                                "candidate-226-policy-drift",
                                "obsolete-client-v1-descriptor",
                                "mixed-client-family-descriptor",
                                "stale-client-family-revision",
                            )
                            and (bootstrap / "plugin-failure").exists()
                        ):
                            assert (
                                bootstrap / "actual-app-version"
                            ).read_text() == CANDIDATE.version
                            error = (bootstrap / "plugin-failure").read_text()
                            expected_error = {
                                "candidate-226-bootstrap-revision-drift": (
                                    "Candidate descriptor family mismatch"
                                ),
                                "candidate-226-executable-selection-drift": (
                                    "Protected official executable required"
                                ),
                                "candidate-226-bootstrap-schema-drift": (
                                    "Exact candidate bootstrap required"
                                ),
                                "candidate-226-bootstrap-envelope-drift": (
                                    "Exact candidate bootstrap required"
                                ),
                                "candidate-226-policy-drift": (
                                    "Client command denied: register"
                                ),
                                "obsolete-client-v1-descriptor": (
                                    "Candidate descriptor family mismatch"
                                ),
                                "mixed-client-family-descriptor": (
                                    "Candidate descriptor family mismatch"
                                ),
                                "stale-client-family-revision": (
                                    "Candidate descriptor family mismatch"
                                ),
                            }[case]
                            assert expected_error in error
                            assert not cadence.exists()
                            if case == "candidate-226-policy-drift":
                                assert wire_requests == [{"command": "register"}]
                            else:
                                assert not wire_requests
                            assert not read_selections
                            assert not displayed
                            return
                        assert not (bootstrap / "plugin-failure").exists(), (
                            (bootstrap / "plugin-failure").read_text()
                            if (bootstrap / "plugin-failure").exists()
                            else ""
                        )
                        assert process.poll() is None, diagnostic.read_text()
                        assert time.monotonic() < deadline, (
                            (bootstrap / "controller-state").read_text()
                            if (bootstrap / "controller-state").exists()
                            else diagnostic.read_text()
                        )
                        if output_held:
                            Event().wait(0.02)
                        for key, _ in () if output_held else selector.select(0.02):
                            data = os.read(key.fd, 65536)
                            pty_output.extend(data)
                            stream.feed(data)
                            if b"\x1b[6n" in data:
                                os.write(input_master, b"\x1b[1;1R")
                        if (bootstrap / "plugin-mounted").exists():
                            if hold_case and not hold_started:
                                # The semantic root/blur/read/recovery cases retain
                                # their branches. Hold actual kernel stdout instead
                                # of JS cork, which cannot hold 0.8.1's native thread.
                                held_fill_bytes = fill_output_queue()
                                hold_started = True
                                output_held = True
                            if (
                                case
                                in (
                                    "candidate-226-kernel-backpressure",
                                    "candidate-226-kernel-write-failure",
                                )
                                and not kernel_blocked
                            ):
                                assert fill_fd is not None
                                # Independent file description: O_NONBLOCK never
                                # changes the actual CLI's stdout flags or writer.
                                # Stop reading master and fill the real slave queue
                                # until the Linux kernel itself returns EAGAIN.
                                filled = fill_output_queue()
                                os.write(input_master, b"\x1b[I")
                                focused = True
                                blocked_since = None
                                # Bind, read and prepare share the case deadline; a
                                # slow host can spend more than 5 s reaching ready.
                                while True:
                                    assert not cadence.exists()
                                    assert not delivered_requests
                                    assert process.poll() is None
                                    blocked_writes = blocked_output_writes()
                                    current = (
                                        json.loads(
                                            (bootstrap / "controller-state").read_text()
                                        )
                                        if (bootstrap / "controller-state").exists()
                                        else {}
                                    )
                                    now = time.monotonic()
                                    assert now < deadline, (
                                        current,
                                        blocked_writes,
                                        filled,
                                    )
                                    if (
                                        blocked_writes
                                        and current.get("status") == "prepare:ready"
                                    ):
                                        assert current["rows"] == 2
                                        if blocked_since is None:
                                            blocked_since = now
                                        if now - blocked_since >= 0.7:
                                            break
                                    else:
                                        blocked_since = None
                                    Event().wait(0.02)
                                kernel_blocked = True
                                (module_dir / "kernel-write-evidence.json").write_text(
                                    json.dumps(
                                        {
                                            "case": case,
                                            "pid": process.pid,
                                            "pty_fill_bytes_before_eagain": filled,
                                            "blocked_worker_write_fd1": blocked_writes,
                                            "controller": current,
                                            "blocked_seconds": time.monotonic()
                                            - blocked_since,
                                            "delivered_attempts": len(
                                                delivered_requests
                                            ),
                                            "cadence_exists": cadence.exists(),
                                        }
                                    )
                                )
                                if case == "candidate-226-kernel-write-failure":
                                    # Deliberate terminal loss while the identified
                                    # native worker is actually blocked on this FD.
                                    # This is not shutdown/interruption evidence.
                                    os.close(master)
                                    master = -1
                                    failure_deadline = min(
                                        deadline, time.monotonic() + 5
                                    )
                                    native_error = bootstrap / "native-render-error"
                                    while True:
                                        traced = syscall_log.read_text()
                                        failed_write = any(
                                            re.search(
                                                rf"^{tid}\s+"
                                                r"(?:write\(1,|<\.\.\. write resumed>)"
                                                r"[^\n]*= -1 EIO",
                                                traced,
                                                re.MULTILINE,
                                            )
                                            for tid, _ in blocked_writes
                                        )
                                        assert time.monotonic() < failure_deadline, (
                                            diagnostic.read_text(),
                                            traced[-4096:],
                                        )
                                        if failed_write:
                                            break
                                        assert not cadence.exists()
                                        assert not delivered_requests
                                        Event().wait(0.02)
                                    assert not cadence.exists()
                                    assert not delivered_requests
                                    assert not displayed
                                    (
                                        module_dir / "kernel-write-failure.log"
                                    ).write_bytes(
                                        native_error.read_bytes()
                                        if native_error.exists()
                                        else b"No public render:error before "
                                        b"observed FD1 EIO\n"
                                    )
                                    return
                                # Resume independent master reads. Only the actual
                                # completed native output may now issue delivery.
                            if case == "unknown-focus":
                                reported = (
                                    json.loads(
                                        (bootstrap / "controller-state").read_text()
                                    )
                                    if (bootstrap / "controller-state").exists()
                                    else {}
                                )
                                if reported.get("frame", 0) >= 3:
                                    assert reported["focused"] is False
                                    assert not cadence.exists()
                                    break
                            elif not focused:
                                if state_case:
                                    state_unknown_seen = any(
                                        (
                                            "Memory: unknown | Capture: unknown | "
                                            "Pause: unknown"
                                        )
                                        in row
                                        for row in screen.display
                                    )
                                    if not state_unknown_seen:
                                        continue
                                os.write(master, b"\x1b[I")
                                focused = True
                        if (
                            case in ("clipped", "resize-retry")
                            and not resized
                            and (bootstrap / "controller-state").exists()
                        ):
                            reported = json.loads(
                                (bootstrap / "controller-state").read_text()
                            )
                            if (
                                reported.get("status") == "prepare:ready"
                                and reported.get("rows") == 2
                                and reported.get("denial")
                                in ("frame-scope", "final-cells")
                            ):
                                assert reported["cellMatch"] is False
                                assert not cadence.exists()
                                if case == "clipped":
                                    break
                                # Match the actual kernel PTY size before SIGWINCH.
                                fcntl.ioctl(
                                    master,
                                    termios.TIOCSWINSZ,
                                    struct.pack("HHHH", 32, 120, 0, 0),
                                )
                                os.kill(process.pid, signal.SIGWINCH)
                                screen.resize(lines=32, columns=120)
                                resized = True
                        expected = [
                            "Pending memory review. Uncertainty is not confirmation; "
                            "job receipts are historical.",
                            "- observation: provisional "
                            f"[[wiki/allowed/{uncertain_name}]]",
                        ]
                        if case == "candidate-226-unicode":
                            # pyte does not model ZWJ graphemes. Reconstruct literal
                            # UTF-8 from actual native PTY output, removing only CSI
                            # controls that can split wide/combining glyph writes.
                            printable = re.sub(
                                rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", bytes(pty_output)
                            )
                            complete = all(
                                line.encode() in printable for line in expected
                            )
                        else:
                            complete = all(
                                screen.display[index].startswith(line)
                                for index, line in enumerate(expected)
                            )
                        if not displayed and complete:
                            assert not cadence.exists(), (
                                "cadence preceded independent display observation"
                            )
                            displayed = True
                            (module_dir / "terminal-before-acceptance.bin").write_bytes(
                                pty_output
                            )
                            display_seen.set()
                    if hold_case:
                        assert hold_started and held_write_seen
                    if case not in (
                        "delivered",
                        "resize-retry",
                        "blur-retry",
                        "disconnect-retry",
                        "lost-disconnect-response",
                        "lost-delivered-response",
                        "lost-delivered-response-http-error",
                        "lost-recovery-response",
                        "recovery-response-budget",
                        "lost-delivered-before-acceptance",
                        "expiry-interaction",
                        "expiry-registration-latency",
                        "expiry-acceptance-latency",
                        "expiry-descriptor-crossing",
                        "expiry-root-interaction",
                        "next-local-day-interaction",
                        "candidate-226-delivered",
                        "candidate-226-unicode",
                        "candidate-226-verifier-source-drift",
                        "candidate-226-kernel-backpressure",
                        "candidate-226-lost-delivered-before-acceptance",
                    ):
                        assert not cadence.exists()
                        return
                    assert focused and displayed
                    if case == "candidate-226-kernel-backpressure":
                        assert kernel_blocked
                    assert (
                        bootstrap / "actual-app-version"
                    ).read_text() == CANDIDATE.version
                    assert len(delivered_requests) == (2 if preaccept_case else 1)
                    delivered = json.loads(
                        delivered_requests[-1].split(b"\r\n\r\n")[-1]
                    )
                    assert delivered["observation"]["root"] == root
                    assert delivered["observation"]["session"] == root
                    assert delivered["observation"]["summary"] == "\n".join(expected)
                    assert display_seen.is_set()
                    if case in ("disconnect-retry", "lost-disconnect-response"):
                        assert disconnected and restarting and refocused
                    persisted = json.loads(cadence.read_text())
                    assert persisted["version"] == 1
                    assert len(persisted["deliveries"]) == 1
                    record = next(iter(persisted["deliveries"].values()))
                    assert (
                        record["date"]
                        == datetime.now(UTC).astimezone(local_zone).date().isoformat()
                    )
                    assert len(record["fingerprint"]) == 64
                    while True:
                        reported = json.loads(
                            (bootstrap / "controller-state").read_text()
                        )
                        if case in (
                            "lost-delivered-response",
                            "lost-delivered-response-http-error",
                            "lost-recovery-response",
                            "recovery-response-budget",
                        ):
                            if (
                                lost_responses
                                and reported["rows"] == 0
                                and reported["status"]
                                not in (
                                    "registered",
                                    "bind",
                                    "read-state",
                                    "read:capture-off",
                                    "read:capture-on",
                                    "prepare:ready",
                                    "delivered-command",
                                )
                            ):
                                assert len(delivered_requests) == 1
                                assert len(lost_responses) == 1
                                authentic = json.loads(lost_responses[0])
                                assert authentic["status"] == "recorded"
                                if case == "lost-delivered-response-http-error":
                                    assert len(altered_headers) == 1
                                    assert (
                                        b" 500 " in altered_headers[0].splitlines()[0]
                                    )
                                    length = re.search(
                                        rb"Content-Length: (\d+)", altered_headers[0]
                                    )
                                    assert length is not None
                                    assert int(length[1]) == len(lost_responses[0]) - 1
                                command = json.loads(
                                    delivered_requests[0].split(b"\r\n\r\n")[-1]
                                )
                                assert command["observation"]["root"] == root
                                assert command["observation"]["session"] == root
                                assert command["observation"]["summary"] == "\n".join(
                                    expected
                                )
                                assert command["sequence"] == authentic["sequence"]
                                assert command["generation"] == authentic["generation"]
                                if (
                                    case == "recovery-response-budget"
                                    and len(recovery_responses) == 2
                                    and "; recovery:" in reported["status"]
                                ):
                                    assert len(recovery_requests) == 2
                                    assert (
                                        json.loads(recovery_responses[0])["instance"]
                                        != (
                                            json.loads(recovery_responses[1])[
                                                "instance"
                                            ]
                                        )
                                    )
                                    os.write(control_write, b"disconnect\n")
                                    while not (bootstrap / "disconnected").exists():
                                        assert time.monotonic() < deadline
                                        selector.select(0.02)
                                    assert json.loads(
                                        (bootstrap / "disconnected").read_text()
                                    ) == {"status": "uncertain"}
                                    assert len(recovery_requests) == 2
                                    assert len(delivered_requests) == 1
                                    assert (
                                        cadence.read_bytes()
                                        == cadence_before_recovery[0]
                                    )
                                    break
                                if recovery_responses:
                                    response_status = json.loads(
                                        recovery_responses[-1]
                                    )["status"]
                                    assert response_status == "recovered", (
                                        "backend recover unsupported"
                                    )
                                elif "; recovery:" in reported["status"]:
                                    assert recovery_requests, (
                                        "no bootstrap recovery sent"
                                    )
                                if reported["status"] != "prepare:unchanged":
                                    assert time.monotonic() < deadline, reported
                                    selector.select(0.02)
                                    continue
                                expected_recoveries = (
                                    2 if case == "lost-recovery-response" else 1
                                )
                                assert len(recovery_requests) == expected_recoveries
                                assert len(recovery_responses) == expected_recoveries
                                for raw in recovery_requests:
                                    assert json.loads(raw.split(b"\r\n\r\n")[-1]) == {
                                        "command": "recover"
                                    }
                                if expected_recoveries == 2:
                                    assert (
                                        json.loads(recovery_responses[0])["instance"]
                                        != (
                                            json.loads(recovery_responses[1])[
                                                "instance"
                                            ]
                                        )
                                    )
                                replacement = json.loads(recovery_responses[-1])
                                assert set(replacement) == {
                                    "status",
                                    "instance",
                                    "sequence",
                                    "generation",
                                    "lifetime_ms",
                                }
                                assert replacement["instance"] != command["instance"]
                                assert replacement["sequence"] == 0
                                assert replacement["generation"] == 0
                                assert replacement["lifetime_ms"] == 300000
                                assert reported["capture"] is False
                                assert (
                                    cadence.read_bytes() == cadence_before_recovery[0]
                                )
                                os.write(control_write, b"disconnect\n")
                                while not (bootstrap / "disconnected").exists():
                                    assert time.monotonic() < deadline
                                    selector.select(0.02)
                                assert json.loads(
                                    (bootstrap / "disconnected").read_text()
                                ) == {"status": "effective"}
                                os.write(control_write, b"restart\n")
                                while not (bootstrap / "restarted").exists():
                                    assert time.monotonic() < deadline
                                    assert not (bootstrap / "restart-failure").exists()
                                    selector.select(0.02)
                                assert json.loads(cadence.read_text()) == persisted
                                assert (
                                    cadence.read_bytes() == cadence_before_recovery[0]
                                )
                                assert (
                                    "confirmation: provisional"
                                    in (vault / "wiki/allowed/Uncertain.md").read_text()
                                )
                                break
                        elif reported["status"] == "recorded":
                            assert reported["capture"] is False
                            if case == "candidate-226-verifier-source-drift":
                                original_cadence = cadence.read_bytes()
                                requests_before_drift = len(wire_requests)
                                with source.open("a") as changed:
                                    changed.write(
                                        "\n// unapproved post-attestation edit\n"
                                    )
                                os.write(master, b"a")
                                while True:
                                    current = json.loads(
                                        (bootstrap / "controller-state").read_text()
                                    )
                                    if current.get("unavailableReason") == (
                                        "request-unavailable"
                                    ) and any(
                                        REQUEST_UNAVAILABLE in row
                                        for row in screen.display
                                    ):
                                        assert current["rows"] == 0
                                        assert (
                                            len(wire_requests) == requests_before_drift
                                        )
                                        assert len(delivered_requests) == 1
                                        assert cadence.read_bytes() == original_cadence
                                        assert (
                                            "Candidate runtime identity changed"
                                            not in current["status"]
                                        )
                                        return
                                    # 2.2.7 may reload the edited source before the
                                    # running instance reports it. The reloaded client
                                    # may only ask to register and must stay refused.
                                    if (
                                        current.get("unavailableReason")
                                        == "client-connection"
                                        and current.get("startup") is True
                                        and any(
                                            CLIENT_UNAVAILABLE in row
                                            for row in screen.display
                                        )
                                    ):
                                        assert any(
                                            UNAVAILABLE_LABEL in row
                                            for row in screen.display
                                        )
                                        assert wire_requests[
                                            requests_before_drift:
                                        ] == [{"command": "register"}]
                                        assert len(delivered_requests) == 1
                                        assert cadence.read_bytes() == original_cadence
                                        assert selected_profile is not None
                                        with pytest.raises(CaptureDenied):
                                            _ = selected_profile.family_revision
                                        return
                                    assert time.monotonic() < deadline, current
                                    for key, _ in selector.select(0.02):
                                        stream.feed(os.read(key.fd, 65536))
                            if expiry_case:
                                original = cadence.read_bytes()
                                assert (
                                    record["date"]
                                    != datetime.now(UTC).date().isoformat()
                                )
                                writer = owner.observe(root, Deadline.after(15))
                                owner.control(owner.control_capability, "pause-all")
                                clock_advance = 301.0
                                if case in (
                                    "expiry-registration-latency",
                                    "expiry-acceptance-latency",
                                    "expiry-descriptor-crossing",
                                ):
                                    assert registration_reply_started
                                    clock_advance = (
                                        (
                                            registration_request_times[0]
                                            if case == "expiry-acceptance-latency"
                                            else registration_reply_started[0]
                                        )
                                        + (
                                            294.0
                                            if case == "expiry-descriptor-crossing"
                                            else 300.25
                                        )
                                        - host_monotonic()
                                    )
                                    gap = bootstrap / "clock-gap-ms"
                                    gap.write_text(str(clock_advance * 1000))
                                    gap.chmod(0o600)
                                advance_action = (
                                    "advance-day"
                                    if case == "next-local-day-interaction"
                                    else "advance-clock"
                                )
                                if case == "next-local-day-interaction":
                                    wall_advance = 86400.0
                                    screen.reset()
                                    display_seen.clear()
                                os.write(control_write, advance_action.encode() + b"\n")
                                while True:
                                    if (bootstrap / "control-ack").exists() and (
                                        bootstrap / "control-ack"
                                    ).read_text() == advance_action:
                                        break
                                    assert time.monotonic() < deadline
                                    selector.select(0.02)
                                current_root = root
                                if case == "expiry-root-interaction":
                                    current_root = text_field(
                                        runtime.create_root("plan"), "id"
                                    )
                                    selected_root.write_text(current_root)
                                    os.write(control_write, b"route-current\n")
                                    while not (bootstrap / "route-ready").exists():
                                        assert time.monotonic() < deadline
                                        selector.select(0.02)
                                old_commands = len(wire_requests)
                                if case == "expiry-descriptor-crossing":
                                    os.write(
                                        control_write, b"arm-descriptor-crossing\n"
                                    )
                                    while (bootstrap / "control-ack").read_text() != (
                                        "arm-descriptor-crossing"
                                    ):
                                        assert time.monotonic() < deadline
                                        selector.select(0.02)
                                    # The native key's production listener schedules
                                    # its read first. A later fixture microtask moves
                                    # only the host clock across its real descriptor
                                    # await. No filesystem result or FRAME is mocked.
                                    clock_advance += 7.0
                                os.write(master, b"a")
                                while True:
                                    if case == "next-local-day-interaction":
                                        if not display_seen.is_set() and all(
                                            screen.display[index].startswith(line)
                                            for index, line in enumerate(expected)
                                        ):
                                            assert cadence.read_bytes() == original
                                            display_seen.set()
                                    current = json.loads(
                                        (bootstrap / "controller-state").read_text()
                                    )
                                    registrations = [
                                        json.loads(raw)
                                        for raw in wire_responses
                                        if json.loads(raw).get("status") == "registered"
                                    ]
                                    if "denied" in current["status"]:
                                        assert len(registrations) == 2, (
                                            "lease timing gap closed client",
                                            current,
                                        )
                                    if (
                                        case == "next-local-day-interaction"
                                        and len(delivered_requests) == 2
                                        and current["status"] == "recorded"
                                    ):
                                        assert display_seen.is_set()
                                        assert len(registrations) == 2
                                        first, second = [
                                            json.loads(raw.split(b"\r\n\r\n")[-1])
                                            for raw in delivered_requests
                                        ]
                                        assert second["instance"] != first["instance"]
                                        assert (
                                            second["observation"]["frameId"]
                                            > (first["observation"]["frameId"])
                                        )
                                        updated = json.loads(cadence.read_text())
                                        assert len(updated["deliveries"]) == 1
                                        new_record = next(
                                            iter(updated["deliveries"].values())
                                        )
                                        assert (
                                            new_record["date"]
                                            == (
                                                datetime.fromisoformat(
                                                    record["date"]
                                                ).date()
                                                + timedelta(days=1)
                                            ).isoformat()
                                        )
                                        assert (
                                            new_record["fingerprint"]
                                            == record["fingerprint"]
                                        )
                                        assert not recovery_requests
                                        break
                                    if (
                                        "lease expired" in current["status"]
                                        and "; recovery:" in current["status"]
                                    ):
                                        assert len(registrations) == 2, (
                                            "known expiry stalled eligible interaction"
                                        )
                                    if current["status"] == "prepare:unchanged":
                                        assert len(registrations) == 2
                                        if case == "expiry-descriptor-crossing":
                                            assert (
                                                bootstrap / "clock-crossed"
                                            ).exists()
                                            assert not any(
                                                command.get("instance")
                                                == registrations[0]["instance"]
                                                for command in wire_requests[
                                                    old_commands:
                                                ]
                                            ), "old command crossed descriptor"
                                        if case == "expiry-acceptance-latency":
                                            assert len(registration_request_times) == 2
                                            assert registration_request_times[1] >= (
                                                registration_reply_started[0] + 300
                                            ), "ordinary renewal was early"
                                        assert (
                                            registrations[0]["instance"]
                                            != (registrations[1]["instance"])
                                        )
                                        assert cadence.read_bytes() == original
                                        assert not recovery_requests
                                        assert len(delivered_requests) == 1
                                        assert any(
                                            command.get("command") == "bind"
                                            and command.get("instance")
                                            == registrations[1]["instance"]
                                            and command.get("session_id")
                                            == current_root
                                            for command in wire_requests
                                        )
                                        assert (
                                            owner.status(writer, Deadline.after(15))[
                                                "paused"
                                            ]
                                            is True
                                        )
                                        if any(
                                            (
                                                "Memory: available | Capture: off | "
                                                "Pause: yes"
                                            )
                                            in row
                                            for row in screen.display
                                        ):
                                            # Current protected routing is then revoked
                                            # at the real host profile, not by UI JSON.
                                            profile.write_text("{}")
                                            os.write(master, b"a")
                                            while not any(
                                                (
                                                    "Memory: unavailable | "
                                                    "Capture: unknown | "
                                                    "Pause: unknown"
                                                )
                                                in row
                                                for row in screen.display
                                            ):
                                                assert time.monotonic() < deadline
                                                for key, _ in selector.select(0.02):
                                                    stream.feed(os.read(key.fd, 65536))
                                            assert cadence.read_bytes() == original
                                            assert len(delivered_requests) == 1
                                            assert not recovery_requests
                                            break
                                    assert time.monotonic() < deadline, current
                                    for key, _ in selector.select(0.02):
                                        stream.feed(os.read(key.fd, 65536))
                                break
                            if preaccept_case:
                                assert retry_reconstruction and displayed
                                assert len(delivered_requests) == 2
                                assert len(recovery_requests) == 1
                                assert len(recovery_responses) == 1
                                first, second = [
                                    json.loads(raw.split(b"\r\n\r\n")[-1])
                                    for raw in delivered_requests
                                ]
                                replacement = json.loads(recovery_responses[0])
                                assert replacement["status"] == "recovered"
                                assert second["instance"] == replacement["instance"]
                                assert second["instance"] != first["instance"]
                                assert (
                                    second["observation"]["frameId"]
                                    > first["observation"]["frameId"]
                                )
                                assert second["observation"]["summary"] == "\n".join(
                                    expected
                                )
                                assert not lost_responses
                            break
                        assert time.monotonic() < deadline, reported
                        time.sleep(0.02)
        finally:
            if selected_profile is not None:
                selected_profile.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            os.close(gate_write)
            os.close(control_write)
            if master >= 0:
                os.close(master)
            if case == "candidate-226-kernel-write-failure":
                os.close(input_master)
            if fill_fd is not None:
                os.close(fill_fd)


def test_suspend_across_blocked_native_write_denies_then_retries(
    tui_fixture: tuple[Path, Path],
) -> None:
    """Suspend a real kernel-blocked frame, then require fresh retry output."""
    fixture = Path(os.environ["WORK_MEMORY_TUI_FIXTURE"])
    sys.path.insert(0, str(fixture / "python"))
    try:
        pyte = pytest.importorskip("pyte")
    finally:
        sys.path.pop(0)
    bun, directory = tui_fixture
    source = directory / "blocked.ts"
    source.write_text(
        r"""
import assert from "node:assert/strict";
import {createCliRenderer, TextRenderable, CliRenderEvents} from "@opentui/core";
import {FrameDeliveryObserver} from "./tui.tsx";
import {createReadStream} from "node:fs";
const renderer = await createCliRenderer({width: 80, height: 24,
  consoleMode: "disabled", useMouse: false, exitOnCtrlC: false, exitSignals: [],
  screenMode: "alternate-screen"});
const summary = "[[Synthetic]] job_7 pending";
const row = new TextRenderable(renderer, {content: "waiting", width: 38, height: 1,
  fg: "#ffffff", bg: "#000000", wrapMode: "none"});
renderer.root.add(row);
// Real native scene traffic outside the source row. A tiny 95-byte diff can fit
// after transient PTY EAGAIN as the kernel moves queued bytes into its read buffer.
// Alternating actual cell colors makes this pending frame larger than that slack;
// no renderer flag, writer replacement or synthetic FRAME is used as block proof.
const traffic = [];
for (let y = 1; y < 24; y++) for (let x = 0; x < 80; x++) {
  const cell = new TextRenderable(renderer, {content: ".", width: 1, height: 1,
    position: "absolute", left: x, top: y, fg: x % 2 ? "#ff0000" : "#00ff00",
    bg: "#000000", wrapMode: "none"});
  renderer.root.add(cell); traffic.push(cell);
}
let phase = "unknown";
let generation = 1;
const observer = new FrameDeliveryObserver(renderer, () => ({root: "synthetic-root",
  session: "synthetic-root", generation, selected: true, connected: true,
  summary, rows: [row]}), observation => {
  assert.equal(phase, "retry", "observation before blocked frame cancellation");
  assert.equal(observation.generation, 2);
  process.stderr.write("OBSERVED:" + JSON.stringify(observation) + "\n");
});
renderer.on(CliRenderEvents.FOCUS, () => {
  phase = "blocked";
  row.content = summary;
  traffic.forEach((cell, index) => {cell.fg = index % 2 ? "#00ff00" : "#ff0000"});
  renderer.requestRender();
});
// Observe paint staging only. This public hook is NOT a final-cell/write receipt.
renderer.addPostProcessFn(() => {
  if (phase === "blocked") process.stderr.write("BLOCKED_FRAME\n");
});
renderer.once(CliRenderEvents.FRAME, () => process.stderr.write("UNKNOWN_FRAME\n"));
const controls = createReadStream("", {fd: Number(process.env.TUI_SUSPEND_CONTROL_FD),
  autoClose: false});
controls.on("data", data => {
  if (data.toString().includes("s")) void (async () => {
    process.stderr.write("SUSPEND_REQUESTED\n");
    assert.equal(observer.lastObservation, undefined);
    const suspended = renderer.suspend();
    process.stderr.write("SUSPEND_PENDING\n");
    await suspended;
    assert.equal(observer.lastObservation, undefined);
    process.stderr.write("SUSPENDED_WITHOUT_OBSERVATION\n");
    await renderer.resume();
    observer.invalidate();
    generation = 2;
    phase = "retry";
    renderer.requestRender();
    process.stderr.write("RETRY_REQUESTED\n");
  })();
  if (data.toString().includes("q")) {
    controls.destroy(); observer.dispose(); renderer.destroy();
    renderer.closed.then(() => process.exit(0));
  }
});
renderer.requestRender();
"""
    )
    master, slave = pty.openpty()
    fill_fd = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    environment = dict(os.environ)
    for name in ("SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"):
        environment.pop(name, None)
    environment["TERM"] = "xterm-256color"
    control_read, control_write = os.pipe()
    environment["TUI_SUSPEND_CONTROL_FD"] = str(control_read)
    screen = pyte.Screen(80, 24)
    stream = pyte.ByteStream(screen)
    tracer = shutil.which("strace")
    assert tracer is not None, "standalone kernel-block diagnosis needs real syscalls"
    syscall_log = directory / "suspend-kernel-syscalls.log"
    process = subprocess.Popen(
        [
            tracer,
            "-D",
            "-f",
            "-s",
            "32",
            "-e",
            "trace=write,writev,poll,ppoll,pselect6,epoll_wait,fcntl",
            "-o",
            str(syscall_log),
            "--",
            str(bun),
            "--preload",
            "@opentui/solid/preload",
            str(source),
        ],
        cwd=directory,
        stdin=slave,
        stdout=slave,
        stderr=subprocess.PIPE,
        env=environment,
        pass_fds=(control_read,),
    )
    os.close(control_read)
    os.close(slave)
    assert process.stderr is not None
    errors = b""
    focused = False
    suspension_requested = False
    output_held = False
    blocked_witness = False
    filled = 0
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ, "terminal")
            selector.register(process.stderr, selectors.EVENT_READ, "diagnostic")
            deadline = time.monotonic() + 15
            while b"OBSERVED:" not in errors:
                assert time.monotonic() < deadline, errors.decode(errors="replace")
                for key, _ in selector.select(0.05):
                    if output_held and key.data == "terminal":
                        continue
                    data = os.read(key.fd, 65536)
                    assert data, errors.decode(errors="replace")
                    if key.data == "terminal":
                        stream.feed(data)
                    else:
                        errors += data
                if not focused and b"UNKNOWN_FRAME" in errors:
                    while True:
                        assert filled < 1048576
                        try:
                            filled += os.write(fill_fd, b"\0" * 4096)
                        except BlockingIOError:
                            break
                    assert filled > 0
                    output_held = True
                    os.write(master, b"\x1b[I")
                    focused = True
                if not suspension_requested and b"BLOCKED_FRAME" in errors:
                    assert b"OBSERVED:" not in errors
                    assert not screen.display[0].startswith("[[Synthetic]]")
                    snapshots = []
                    with os.scandir(f"/proc/{process.pid}/task") as tasks:
                        for task in tasks:
                            try:
                                syscall = (
                                    (Path(task.path) / "syscall").read_text().split()
                                )
                            except FileNotFoundError:
                                continue
                            snapshots.append((task.name, syscall))
                            if (
                                len(syscall) >= 4
                                and syscall[:2] == ["1", "0x1"]
                                and int(task.name) != process.pid
                            ):
                                blocked_witness = True
                    (directory / "suspend-kernel-state.json").write_text(
                        json.dumps(
                            {
                                "pid": process.pid,
                                "filled": filled,
                                "stdout_fdinfo": Path(
                                    f"/proc/{process.pid}/fdinfo/1"
                                ).read_text(),
                                "tasks": snapshots,
                            }
                        )
                    )
                    if blocked_witness:
                        os.write(control_write, b"s")
                        suspension_requested = True
                # The actual fixture pipe handler has entered suspension while the
                # independently observed native worker is kernel-blocked. Native
                # suspend may synchronously wait for terminal writes before it
                # returns, so waiting for its post-call marker would deadlock.
                if b"SUSPEND_REQUESTED" in errors:
                    output_held = False
                elif output_held:
                    Event().wait(0.02)
            assert blocked_witness and filled > 0
            assert b"SUSPENDED_WITHOUT_OBSERVATION" in errors
            assert b"RETRY_REQUESTED" in errors
            os.set_blocking(master, False)
            while True:
                try:
                    stream.feed(os.read(master, 65536))
                except BlockingIOError:
                    break
            assert screen.display[0].startswith("[[Synthetic]] job_7 pending")
            observed = json.loads(errors.split(b"OBSERVED:", 1)[1].splitlines()[0])
            assert observed["generation"] == 2
            assert observed["summary"] == "[[Synthetic]] job_7 pending"
            os.write(control_write, b"q")
            assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stderr.close()
        os.close(master)
        os.close(fill_fd)
        os.close(control_write)


def test_cached_unknown_focus_digest_needs_complete_focused_rewrite(
    tui_fixture: tuple[Path, Path],
) -> None:
    """Deny unrelated writes; require every digest glyph/space to emit with focus."""
    bun, directory = tui_fixture
    source = directory / "coverage.ts"
    source.write_text(r"""
import assert from "node:assert/strict";
import {createCliRenderer, TextRenderable, CliRenderEvents} from "@opentui/core";
import {FrameDeliveryObserver} from "./tui.tsx";
const renderer=await createCliRenderer({width:80,height:24,consoleMode:"disabled",
 useMouse:false,exitSignals:[],exitOnCtrlC:false});
const summary="  [[Synthetic]] 界 e\u0301 👩‍💻 pending  ";
const row=new TextRenderable(renderer,{content:summary,width:60,height:1,
 wrapMode:"none",fg:"#ffffff",bg:"#000000"});
const status=new TextRenderable(renderer,{content:"before",width:60,height:1});
renderer.root.add(row); renderer.root.add(status);
let observations=0;
const observer=new FrameDeliveryObserver(renderer,()=>({root:"root",session:"root",
 generation:1,connected:true,selected:true,summary,rows:[row]}), observation=>{
 observations++; process.stderr.write("OBSERVED:"+JSON.stringify(observation)+"\n");
});
renderer.once(CliRenderEvents.FRAME,()=>process.stderr.write("UNKNOWN_FRAME\n"));
renderer.on(CliRenderEvents.FOCUS,()=>{
 status.content="unrelated-after";
 renderer.once(CliRenderEvents.FRAME,()=>{
  // Run after the production observer's real FRAME/drain continuation.
  void renderer.nativeScene.driver.idle().then(()=>setImmediate(()=>{
   assert.equal(observations,0,"cached digest certified from unrelated writes");
   process.stderr.write("UNRELATED_DENIED\n");
  }));
 });
 renderer.requestRender();
});
process.stdin.on("data",data=>{
 if(data.toString().includes("r")) {
  // Supported text style writes force the encoder to emit every digest starter
  // and whitespace cell on restoration. Prepared literal text never changes.
  row.bg="#000001";
  renderer.once(CliRenderEvents.FRAME,()=>{
   row.bg="#000000"; renderer.requestRender();
  });
  renderer.requestRender();
 }
 if(data.toString().includes("q")){
  observer.dispose();renderer.destroy();renderer.closed.then(()=>process.exit(0));
 }
});
renderer.requestRender();
""")
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    environment = dict(os.environ)
    for name in ("SSH_CONNECTION", "SSH_TTY", "TMUX", "STY"):
        environment.pop(name, None)
    environment["TERM"] = "xterm-256color"
    process = subprocess.Popen(
        [str(bun), "--preload", "@opentui/solid/preload", str(source)],
        cwd=directory,
        env=environment,
        stdin=slave,
        stdout=slave,
        stderr=subprocess.PIPE,
    )
    os.close(slave)
    assert process.stderr is not None
    errors = b""
    before = b""
    unrelated = b""
    rewrite = b""
    phase = "unknown"
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ, "terminal")
            selector.register(process.stderr, selectors.EVENT_READ, "diagnostic")
            deadline = time.monotonic() + 15
            while b"OBSERVED:" not in errors:
                assert time.monotonic() < deadline, errors.decode(errors="replace")
                for key, _ in selector.select(0.02):
                    data = os.read(key.fd, 65536)
                    assert data, errors.decode(errors="replace")
                    if key.data == "diagnostic":
                        errors += data
                    elif phase == "unknown":
                        before += data
                    elif phase == "unrelated":
                        unrelated += data
                    else:
                        rewrite += data
                if phase == "unknown" and b"UNKNOWN_FRAME" in errors:
                    os.set_blocking(master, False)
                    while True:
                        try:
                            before += os.read(master, 65536)
                        except BlockingIOError:
                            break
                    os.set_blocking(master, True)
                    phase = "unrelated"
                    os.write(master, b"\x1b[I")
                if phase == "unrelated" and b"UNRELATED_DENIED" in errors:
                    os.set_blocking(master, False)
                    while True:
                        try:
                            unrelated += os.read(master, 65536)
                        except BlockingIOError:
                            break
                    os.set_blocking(master, True)
                    assert b"OBSERVED:" not in errors
                    assert b"[[Synthetic]]" in before
                    assert b"[[Synthetic]]" not in unrelated
                    phase = "rewrite"
                    os.write(master, b"r")
            os.set_blocking(master, False)
            while True:
                try:
                    rewrite += os.read(master, 65536)
                except BlockingIOError:
                    break
            assert phase == "rewrite", "unrelated focused frame issued observation"
            literal = "  [[Synthetic]] 界 e\u0301 👩‍💻 pending  "
            printable = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", rewrite)
            # Native wide-glyph writes legitimately interleave cursor/SGR bytes.
            # Both the priming and restored focused frames must emit ALL literal
            # UTF-8, including exact spaces, combining text and ZWJ graphemes.
            assert printable.count(literal.encode()) == 2
            observation = json.loads(errors.split(b"OBSERVED:", 1)[1].splitlines()[0])
            assert observation["summary"] == literal
            assert observation["frameId"] >= 4
            os.write(master, b"q")
            assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stderr.close()
        os.close(master)
