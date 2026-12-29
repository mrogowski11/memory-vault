"""Synthetic host deployment controls. No actual work configuration or live account."""

import fcntl
import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from test_background import actual_prompt, empty_analysis

from work_memory_runtime.background import HostClient
from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    VerifiedOrigin,
)
from work_memory_runtime.capture_service import AutomaticCapturePolicy
from work_memory_runtime.deployment import (
    _active_recovery_descriptor,
    _control_transport,
    _registry_control_descriptor,
    activation_snapshot,
    approved_activation,
    child_environment,
    human_capture_recovery,
    human_control,
    json_revision,
    stage_run,
    start_pilot,
    startup_revisions,
    wait_gate,
)
from work_memory_runtime.deployment_config import (
    CHAT_PACKAGE,
    PROFILE,
    REQUIRED_SOURCES,
    RESPONSES_PACKAGE,
    STOCK_RUNTIME_VERSION,
    PilotSelection,
    load_selection,
    native_configuration,
    private_bytes,
    write_private,
    writer_instructions,
)
from work_memory_runtime.jira_lookup import _fetch
from work_memory_runtime.memory import (
    Citation,
    DailyChange,
    DailyOutcome,
    Evidence,
    JobPlan,
    NoteRef,
    Observation,
    ObservationOperation,
    PreferenceChange,
    PreferenceOperation,
    ProjectField,
    ProjectOperation,
    ProjectUpdate,
    ReadAccess,
    TaskFacts,
    accept_job,
    authorize_job,
    bind_job,
    canonical_job_payload,
    open_jobs,
    resume_job,
)
from work_memory_runtime.memory.recall import search_work_vault
from work_memory_runtime.memory.review import ReviewAccess, inspect_review
from work_memory_runtime.preparation_bridge import (
    _access,
    _control_config,
    prepare_host,
)
from work_memory_runtime.project_registry import load_project_registry
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    SyntheticProvider,
    synthetic_provider,
    validate_json,
)
from work_memory_runtime.worker_runtime import (
    object_list,
    object_value,
    one_tool,
    text_field,
    tool_reply_count,
    user_text,
)

PREFERENCE_NOTE = "wiki/concepts/Fixture writing preference.md"
PREFERENCE_STATEMENT = "Put the verified queue result first."
PREFERENCE_TURN = f"Remember for future writing in alpha: {PREFERENCE_STATEMENT}"
CORRECTED_PREFERENCE = "Put the unresolved queue blocker first."
PREFERENCE_CORRECTION = f"Remember for future writing in alpha: {CORRECTED_PREFERENCE}"
FOREIGN_PREFERENCE_TURN = (
    "Remember for future writing in abc: Open with the foreign result."
)


def test_writer_guidance_covers_automatic_daily_handoffs() -> None:
    guidance = writer_instructions()

    assert "even without a save request" in guidance
    assert "handoff that conveys new work findings" in guidance
    assert "keep proposed checks planned" in guidance
    assert "omit rewrites with no new work evidence" in guidance


@pytest.mark.parametrize("key", ["OPS-42", "OPS-42/other", "ABC-42", "OPS-43"])
def test_jira_lookup_projects_exact_issue_result(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """Only a fixed search reaches Jira; moved keys and extra fields stay out."""
    queries = []

    def jql(query: str, *, fields: str, limit: int) -> dict[str, JSONValue]:
        queries.append((query, fields, limit))
        return {
            "issues": [
                {
                    "key": "ABC-43" if key == "OPS-43" else key,
                    "fields": {
                        "summary": "Synthetic issue",
                        "status": {"name": "Open"},
                        "updated": "2026-01-01T12:00:00Z",
                        "description": "omitted",
                    },
                }
            ]
        }

    monkeypatch.setenv("JIRA_PERSONAL_TOKEN", "synthetic-token")
    monkeypatch.setitem(
        sys.modules,
        "mcp_atlassian.jira",
        SimpleNamespace(
            JiraConfig=dict,
            JiraFetcher=lambda config: SimpleNamespace(jira=SimpleNamespace(jql=jql)),
        ),
    )
    if key == "OPS-42":
        assert _fetch("https://jira.example.invalid", "OPS", key) == {
            "key": key,
            "summary": "Synthetic issue",
            "status": "Open",
            "updated": "2026-01-01T12:00:00Z",
        }
    else:
        with pytest.raises(ValueError, match="approved Jira project"):
            _fetch("https://jira.example.invalid", "OPS", key)
    assert queries == (
        [(f'project = "OPS" AND key = "{key}"', "summary,status,updated", 1)]
        if key in ("OPS-42", "OPS-43")
        else []
    )


def _fixture_jira_approval(selection: PilotSelection, directory: Path) -> Path:
    """Use a fictional connector with the actual installed owner and tool plugin."""
    python = directory / "jira-python"
    python.write_text(
        "#!/usr/bin/python3\n"
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        "assert sys.argv[1:3] == ['-I', '-B']\n"
        "assert Path(sys.argv[3]).name == 'jira_lookup.py'\n"
        "assert sys.argv[4:] == ['https://jira.example.invalid', 'OPS', 'OPS-42']\n"
        "assert os.environ['JIRA_URL'] == 'https://jira.example.invalid'\n"
        "assert os.environ['JIRA_PERSONAL_TOKEN'] == 'synthetic-jira-token'\n"
        "assert 'PILOT_TEST_KEY' not in os.environ\n"
        "time.sleep(3.1)\n"
        f"with open({str(directory / 'jira-calls')!r}, 'a') as log:\n"
        "    log.write('lookup\\n')\n"
        "print(json.dumps(dict(key='OPS-42', summary='Fixture issue', "
        "status='Reopened', updated='2026-01-01T12:00:00Z')))\n"
    )
    python.chmod(0o700)
    approval = directory / "jira.json"
    write_private(
        approval,
        {
            "selection_revision": selection.revision,
            "python": str(python),
            "endpoint": "https://jira.example.invalid",
            "project": "OPS",
            "work_project": "alpha",
            "credential_sha256": sha256(b"synthetic-jira-token").hexdigest(),
        },
    )
    return approval


@pytest.fixture
def selected(tmp_path: Path) -> tuple[Path, Path]:
    """Stage fictional private inputs; return selection/approval document paths."""
    for name in (
        "config",
        "release",
        "project",
        "vault",
        "state",
        "runs",
        "native",
        "cache",
        "bin",
    ):
        (tmp_path / name).mkdir(mode=0o700)
    release = tmp_path / "release"
    sources: dict[str, JSONValue] = {}
    for name in REQUIRED_SOURCES:
        p = release / name
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        for directory in (p.parent, *p.parent.parents):
            if directory == release:
                break
            directory.chmod(0o700)
        content = b"# fictional bounded source\n"
        write_private(p, content)
        sources[name] = sha256(content).hexdigest()
    executable = tmp_path / "bin/opencode"
    executable.write_bytes(b"fictional-not-a-runtime")
    executable.chmod(0o700)
    config = tmp_path / "config/selection.json"
    write_private(
        config,
        {
            "version": 1,
            **{
                key: str(tmp_path / key)
                for key in (
                    "release",
                    "project",
                    "vault",
                    "state",
                    "runs",
                    "native",
                    "cache",
                )
            },
            "executable": str(executable),
            "python": sys.executable,
            "provider_id": "fictional-provider",
            "model_id": "fixture",
            "upstream_model_id": "fixture",
            "endpoint": "http://127.0.0.1:12345/v1",
            "credential_env": "PILOT_TEST_KEY",
            "credential_sha256": sha256(b"fictional-key").hexdigest(),
            "actor_id": "synthetic-actor",
            "project_key": "synthetic-project",
            "environment": "synthetic",
            "context_tokens": 32000,
            "output_tokens": 2000,
            "instructions": [],
            "sources": sources,
        },
    )
    selection = load_selection(config)
    activation = tmp_path / "config/activation.json"
    write_private(
        activation,
        {
            "version": 1,
            "purpose": "work-memory-pilot-activation",
            "selection_revision": selection.revision,
            "project": str(selection.project),
            "vault": str(selection.vault),
            "timezone": "Europe/Warsaw",
            "destinations": [*selection.destinations, "dev/daily/YYYY-MM-DD.md"],
            "mode": "recall",
        },
    )
    return config, activation


@pytest.mark.parametrize(
    "field,value",
    [
        ("mode", "inactive"),
        ("selection_revision", "0" * 64),
        ("version", True),
        ("timezone", "UTC"),
        ("destinations", ["wiki/all"]),
        ("grant", True),
    ],
)
def test_stale_or_expanded_activation_denies(
    selected: tuple[Path, Path], field: str, value: object
) -> None:
    """Receipts never authorize stale configuration, broad targets or unknown fields."""
    config, activation = selected
    selection = load_selection(config)
    data = json.loads(activation.read_text())
    data[field] = value
    activation.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="activation approval"):
        approved_activation(activation, selection)


def test_selection_is_not_activation(selected: tuple[Path, Path]) -> None:
    """A selection or work marker cannot replace the independent activation receipt."""
    config, activation = selected
    selection = load_selection(config)
    assert approved_activation(activation, selection) == "recall"
    with pytest.raises(ValueError, match="activation approval"):
        approved_activation(config, selection)


@pytest.mark.parametrize(
    ("source", "size", "allowed"),
    [
        ("work_memory_runtime/native_capture.py", 128 * 1024 + 1, True),
        ("work_memory_runtime/capture_service.py", 128 * 1024 + 1, True),
        ("work_memory_runtime/capture_service.py", 192 * 1024 + 1, False),
        ("work_memory_runtime/other.py", 128 * 1024 + 1, False),
    ],
)
def test_launcher_inventory_bounds_reviewed_verifier_sources(
    selected: tuple[Path, Path], source: str, size: int, allowed: bool
) -> None:
    """Read larger verified modules without lifting the rest of the source bound."""
    config, _ = selected
    release = load_selection(config).release
    target = release / source
    target.parent.mkdir(mode=0o700, exist_ok=True)
    payload = b"#" * size
    if target.exists():
        target.write_bytes(payload)
    else:
        write_private(target, payload)
    document = object_value(json.loads(private_bytes(config)))
    sources = object_value(document["sources"])
    document["sources"] = {**sources, source: sha256(payload).hexdigest()}
    config.write_text(json.dumps(document))
    if allowed:
        assert load_selection(config).read_source(source) == payload
    else:
        with pytest.raises(ValueError, match="Bounded private source required"):
            load_selection(config)


def test_recovery_locator_requires_matching_approval_and_held_lock(
    selected: tuple[Path, Path],
) -> None:
    config, activation = selected
    selection = load_selection(config)
    _, revision = activation_snapshot(activation, selection)
    data: dict[str, JSONValue] = {
        "version": 1,
        "run": "deadbeef",
        "selection_revision": selection.revision,
        "activation_revision": revision,
    }
    write_private(
        selection.state / "recovery-owner.json",
        {"data": data, "sha256": json_revision(data)},
    )
    lock_path = selection.state / "launcher.lock"
    write_private(lock_path, b"")
    with lock_path.open("rb") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert _active_recovery_descriptor(selection, revision) == (
            selection.runs / "deadbeef/control/service-ingress.json"
        )
        with pytest.raises(ValueError, match="does not match current approval"):
            _active_recovery_descriptor(selection, "0" * 64)
    with pytest.raises(ValueError, match="No active recovery owner"):
        _active_recovery_descriptor(selection, revision)


def test_registry_descriptor_requires_the_approved_activation_path(
    selected: tuple[Path, Path],
) -> None:
    config, activation = selected
    selection = load_selection(config)
    _, revision = activation_snapshot(activation, selection)
    run = selection.runs / "deadbeef"
    run.mkdir(mode=0o700)
    descriptor = run / "control/service-ingress.json"
    write_private(
        run / "recall.json",
        {"activation": {"path": str(activation), "revision": revision}},
    )
    assert (
        _registry_control_descriptor(selection, activation, revision, descriptor)
        == descriptor
    )
    with pytest.raises(ValueError, match="does not match the current activation"):
        _registry_control_descriptor(selection, config, revision, descriptor)


def test_startup_resume_requires_current_registry_capture_approval(
    selected: tuple[Path, Path],
) -> None:
    config, activation = selected
    selection = load_selection(config)
    with (
        pytest.raises(CaptureDenied, match="current registry capture approval"),
        start_pilot(
            config,
            activation,
            inherited={},
            location=selection.project,
            resume_capture=True,
        ),
    ):
        pytest.fail("Recall receipt must deny explicit capture startup")


def test_stock_runtime_requires_reviewed_release_and_fresh_activation(
    selected: tuple[Path, Path],
) -> None:
    """Reject unknown releases and receipts from a previous selection."""
    config, activation = selected
    data = json.loads(private_bytes(config))
    data["runtime_version"] = "2.4.99"
    config.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="Unsupported reviewed OpenCode version"):
        load_selection(config)

    data["runtime_version"] = STOCK_RUNTIME_VERSION
    config.write_text(json.dumps(data))
    selection = load_selection(config)
    with pytest.raises(ValueError, match="activation approval"):
        approved_activation(activation, selection)
    receipt = json.loads(private_bytes(activation))
    receipt.update(selection_revision=selection.revision, mode="capture")
    activation.write_text(json.dumps(receipt))
    assert approved_activation(activation, selection) == "capture"


def _fixture_project_memory(key: str) -> dict[str, JSONValue]:
    """Return closed paths for one fictional project in the shared test vault."""
    return {
        "project_state": f"dev/projects/{key}/state.md",
        "findings": f"wiki/concepts/{key} findings.md",
        "routers": [
            {
                "role": "subject",
                "key": key,
                "path": f"wiki/entities/{key}.md",
                "selector": "",
            }
        ],
        "recall_notes": ["wiki/concepts/Shared approved reference.md"],
    }


def _registry_document(
    vault: Path, **projects: tuple[Path, ...]
) -> dict[str, JSONValue]:
    """Build the protected registry document for fictional checkout groups."""
    return {
        "version": 1,
        "purpose": "work-memory-project-registry",
        "vault": str(vault),
        "projects": {
            key: {
                "roots": [str(root) for root in roots],
                "memory": _fixture_project_memory(key),
            }
            for key, roots in projects.items()
        },
    }


def registry_analysis(
    request: ProviderRequest,
    deadline: Deadline,
    *,
    vault: Path,
    typed_destination: str | None = None,
) -> ProviderReply:
    """Propose a daily entry and the selected fictional typed changes."""
    prompt = actual_prompt(request)
    if "Continue debugging" not in str(prompt["evidence"]):
        return empty_analysis(request, deadline)
    evidence = Evidence("Continue debugging")
    ref = NoteRef("wiki/entities/alpha.md")
    source = (vault / ref.path).read_bytes()
    checked = Evidence(
        source.decode().splitlines()[2],
        Citation(ref, 3, 3, sha256(source).hexdigest()),
        "source",
    )
    now = datetime.now(UTC)
    plan = JobPlan(
        str(prompt["logical_id"]),
        (
            DailyChange(
                DailyOutcome(
                    "synthetic-planned-check",
                    "Continue the fictional debugging check.",
                    "planned",
                    (evidence,),
                    "synthetic-project",
                )
            ),
            ObservationOperation(
                NoteRef("wiki/concepts/alpha findings.md"),
                Observation(
                    "debug-hypothesis",
                    "Synthetic debugging",
                    "The queue may be blocked.",
                    "fixture",
                    "1",
                    now.date(),
                    (checked,),
                    kind="hypothesis",
                ),
            ),
            ProjectOperation(
                NoteRef("dev/projects/alpha/state.md"),
                ProjectUpdate(
                    "debug-project",
                    "Synthetic project",
                    (
                        ProjectField(
                            "debug-step",
                            "next-step",
                            "Check the queue.",
                            checked,
                            now,
                            confirmation="proposed",
                        ),
                    ),
                ),
            ),
        ),
    )
    if typed_destination is not None:
        plan = JobPlan(
            plan.logical_id,
            tuple(
                change
                for change in plan.changes
                if isinstance(change, DailyChange)
                or change.destination.path == typed_destination
            ),
        )
    return one_tool(
        "memory_propose",
        {"destination": str(prompt["anchor"]), "content": canonical_job_payload(plan)},
    )(request, deadline)


def _seed_pending_daily_jobs(selection: PilotSelection) -> dict[str, str]:
    """Durably accept two fictional jobs from an earlier owner without applying."""
    vault = selection.vault
    location = str(selection.project)
    zone = ZoneInfo("Europe/Warsaw")
    now = datetime.now(zone)
    daily = f"dev/daily/{now.date().isoformat()}.md"
    authority = CaptureAuthority(vault, daily_directory="dev/daily")
    read = ReadAccess(vault, "verified-work", PROFILE)
    accepted = {}
    with open_jobs(authority, read, state_directory=selection.state) as jobs:
        for suffix in ("first", "second"):
            identity = f"synthetic-{suffix}"
            scope = authority.register_scope(location, mode="work-plan")
            authority.register_grant(MemoryCaptureGrant(scope, (daily,)))
            source = authority.bind_worker(
                identity,
                scope,
                location,
                origin=VerifiedOrigin(
                    identity, "earlier-chat", location, "original", selection.actor_id
                ),
            )
            outcome = f"Check the fictional {suffix} queue."
            plan = JobPlan(
                identity,
                (
                    DailyChange(
                        DailyOutcome(
                            identity, outcome, "planned", (Evidence(outcome),), "alpha"
                        )
                    ),
                ),
            )
            binding = bind_job(
                jobs, source, plan, recorded_at=now, execution_id=identity
            )
            result = accept_job(binding, plan)
            assert result.accepted and result.cursor == 0 and result.job_id is not None
            accepted[result.job_id] = outcome
        authority.global_pause(True)
    return accepted


def _seed_rollover_jobs(
    selection: PilotSelection, findings: str
) -> tuple[str, str, str]:
    """Accept two prior-day jobs and save the daily entry of only the first."""
    zone = ZoneInfo("Europe/Warsaw")
    yesterday = (datetime.now(zone) - timedelta(days=1)).replace(hour=12)
    daily = f"dev/daily/{yesterday.date().isoformat()}.md"
    vault = selection.vault
    location = str(selection.project)
    authority = CaptureAuthority(vault, daily_directory="dev/daily")
    read = ReadAccess(vault, "verified-work", PROFILE)
    reference = NoteRef("wiki/entities/alpha.md")
    raw = (vault / reference.path).read_bytes()
    evidence = Evidence(
        raw.decode().splitlines()[2],
        Citation(reference, 3, 3, sha256(raw).hexdigest()),
        "source",
    )
    change = ObservationOperation(
        NoteRef(findings),
        Observation(
            "rollover-finding",
            "Synthetic rollover",
            "The queue may be blocked.",
            "fixture",
            "1",
            yesterday.date(),
            (evidence,),
            kind="hypothesis",
        ),
    )
    with open_jobs(authority, read, state_directory=selection.state) as jobs:
        scope = authority.register_scope(location, mode="work-plan")
        authority.register_grant(MemoryCaptureGrant(scope, (daily, findings)))
        accepted = []
        for identity in ("partial-rollover", "unsaved-rollover"):
            source = authority.bind_worker(
                identity,
                scope,
                location,
                origin=VerifiedOrigin(
                    identity, "earlier-chat", location, "original", selection.actor_id
                ),
            )
            outcome = DailyOutcome(
                identity,
                "Check the fictional queue.",
                "planned",
                (Evidence("Fictional queue check."),),
                "alpha",
            )
            plan = JobPlan(identity, (DailyChange(outcome), change))
            binding = bind_job(
                jobs,
                source,
                plan,
                recorded_at=yesterday,
                execution_id=identity,
                timezone=zone,
            )
            result = accept_job(binding, plan)
            assert result.accepted and result.cursor == 0 and result.job_id is not None
            accepted.append(result.job_id)
        partial, unsaved = accepted
        conflict = vault / findings
        conflict.write_text("# Fictional human edit\n")
        authorize_job(jobs, partial, current_scope=scope)
        result = resume_job(jobs, partial)
        assert result.status == "pending" and result.cursor == 1
        assert conflict.read_text() == "# Fictional human edit\n"
        conflict.rename(selection.state / "preserved-rollover-edit.md")
        authority.global_pause(True)
    return daily, partial, unsaved


def _verify_rollover_retry(
    selection: PilotSelection,
    descriptor: Path,
    seeded: tuple[str, str, str],
    findings: str,
) -> None:
    """Check the fresh owner's current-day authority against both historical jobs."""
    daily, partial, unsaved = seeded
    prior_daily = selection.vault / daily
    original = prior_daily.read_bytes()
    jobs = selection.state / "jobs"
    partial_record = jobs / f"{partial}.json"
    unsaved_record = jobs / f"{unsaved}.json"
    before = json.loads(private_bytes(partial_record))["data"]
    untouched = private_bytes(unsaved_record)
    location = selection.project
    expected_unsaved = {"job_id": unsaved, "saved": [], "remaining": [daily, findings]}

    with pytest.raises(ValueError, match="Human control unavailable"):
        human_capture_recovery(descriptor, location, job_id=unsaved)
    assert human_capture_recovery(descriptor, location, job_id=partial) == {
        "status": "applied",
        "job_id": partial,
        "saved": [daily, findings],
        "remaining": [],
    }
    assert human_capture_recovery(descriptor, location)["jobs"] == [expected_unsaved]
    assert private_bytes(unsaved_record) == untouched
    after = json.loads(private_bytes(partial_record))["data"]
    assert after["envelope"] == before["envelope"]
    assert after["receipts"][:1] == before["receipts"] and after["cursor"] == 2
    assert prior_daily.read_bytes() == original
    today = datetime.now(ZoneInfo("Europe/Warsaw")).date().isoformat()
    assert not (selection.vault / f"dev/daily/{today}.md").exists()
    assert "The queue may be blocked." in (selection.vault / findings).read_text()


def test_registry_enrollment_requires_independent_capture_approval(
    selected: tuple[Path, Path],
) -> None:
    """Several roots may launch one profile; an overlapping or unknown root cannot."""
    config, _ = selected
    original = load_selection(config)
    sibling = original.project.with_name("other-worktree")
    sibling.mkdir()
    other = sibling.with_name("abc-checkout")
    other.mkdir()
    unassigned = sibling.with_name("unassigned")
    unassigned.mkdir()
    nested = sibling / "nested"
    nested.mkdir()
    registry = config.with_name("projects.json")
    value = _registry_document(
        original.vault, alpha=(original.project, sibling), abc=(other,)
    )
    preference = PREFERENCE_NOTE
    shared = "wiki/concepts/Shared approved reference.md"
    memory = object_value(
        object_value(object_value(value["projects"])["alpha"])["memory"]
    )
    memory["recall_notes"] = [shared, preference]
    write_private(registry, value)
    data = json.loads(private_bytes(config))
    data["project_registry"] = str(registry)
    config.write_text(json.dumps(data))
    selection = load_selection(config, location=nested)
    assert selection.project_registry == registry and selection.allow_vault_search
    with pytest.raises(ValueError, match="Ineligible pilot location"):
        load_selection(config, location=unassigned)

    receipt = config.with_name("registry-activation.json")
    activation: dict[str, JSONValue] = {
        "version": 1,
        "purpose": "work-memory-pilot-activation",
        "selection_revision": selection.revision,
        "project": str(selection.project),
        "vault": str(selection.vault),
        "timezone": "Europe/Warsaw",
        "destinations": [],
        "mode": "recall",
    }
    write_private(receipt, activation)
    assert approved_activation(receipt, selection) == "recall"
    activation["mode"] = "capture"
    receipt.write_text(json.dumps(activation))
    with pytest.raises(ValueError, match="Explicit registry capture approval"):
        approved_activation(receipt, selection)
    assert native_configuration(selection, config.parent)["permissions"] == []

    project_memory = _fixture_project_memory("alpha")
    approved = [
        project_memory["project_state"],
        project_memory["findings"],
        "dev/daily/YYYY-MM-DD.md",
    ]
    grant: dict[str, JSONValue] = {
        "project": "alpha",
        "registry_revision": sha256(registry.read_bytes()).hexdigest(),
    }
    activation.update(registry_capture=grant, destinations=approved)
    receipt.write_text(json.dumps(activation))
    assert approved_activation(receipt, selection) == "capture"
    for field, invalid in (
        ("destinations", [*approved, "wiki/concepts/Out of scope.md"]),
        ("registry_capture", {**grant, "project": "unknown"}),
        ("registry_capture", {**grant, "registry_revision": "0" * 64}),
    ):
        receipt.write_text(json.dumps({**activation, field: invalid}))
        with pytest.raises(
            ValueError, match="activation|not registered|no longer current"
        ):
            approved_activation(receipt, selection)
    receipt.write_text(
        json.dumps(
            {**activation, "registry_capture": {**grant, "preference": preference}}
        )
    )
    with pytest.raises(ValueError, match="activation approval"):
        approved_activation(receipt, selection)
    receipt.write_text(
        json.dumps(
            {
                **activation,
                "registry_capture": {**grant, "preference": preference},
                "destinations": [*approved, preference],
            }
        )
    )
    assert approved_activation(receipt, selection) == "capture"
    for blocked in (
        shared,
        "raw/clippings/Fixture.md",
        "wiki/concepts/Not enrolled.md",
        approved[1],
    ):
        receipt.write_text(
            json.dumps(
                {
                    **activation,
                    "registry_capture": {**grant, "preference": blocked},
                    "destinations": [*approved, blocked],
                }
            )
        )
        with pytest.raises(ValueError, match="project-only preference destination"):
            approved_activation(receipt, selection)
    receipt.write_text(json.dumps(activation))
    registry.write_bytes(registry.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="no longer current"):
        approved_activation(receipt, selection)

    invalid_roots = (nested, sibling, original.state, original.vault)
    for root in invalid_roots:
        registry.write_text(
            json.dumps(
                _registry_document(
                    original.vault,
                    alpha=(original.project, sibling),
                    abc=(root,),
                )
            )
        )
        with pytest.raises(ValueError, match="distinct and outside protected storage"):
            load_selection(config)
    registry.write_text(
        json.dumps(value).replace('"version": 1', '"version": 1, "version": 1', 1)
    )
    with pytest.raises(ValueError, match="Duplicate field"):
        load_selection(config)


def test_work_marker_selection_requires_an_exact_separate_registered_root(
    selected: tuple[Path, Path],
) -> None:
    config, _ = selected
    original = load_selection(config)
    standalone = original.project.with_name("standalone")
    standalone.mkdir()
    child = standalone / "drafts"
    child.mkdir()
    outside = original.project.with_name("not-registered")
    outside.mkdir()
    data = json.loads(private_bytes(config))
    config.write_text(json.dumps({**data, "work_marker_root": str(standalone)}))
    with pytest.raises(ValueError, match="protected project registry"):
        load_selection(config)
    registry = config.with_name("projects.json")
    write_private(
        registry,
        _registry_document(original.vault, alpha=(original.project, standalone)),
    )
    data.update(project_registry=str(registry))
    for unsuitable in (original.project, child, outside):
        config.write_text(json.dumps({**data, "work_marker_root": str(unsuitable)}))
        with pytest.raises(ValueError, match="Separate registered work-marker root"):
            load_selection(config)
    config.write_text(json.dumps({**data, "work_marker_root": str(standalone)}))
    marked = load_selection(config, location=child)
    assert marked.work_marker_root == standalone and marked.is_marked_location(child)
    assert not marked.is_marked_location(original.project)


def test_recall_only_registry_profile_has_only_its_selected_notes(
    selected: tuple[Path, Path],
) -> None:
    config, activation = selected
    original = load_selection(config)
    checkout = original.project.with_name("other-project")
    checkout.mkdir()
    registry = config.with_name("projects.json")
    document = _registry_document(
        original.vault, alpha=(original.project,), abc=(checkout,)
    )
    entry = object_value(object_value(document["projects"])["abc"])
    read_notes: list[JSONValue] = [
        "wiki/concepts/One approved note.md",
        "wiki/concepts/Another approved note.md",
    ]
    memory = object_value(entry["memory"])
    del memory["project_state"]
    write_private(registry, document)
    with pytest.raises(ValueError, match="Closed project-memory selection"):
        load_project_registry(registry, original.vault)
    del memory["findings"]
    memory["recall_notes"] = read_notes
    registry.write_text(json.dumps(document))
    readonly = next(
        p for p in load_project_registry(registry, original.vault) if p.key == "abc"
    )
    assert readonly.memory.focus == ()
    assert readonly.memory.note_scope == ("wiki/entities/abc.md", *read_notes)

    selection_document = json.loads(private_bytes(config))
    config.write_text(
        json.dumps({**selection_document, "project_registry": str(registry)})
    )
    selection = load_selection(config, location=checkout)
    approval = {
        **json.loads(private_bytes(activation)),
        "selection_revision": selection.revision,
        "mode": "recall",
        "destinations": [],
    }
    activation.write_text(json.dumps(approval))
    assert approved_activation(activation, selection) == "recall"
    activation.write_text(
        json.dumps(
            {
                **approval,
                "mode": "capture",
                "registry_capture": {
                    "project": "abc",
                    "registry_revision": sha256(registry.read_bytes()).hexdigest(),
                },
            }
        )
    )
    with pytest.raises(
        ValueError, match="Recall-only project has no capture destinations"
    ):
        approved_activation(activation, selection)


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("project_state", "raw/clippings/forbidden.md"),
        ("project_state", "dev/projects/../forbidden.md"),
        ("findings", "wiki/concepts/AGENTS.md"),
        (
            "routers",
            [
                {
                    "role": "subject",
                    "key": "other",
                    "path": "wiki/entities/other.md",
                    "selector": "",
                }
            ],
        ),
        ("recall_notes", ["wiki/concepts"]),
        ("recall_notes", [f"wiki/concepts/note-{i}.md" for i in range(16)]),
    ],
)
def test_project_memory_selection_rejects_unsafe_or_unbound_scope(
    selected: tuple[Path, Path],
    field: str,
    bad: JSONValue,
) -> None:
    config, _activation = selected
    data = json.loads(private_bytes(config))
    memory = _fixture_project_memory(data["project_key"])
    memory[field] = bad
    config.write_text(json.dumps({**data, "project_memory": memory}))
    with pytest.raises(ValueError):
        load_selection(config)


@pytest.mark.parametrize("catalog_enabled", [False, True])
def test_explicit_projects_in_one_vault_keep_recall_review_and_grants_scoped(
    selected: tuple[Path, Path],
    tmp_path: Path,
    catalog_enabled: bool,
) -> None:
    config, _activation = selected
    data = json.loads(private_bytes(config))
    vault = Path(data["vault"])
    (vault / "AGENTS.md").write_text("---\nowner: human\n---\n# Synthetic safeguards\n")
    shared = vault / "wiki/concepts/Shared approved reference.md"
    shared.parent.mkdir(parents=True)
    shared.write_text("# Shared reference\nShared approved marker terminology.\n")
    catalog = config.parent / "shared-knowledge.json"
    catalog_header: dict[str, JSONValue] = {
        "version": 1,
        "purpose": "work-memory-shared-knowledge",
        "vault": str(vault),
    }
    reference = "wiki/concepts/Catalog diagnostics.md"
    shared_finding = "wiki/concepts/alpha reviewed.md"
    write_private(
        catalog,
        {
            **catalog_header,
            "notes": [] if catalog_enabled else [reference, shared_finding],
        },
    )
    (vault / reference).write_text(
        "# Catalog diagnostics\nShared catalog diagnostic facts. "
        "See [[dev/projects/alpha/state]] for its original working state.\n"
    )
    daily = vault / "dev/daily"
    daily.mkdir(parents=True)
    (daily / "2026-12-02.md").write_text(
        "# Shared daily\nMixed daily marker details.\n"
    )
    personal = tmp_path / "personal"
    personal.mkdir()
    profiles: dict[str, tuple[Path, Path]] = {}
    markers = {"alpha": "Alpha localized marker", "beta": "Beta localized marker"}
    keys = tuple(markers)
    for key, marker in markers.items():
        other = next(k for k in keys if k != key)
        root = tmp_path / key
        root.mkdir(mode=0o700)
        local = {
            part: root / part
            for part in ("project", "state", "runs", "native", "cache")
        }
        for directory in local.values():
            directory.mkdir(mode=0o700)
        path = root / "selection.json"
        write_private(
            path,
            {
                **data,
                **{p: str(d) for p, d in local.items()},
                "project_key": key,
                "project_memory": _fixture_project_memory(key),
                **({"shared_catalog": str(catalog)} if catalog_enabled else {}),
            },
        )
        selection = load_selection(path)
        state, finding = selection.destinations
        subject = f"wiki/entities/{key}.md"
        for relative, content in (
            (subject, f"# {key}\n{marker}. Compare [[dev/projects/{other}/state]].\n"),
            (state, f"# State\n{key} private working state.\n"),
            (
                finding,
                "---\ntags: [technical-observation]\nconfirmation: provisional\n---\n"
                f"# Finding\n{key} private finding.\n",
            ),
        ):
            target = vault / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        owner, change = "a" * 64, "b" * 64
        prefix = (
            f"<!-- work-memory:publication {owner} -->\n"
            f"Change: {change} {'c' * 64} {'d' * 64}\n"
            "Recorded: 2026-12-02T00:00:00+00:00\n\n"
            f"# {key} reviewed marker\n\n"
            f"Related project: [[{subject.removesuffix('.md')}]]\n\n"
            f"### Finding {change}\n\nVerification: provisional.\n\n"
            f"{key} reviewed restart marker.\n\n"
            "Evidence:\n- interpretation: Synthetic source.\n"
        )
        digest = sha256(prefix.encode()).hexdigest()
        (vault / f"wiki/concepts/{key} reviewed.md").write_text(
            f"---\ntitle: {key} reviewed marker\ntype: concept\nowner: agent\n"
            "confirmation: provisional\n"
            "tags: [reviewed-topic, technical-observation]\n---\n"
            + prefix
            + f"<!-- work-memory:publication-sha256 {digest} -->\n"
            f"<!-- /work-memory:publication {owner} -->\n"
        )
        activation = root / "activation.json"
        write_private(
            activation,
            {
                "version": 1,
                "mode": "capture",
                "purpose": "work-memory-pilot-activation",
                "selection_revision": selection.revision,
                "project": str(selection.project),
                "vault": str(vault),
                "timezone": "Europe/Warsaw",
                "destinations": [*selection.destinations, "dev/daily/YYYY-MM-DD.md"],
            },
        )
        profiles[key] = (path, activation)

    day = datetime(2026, 12, 2, tzinfo=UTC)
    readers: dict[str, tuple[Path, dict[str, JSONValue]]] = {}
    for key, (path, activation) in profiles.items():
        other = next(k for k in keys if k != key)
        selection = load_selection(path)
        other_selection = load_selection(profiles[other][0])
        with pytest.raises(ValueError, match="activation approval"):
            approved_activation(activation, other_selection)
        mode, revision = activation_snapshot(activation, selection)
        assert mode == "capture"
        run = stage_run(
            selection, day=day, activation=activation, activation_revision=revision
        )
        control = run / "recall.json"
        prompt: dict[str, JSONValue] = {
            "prompt": f"What did {key} learn about restart marker?",
            "sessionID": "fixture-root",
            "parentID": None,
            "location": str(selection.project),
            "previous": None,
        }
        readers[key] = (control, prompt)
        for location in (personal, other_selection.project):
            denied = prepare_host(control, {**prompt, "location": str(location)})
            assert denied["status"] == "denied" and denied["packet"] == ""
        result = prepare_host(control, prompt)
        packet = result["packet"]
        assert result["status"] == "ok" and isinstance(packet, str)
        for value in (
            markers[key],
            f"{key} private working state",
            f"{key} private finding",
            f"{key} reviewed restart marker",
            "Shared approved marker terminology",
        ):
            assert value in packet
        for private in (
            markers[other],
            f"{other} private working state",
            f"{other} private finding",
            f"{other} reviewed restart marker",
            "Mixed daily marker details",
            "Shared catalog diagnostic facts",
        ):
            assert private not in packet
        read = _access(prompt, _control_config(control))
        review = inspect_review(ReviewAccess(read, key))
        assert review.status == "ok"
        assert {c.ref.path for c in review.candidates} == {
            selection.destinations[1],
            f"wiki/concepts/{key} reviewed.md",
        }

        policy = run / "capture-purpose.json"
        capture = AutomaticCapturePolicy(
            policy, sha256(private_bytes(policy)).hexdigest()
        )
        root_mode, targets = capture.selection(vault)
        destinations = tuple(path for _, path in targets)
        assert set(destinations) == {*selection.destinations, "dev/daily/2026-12-02.md"}
        authority = CaptureAuthority(
            vault,
            daily_directory="dev/daily",
            publication_destinations=(selection.destinations[0],),
        )
        scope = authority.register_scope(str(selection.project), mode=root_mode)
        authority.register_grant(MemoryCaptureGrant(scope, destinations))
        caller = authority.bind_worker("fixture-worker", scope, str(selection.project))
        assert authority.snapshot(caller, selection.destinations[0]) is not None
        for foreign in other_selection.destinations:
            with pytest.raises(CaptureDenied, match="outside explicit grant"):
                authority.snapshot(caller, foreign)

    if not catalog_enabled:
        return

    # One operator update shares both notes with all opted-in readers. Their
    # own selections, activations, staged read and write policy bytes stay exact.
    pinned = {
        path: private_bytes(path)
        for name, (selection, activation) in profiles.items()
        for path in (
            selection,
            activation,
            readers[name][0],
            readers[name][0].parent / "capture-purpose.json",
        )
    }
    changed = catalog.with_name("shared-knowledge-next.json")
    write_private(changed, {**catalog_header, "notes": [reference, shared_finding]})
    changed.replace(catalog)
    for key, (control, prompt) in readers.items():
        denied = prepare_host(control, {**prompt, "location": str(personal)})
        assert denied["status"] == "denied" and denied["packet"] == ""
        lexical = prepare_host(
            control, {**prompt, "prompt": "What are the catalog diagnostic facts?"}
        )
        packet = lexical["packet"]
        assert lexical["status"] == "ok" and isinstance(packet, str)
        assert "Shared catalog diagnostic facts" in packet and reference in packet
        if key == "beta":
            assert "alpha private working state" not in packet
        finding = prepare_host(
            control,
            {
                **prompt,
                "prompt": "What did alpha find about the reviewed restart marker?",
            },
        )
        packet = finding["packet"]
        assert finding["status"] == "ok" and isinstance(packet, str)
        assert f"[[{shared_finding}#Finding " in packet
        assert (
            "alpha reviewed restart marker" in packet and "provisional=true" in packet
        )
        assert '"original-project", "wiki/entities/alpha"' in packet
        read = _access(prompt, _control_config(control))
        review = inspect_review(ReviewAccess(read, key))
        assert review.status == "ok"
        assert {c.ref.path for c in review.candidates} == {
            f"wiki/concepts/{key} findings.md",
            f"wiki/concepts/{key} reviewed.md",
        }
        purpose = pinned[control.parent / "capture-purpose.json"]
        assert all(note.encode() not in purpose for note in (reference, shared_finding))
    assert {path: private_bytes(path) for path in pinned} == pinned

    write_private(changed, {**catalog_header, "notes": []})
    changed.replace(catalog)
    control, prompt = readers["beta"]
    revoked = prepare_host(
        control,
        {**prompt, "prompt": "What did alpha find about the reviewed restart marker?"},
    )
    assert (
        isinstance(revoked["packet"], str) and shared_finding not in revoked["packet"]
    )


@pytest.mark.parametrize(
    "invalid", ["legacy", "foreign-vault", "raw-note", "public-file"]
)
def test_shared_catalog_requires_protected_work_opt_in(
    selected: tuple[Path, Path], tmp_path: Path, invalid: str
) -> None:
    config, _activation = selected
    data = json.loads(private_bytes(config))
    catalog = config.parent / "shared-knowledge.json"
    write_private(
        catalog,
        {
            "version": 1,
            "purpose": "work-memory-shared-knowledge",
            "vault": str(tmp_path / "other-vault")
            if invalid == "foreign-vault"
            else data["vault"],
            "notes": ["raw/private.md"] if invalid == "raw-note" else [],
        },
    )
    if invalid == "public-file":
        catalog.chmod(0o644)
    if invalid != "legacy":
        data["project_memory"] = _fixture_project_memory(data["project_key"])
    data["shared_catalog"] = str(catalog)
    config.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_selection(config)


@pytest.mark.parametrize(
    ("scoped", "value", "expected"),
    [
        (False, True, None),
        (True, "true", None),
        (True, True, True),
        (True, False, False),
    ],
)
def test_vault_search_setting_requires_explicit_project_memory(
    selected: tuple[Path, Path],
    scoped: bool,
    value: JSONValue,
    expected: bool | None,
) -> None:
    config, _ = selected
    data = json.loads(private_bytes(config))
    if scoped:
        data["project_memory"] = _fixture_project_memory(data["project_key"])
    data["allow_vault_search"] = value
    config.write_text(json.dumps(data))
    if expected is None:
        with pytest.raises(ValueError, match="explicit work project profile"):
            load_selection(config)
    else:
        assert load_selection(config).allow_vault_search is expected


def test_vault_search_defaults_to_explicit_work_profiles(
    selected: tuple[Path, Path],
) -> None:
    config, _ = selected
    assert load_selection(config).allow_vault_search is False
    data = json.loads(private_bytes(config))
    data["project_memory"] = _fixture_project_memory(data["project_key"])
    config.write_text(json.dumps(data))
    assert load_selection(config).allow_vault_search is True


def test_vault_search_is_read_only_ranked_and_bounded(tmp_path: Path) -> None:
    from dataclasses import replace

    source = tmp_path / "raw/clippings"
    source.mkdir(parents=True)
    for index in range(7):
        (source / f"fixture-{index}.md").write_text(
            "# Synthetic original\n\n"
            + "Context padding. " * 32
            + "Ultraflux signature.\n"
        )
    read = ReadAccess(
        tmp_path,
        "verified-work",
        PROFILE,
        note_scope=("wiki/concepts/Local.md",),
        allow_vault_search=True,
    )
    assert search_work_vault(
        replace(read, context="personal"), "ultraflux", Deadline.after(2)
    ) == {
        "status": "vault-search-disabled",
    }
    assert search_work_vault(
        replace(read, allow_vault_search=False), "ultraflux", Deadline.after(2)
    ) == {
        "status": "vault-search-disabled",
    }
    assert (
        search_work_vault(read, "\n", Deadline.after(2))["status"]
        == "invalid-search-query"
    )
    before = {path: path.read_bytes() for path in source.iterdir()}
    response = search_work_vault(read, "ultraflux signature", Deadline.after(2))
    assert response["status"] == "searched"
    hits = object_list(response["hits"])
    assert (
        len(hits) == 5
        and len({hit["path"] for hit in hits if isinstance(hit["path"], str)}) == 5
    )
    hit = hits[0]
    assert hit["path"] == "raw/clippings/fixture-0.md"
    assert hit["start_line"] == hit["end_line"] == 3
    assert hit["truncated"] is True
    assert isinstance(hit["excerpt"], str) and "Ultraflux signature" in hit["excerpt"]
    assert len(hit["excerpt"]) <= 320
    assert hit["revision"] == sha256(before[source / "fixture-0.md"]).hexdigest()
    assert {path: path.read_bytes() for path in source.iterdir()} == before


def test_environment_preserves_terminal_provenance_and_omits_ambient_auth(
    selected: tuple[Path, Path],
) -> None:
    """Only approved credential and terminal metadata enter the work service."""
    config, _ = selected
    selection = load_selection(config)
    env = child_environment(
        selection,
        selection.runs / "12345678",
        {
            "PILOT_TEST_KEY": "fictional-key",
            "AWS_SECRET_ACCESS_KEY": "unapproved",
            "HTTPS_PROXY": "http://ambient.example.test:3128",
            "NO_PROXY": "*",
            "HOME": "/personal",
            "OPENCODE_DB": "/personal.db",
            "TMUX": "actual-terminal",
        },
        "fictional-native-password",
    )
    assert env["TMUX"] == "actual-terminal"
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "HTTPS_PROXY" not in env and "NO_PROXY" not in env
    assert env["HOME"] != "/personal" and env["OPENCODE_DB"] != "/personal.db"
    assert env["OPENCODE_CONFIG_PROJECT_DISABLE"] == "1"


@pytest.mark.parametrize(
    "proxy", [None, "http://other.example.test:3128", "http://proxy.example.test:3128"]
)
def test_only_hash_pinned_proxy_enters_work_environment(
    selected: tuple[Path, Path], proxy: str | None
) -> None:
    """A selected proxy cannot fall back to ambient routing or bypass rules."""
    config, _ = selected
    approved = "http://proxy.example.test:3128"
    document = json.loads(config.read_bytes())
    document["endpoint"] = "https://provider.example.test/v1"
    document["https_proxy_sha256"] = sha256(approved.encode()).hexdigest()
    config.write_text(json.dumps(document))
    selection = load_selection(config)
    inherited = {
        "PILOT_TEST_KEY": "fictional-key",
        "https_proxy": "http://ambient.example.test:3128",
        "ALL_PROXY": "http://ambient.example.test:3128",
        "NO_PROXY": "*",
    }
    if proxy is not None:
        inherited["HTTPS_PROXY"] = proxy
    if proxy != approved:
        with pytest.raises(
            ValueError, match="Selected HTTPS proxy unavailable or changed"
        ):
            child_environment(
                selection, selection.runs / "12345678", inherited, "native-key"
            )
        return
    env = child_environment(
        selection, selection.runs / "12345678", inherited, "native-key"
    )
    assert env["HTTPS_PROXY"] == env["https_proxy"] == approved
    assert env["NO_PROXY"] == env["no_proxy"] == "127.0.0.1,localhost,::1"
    assert "ALL_PROXY" not in env and "HTTP_PROXY" not in env


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"provider_api": "auto"}, "Unsupported pilot provider API"),
        ({"https_proxy_sha256": "bad"}, "Explicit HTTPS proxy binding required"),
        ({"https_proxy_sha256": "a" * 64}, "Explicit HTTPS proxy binding required"),
        ({"credential_env": "NO_PROXY"}, "Credential source cannot override"),
    ],
)
def test_unapproved_route_or_proxy_selection_denies(
    selected: tuple[Path, Path], overrides: dict[str, str], message: str
) -> None:
    """Unknown APIs, unsafe proxy selection and credential collisions fail closed."""
    config, _ = selected
    document = json.loads(config.read_bytes())
    config.write_text(json.dumps({**document, **overrides}))
    with pytest.raises(ValueError, match=message):
        load_selection(config)


@pytest.mark.parametrize(
    "variable",
    [
        "LD_PRELOAD",
        "BUN_OPTIONS",
        "NODE_OPTIONS",
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_CLI_CONFIG_CONTENT",
    ],
)
def test_external_runtime_overrides_refuse(
    selected: tuple[Path, Path], variable: str
) -> None:
    """Resolver/config injection cannot inherit an earlier attested work profile."""
    config, _ = selected
    selection = load_selection(config)
    with pytest.raises(ValueError, match="resolver/configuration denied"):
        child_environment(
            selection,
            selection.runs / "12345678",
            {"PILOT_TEST_KEY": "fictional-key", variable: "injected"},
            "fictional-password",
        )


def test_credential_drift_refuses_before_process_launch(
    selected: tuple[Path, Path],
) -> None:
    """Same provider ID with a different credential is not the selected account."""
    config, _ = selected
    with pytest.raises(ValueError, match="credential unavailable or changed"):
        child_environment(
            load_selection(config),
            config.parent,
            {"PILOT_TEST_KEY": "different-key"},
            "fictional-password",
        )


def test_personal_location_refuses_before_missing_vault_inspection(
    selected: tuple[Path, Path],
) -> None:
    """Eligibility denial precedes vault path inspection, even if its path is absent."""
    config, _ = selected
    data = json.loads(config.read_text())
    data["vault"] = str(config.parent / "missing-vault")
    config.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="Ineligible pilot location"):
        load_selection(config, location=config.parent)


def test_source_change_or_incomplete_inventory_refuses(
    selected: tuple[Path, Path],
) -> None:
    """Plugin bytes and installed package sources require independent pins."""
    config, _ = selected
    data = json.loads(config.read_text())
    name = "background/capture-client/entry.mjs"
    target = Path(data["release"]) / name
    target.write_bytes(b"changed")
    with pytest.raises(ValueError, match="source changed"):
        load_selection(config)
    data["sources"].pop(name)
    config.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="Complete deployment source inventory"):
        load_selection(config)


def test_staging_writes_only_fresh_private_host_paths(
    selected: tuple[Path, Path],
) -> None:
    """Staging creates no notes, grant or activation and uses the exact Warsaw day."""
    config, activation = selected
    selection = load_selection(config)
    before = config.read_bytes(), activation.read_bytes()
    run = stage_run(
        selection,
        day=datetime(2026, 11, 11, 23, 30, tzinfo=UTC),
        activation=activation,
        activation_revision=activation_snapshot(activation, selection)[1],
    )
    policy = json.loads(private_bytes(run / "capture-purpose.json"))
    assert policy["targets"][0]["destination"] == "dev/daily/2026-11-12.md"
    assert len(policy["targets"]) == 3
    assert not list(selection.vault.rglob("*.md"))
    assert before == (config.read_bytes(), activation.read_bytes())
    assert not (selection.state / "controller.json").exists()
    assert {p.name for p in (run / "background").iterdir()} == {
        "index.js",
        "package.json",
    }


@pytest.mark.parametrize(
    "source",
    [
        "background/capture-plugin.mjs",
        "pre-action/recall-plugin.mjs",
        "background/capture-client/tui.tsx",
        "background/capture-client/entry.mjs",
        "work_memory_runtime/background.py",
        "work_memory_runtime/native_capture.py",
        "work_memory_runtime/capture_service.py",
        "work_memory_runtime/deployment_config.py",
    ],
)
def test_release_replacement_after_selection_denies_before_native_launch(
    selected: tuple[Path, Path],
    source: str,
) -> None:
    """A same-mode replacement cannot get fresh trusted pins from old approval."""
    config, activation = selected
    selection = load_selection(config)
    _, activation_revision = activation_snapshot(activation, selection)
    replacement = selection.release / "replacement.tmp"
    write_private(replacement, b"# unapproved replacement bytes\n")
    replacement.replace(selection.release / source)
    with pytest.raises(ValueError, match="Approved release source changed"):
        stage_run(
            selection,
            day=datetime.now(UTC),
            activation=activation,
            activation_revision=activation_revision,
        )
    assert not (selection.state / "controller.json").exists()
    assert not list(selection.runs.glob("*/control/service-ingress.json"))


@pytest.mark.parametrize(
    "target",
    [
        "background/index.js",
        "recall/index.js",
        "client/tui.tsx",
        "client/entry.mjs",
        "background/package.json",
        "recall/package.json",
        "client/package.json",
        "opencode.json",
        "cli.json",
        "recall.json",
        "background-bootstrap.json",
        "capture-purpose.json",
    ],
)
def test_staged_replacement_cannot_renew_independent_startup_pins(
    selected: tuple[Path, Path],
    target: str,
) -> None:
    """Neither copied code nor generated protected configuration can self-attest."""
    config, activation = selected
    selection = load_selection(config)
    _, activation_revision = activation_snapshot(activation, selection)
    day = datetime.now(UTC)
    run = stage_run(
        selection,
        day=day,
        activation=activation,
        activation_revision=activation_revision,
    )
    pins = startup_revisions(
        selection,
        run,
        day=day,
        activation=activation,
        activation_revision=activation_revision,
    )
    replacement = run / "unapproved.tmp"
    write_private(replacement, b"unapproved staged bytes")
    replacement.replace(run / target)
    with pytest.raises(ValueError, match="Approved staged input changed"):
        startup_revisions(
            selection,
            run,
            day=day,
            activation=activation,
            activation_revision=activation_revision,
        )
    assert pins[run / target] != sha256(private_bytes(run / target)).hexdigest()
    assert not (selection.state / "controller.json").exists()


def test_staged_snapshot_route_prefers_publish_section(
    selected: tuple[Path, Path],
) -> None:
    """Exercise direct, project-qualified and email recall via staged host config."""
    config, activation = selected
    selection = load_selection(config)
    _, revision = activation_snapshot(activation, selection)
    run = stage_run(
        selection,
        day=datetime.now(UTC),
        activation=activation,
        activation_revision=revision,
    )
    policy = selection.vault / "AGENTS.md"
    policy.write_text(
        "---\nowner: human\n---\n# Safeguards\nPreserve original evidence.\n"
    )
    project = selection.vault / "wiki/entities/sample-project.md"
    project.parent.mkdir(parents=True)
    project.write_text("# Synthetic project\nBroad project context.\n")
    relative = "wiki/concepts/Fixture Snapshot.md"
    snapshot = selection.vault / relative
    snapshot.parent.mkdir()
    snapshot.write_text(
        "# Synthetic snapshot\n\n"
        "## Publish safeguards\n\nA failed footer check halts the fixture upload. "
        "Live behavior was not tested.\n\n"
        "## Query traps\n\nUnrelated query details.\n"
    )
    for activity, prompt in (
        ("general", "What are the fixture snapshot publish safeguards?"),
        ("general", "In synthetic-project, what are the publish safeguards?"),
        ("email", "Draft an email on the publish safeguards for synthetic-project."),
    ):
        result = prepare_host(
            run / "recall.json",
            {
                "prompt": prompt,
                "sessionID": "fixture-root",
                "parentID": None,
                "location": str(selection.project),
                "previous": None,
            },
        )
        assert result["status"] == "ok"
        assert object_value(result["request"])["activity"] == activity
        packet = result["packet"]
        assert isinstance(packet, str)
        assert policy.read_text() in packet
        assert f"[[{relative}#Publish safeguards]]:L" in packet
        assert "Live behavior was not tested" in packet
        assert "Broad project context" not in packet
        assert "Unrelated query details" not in packet

    # A retired section must not mask a valid project route.
    snapshot.write_text("# Synthetic snapshot\n\nThe old section was retired.\n")
    result = prepare_host(
        run / "recall.json",
        {
            "prompt": "In synthetic-project, what are the publish safeguards?",
            "sessionID": "fixture-root",
            "parentID": None,
            "location": str(selection.project),
            "previous": None,
        },
    )
    packet = result["packet"]
    assert isinstance(packet, str) and "Broad project context" in packet
    diagnostics = result["diagnostics"]
    assert isinstance(diagnostics, list) and "missing-selector" in diagnostics
    assert not (selection.state / "controller.json").exists()


def test_staging_copies_the_checked_bytes_not_a_later_release_read(
    selected: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A source replacement after checked collection cannot become staged code."""
    from work_memory_runtime import deployment

    config, activation = selected
    selection = load_selection(config)
    _, revision = activation_snapshot(activation, selection)
    source = "background/capture-plugin.mjs"
    expected = selection.read_source(source)
    original = deployment.write_private

    def replace_release(path: Path, value: JSONValue | bytes) -> None:
        """Replace fictional release source just before writing checked stage bytes."""
        if path.name == "index.js" and path.parent.name == "background":
            (selection.release / source).write_bytes(b"# later unapproved bytes\n")
        original(path, value)

    monkeypatch.setattr(deployment, "write_private", replace_release)
    run = stage_run(
        selection,
        day=datetime.now(UTC),
        activation=activation,
        activation_revision=revision,
    )
    assert private_bytes(run / "background/index.js") == expected


@pytest.mark.parametrize("api", ["chat-completions", "responses"])
def test_native_configuration_disables_effective_warming_without_vendor_list(
    selected: tuple[Path, Path], api: str
) -> None:
    """Selected fictional provider is admitted; warming/precompute are off."""
    config, _ = selected
    if api == "responses":
        config.write_text(
            json.dumps({**json.loads(config.read_bytes()), "provider_api": api})
        )
    selection = load_selection(config)
    rendered = native_configuration(selection, selection.runs / "12345678")
    providers = rendered["providers"]
    assert isinstance(providers, dict)
    provider = providers[selection.provider_id]
    assert isinstance(provider, dict)
    assert provider["package"] == (
        RESPONSES_PACKAGE if api == "responses" else CHAT_PACKAGE
    )
    if api == "responses":
        assert object_value(provider["settings"])["store"] is False
        model = object_value(object_value(provider["models"])[selection.model_id])
        assert object_value(model["settings"])["forceReasoning"] is True
    assert rendered["warming"] is False
    assert rendered["experimental"] == {
        "background_compaction": False,
        "part_rows": False,
    }
    assert "fictional-key" not in json.dumps(rendered)
    writer = object_value(object_value(rendered["agents"])["writer"])
    assert "set source_role exactly to worker-analysis" in str(writer["system"])
    assert '{"kind": "daily", "payload": "<canonical daily JSON string>"}' in str(
        writer["system"]
    )


def test_writer_prompt_distinguishes_planned_work_from_tracked_follow_up(
    selected: tuple[Path, Path],
) -> None:
    """The writer gets the null default and a valid closed task example."""
    config, _ = selected
    selection = load_selection(config)
    rendered = native_configuration(selection, selection.runs / "12345678")
    instructions = str(
        object_value(object_value(rendered["agents"])["writer"])["system"]
    )
    assert 'Use "follow_up": null for ordinary plans.' in instructions
    assert "Put the proposed next step in summary." in instructions
    task_example = (
        '"follow_up": {"state": "new", '
        '"task_id": "check-coverage", "text": "Check coverage"}'
    )
    assert task_example in instructions
    assert "Never use a string for follow_up." in instructions


def test_writer_prompt_shows_serialized_typed_changes_with_source_citations(
    selected: tuple[Path, Path],
) -> None:
    config, _ = selected
    selection = load_selection(config)
    rendered = native_configuration(selection, selection.runs / "12345678")
    writer = object_value(object_value(rendered["agents"])["writer"])
    guidance, separator, example = str(writer["system"]).partition(
        "Example canonical content:\n"
    )
    assert separator
    assert "canonical_payload is also a JSON string" in guidance
    assert "The host checks the cited quote, range, and revision" in guidance
    plan = json.loads(example)
    daily, finding, project = plan["changes"]
    assert daily["kind"] == "daily"
    assert finding["kind"] == "observation-v1"
    assert project["kind"] == "project-v1"
    finding_payload = json.loads(finding["payload"])
    project_payload = json.loads(project["payload"])
    observation = json.loads(finding_payload["canonical_payload"])
    update = json.loads(project_payload["canonical_payload"])
    assert observation["kind"] == "hypothesis"
    assert finding_payload["evidence"] == observation["evidence"]
    field = update["fields"][0]
    assert field["confirmation"] == "proposed"
    assert project_payload["evidence"] == [field["evidence"]]
    citation = object_value(field["evidence"]["citation"])
    assert set(citation) == {"ref", "start_line", "end_line", "revision"}
    assert field["evidence"]["role"] == "source"


def test_staging_cannot_bind_new_activation_bytes_to_old_approved_mode(
    selected: tuple[Path, Path],
) -> None:
    """A later digest cannot authenticate an earlier receipt's approved mode."""
    config, activation = selected
    selection = load_selection(config)
    mode, revision = activation_snapshot(activation, selection)
    assert mode == "recall"
    value = json.loads(activation.read_text())
    value["mode"] = "capture"
    activation.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="changed before staging"):
        stage_run(
            selection,
            day=datetime.now(UTC),
            activation=activation,
            activation_revision=revision,
        )
    assert not list(selection.runs.iterdir())


def test_activation_change_during_staging_never_releases_a_client(
    selected: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Genuine post-read receipt change denies, retaining only partial host staging."""
    from work_memory_runtime import deployment

    config, activation = selected
    selection = load_selection(config)
    _, revision = activation_snapshot(activation, selection)
    original = deployment.write_private

    def mutate(path: Path, value: JSONValue | bytes) -> None:
        """Write real stage bytes, then change only the fictional approval receipt."""
        original(path, value)
        if path.name == "opencode.json":
            changed = json.loads(activation.read_text())
            changed["mode"] = "capture"
            activation.write_text(json.dumps(changed))

    monkeypatch.setattr(deployment, "write_private", mutate)
    with pytest.raises(ValueError, match="changed during staging"):
        stage_run(
            selection,
            day=datetime.now(UTC),
            activation=activation,
            activation_revision=revision,
        )
    assert len(list(selection.runs.iterdir())) == 1
    assert not (selection.state / "controller.json").exists()


@pytest.mark.parametrize("packet", [b"", b"RR", b"X"])
def test_private_gate_rejects_eof_extra_bytes_and_wrong_signal(packet: bytes) -> None:
    """Real process/pipe readiness cannot ACK truncated or alternate messages."""
    read, write = os.pipe()
    with subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"]
    ) as child:
        try:
            os.write(write, packet)
            os.close(write)
            with pytest.raises(ValueError, match="Exact private client readiness"):
                wait_gate(read, child, Deadline.after(1))
        finally:
            os.close(read)
            child.terminate()
            child.wait(timeout=3)


@pytest.mark.parametrize("command", ["on", "retry", "delete", "enable-configured"])
def test_human_control_has_no_implicit_grant_or_recovery(command: str) -> None:
    """Unsupported grant/recovery commands deny before descriptor or vault I/O."""
    with pytest.raises(ValueError, match="bounded human control"):
        human_control(Path("/absent-private-descriptor"), command)


def responses_reply(reply: ProviderReply) -> ProviderReply:
    """Render fixture text or a tool call as native Responses stream events."""
    if reply.delta is not None:
        call = object_list(reply.delta.get("tool_calls"))[0]
        item: dict[str, JSONValue] = {
            "type": "function_call",
            "id": "fc_probe",
            "call_id": call["id"],
            **object_value(call["function"]),
        }
    else:
        item = {
            "type": "message",
            "id": "msg_probe",
            "role": "assistant",
            "content": [
                {"type": "output_text", "text": reply.content},
            ],
        }
    frames: list[object] = [
        {"type": "response.output_item.added", "output_index": 0, "item": item},
    ]
    if reply.delta is None:
        frames.append(
            {
                "type": "response.output_text.delta",
                "item_id": "msg_probe",
                "delta": reply.content,
            }
        )
    frames.extend(
        [
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_probe",
                    "status": "completed",
                    "usage": {
                        "input_tokens": 10,
                        "output_tokens": 3,
                        "total_tokens": 13,
                    },
                },
            },
        ]
    )
    return ProviderReply(
        sse=tuple(object_value(validate_json(frame)) for frame in frames)
    )


def _pilot_loopback(supervisor: subprocess.Popen[bytes], run: Path) -> LoopbackClient:
    """Attach to this test's owned native server with its synthetic launch password."""
    children = Path(f"/proc/{supervisor.pid}/task/{supervisor.pid}/children")
    servers = []
    for pid in children.read_text().split():
        process = Path(f"/proc/{pid}")
        if (process / "cmdline").read_bytes().split(b"\0")[1:2] == [b"serve"]:
            servers.append(process)
    assert len(servers) == 1
    environment = (servers[0] / "environ").read_bytes().split(b"\0")
    password = next(
        value.partition(b"=")[2]
        for value in environment
        if value.startswith(b"OPENCODE_SERVER_PASSWORD=")
    )
    match = re.search(
        r"server listening on (http://127\.0\.0\.1:\d+)",
        (run / "native-output.log").read_text(),
    )
    assert match is not None
    return LoopbackClient(match[1], password.decode("ascii"))


def _preference_analysis(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
    """Return a preference-only proposal based on the fixture's actual prompt."""
    prompt = actual_prompt(request)
    evidence = str(prompt["evidence"])
    if PREFERENCE_TURN in evidence:
        change_id = "fixture-writing"
        source, statement, project = PREFERENCE_TURN, PREFERENCE_STATEMENT, "alpha"
    elif FOREIGN_PREFERENCE_TURN in evidence:
        change_id = "fixture-foreign"
        source, statement, project = (
            FOREIGN_PREFERENCE_TURN,
            "Open with the foreign result.",
            "abc",
        )
    elif PREFERENCE_CORRECTION in evidence:
        change_id = "fixture-correction"
        source, statement, project = (
            PREFERENCE_CORRECTION,
            CORRECTED_PREFERENCE,
            "alpha",
        )
    else:
        return empty_analysis(request, deadline)
    assert "A preference-only proposal may omit daily" in request.text
    assert prompt["anchor"] != PREFERENCE_NOTE
    targets = prompt["targets"]
    assert isinstance(targets, list)
    assert {"kind": "preference-v1", "destination": PREFERENCE_NOTE} in targets
    plan = JobPlan(
        str(prompt["logical_id"]),
        (
            PreferenceOperation(
                NoteRef(PREFERENCE_NOTE),
                PreferenceChange(
                    change_id,
                    "writing",
                    statement,
                    TaskFacts("writing", project),
                    (Evidence(source),),
                    kind="explicit-durable",
                ),
            ),
        ),
    )
    return one_tool(
        "memory_propose",
        {"destination": str(prompt["anchor"]), "content": canonical_job_payload(plan)},
    )(request, deadline)


def _verify_installed_preference(
    client: subprocess.Popen[bytes],
    descriptor: Path,
    original_checkout: Path,
    worktree: Path,
    other: Path,
    preference_path: Path,
    provider: SyntheticProvider,
) -> None:
    """Prove the actual saved receipt, fresh pre-action recall, and scope veto."""
    original = preference_path.read_bytes()
    assert b"## confirmed\n" in original and b"Durable user confirmation " in original
    assert PREFERENCE_TURN.encode() in original
    native = _pilot_loopback(client, descriptor.parent.parent)
    deadline = Deadline.after(45)

    def probe(location: Path, prompt: str) -> tuple[str, str]:
        opened = native.request(
            "/api/session",
            {"agent": "plan", "location": {"directory": str(location)}},
            deadline=deadline,
        )
        assert opened.status == 200
        session = text_field(object_value(object_value(opened.data)["data"]), "id")
        before = len(provider.receipts)
        assert (
            native.request(
                f"/api/session/{session}/prompt", {"text": prompt}, deadline=deadline
            ).status
            == 200
        )
        assert (
            native.request(
                f"/api/experimental/session/{session}/wait", {}, deadline=deadline
            ).status
            == 204
        )
        requests = [
            item.text
            for item in provider.receipts[before:]
            if json.dumps(prompt) in user_text(item)
        ]
        assert requests
        return session, "\n".join(requests)

    _, matching = probe(worktree, "Draft a short queue status note.")
    assert PREFERENCE_STATEMENT in matching
    assert PREFERENCE_NOTE in matching and "confirmation=confirmed" in matching
    for location, prompt in (
        (worktree, "Debug a queue failure."),
        (other, "Draft a short queue status note for the other project."),
    ):
        _, excluded = probe(location, prompt)
        assert PREFERENCE_NOTE not in excluded and PREFERENCE_STATEMENT not in excluded

    host = HostClient(descriptor)

    def wait_for_capture(session: str, expected: dict[str, JSONValue]) -> None:
        context = host.request("observe", session_id=session)["context"]
        while host.request("status", context=context)["capture_result"] != expected:
            deadline.remaining()

    for prompt in (FOREIGN_PREFERENCE_TURN, PREFERENCE_CORRECTION):
        refused, _ = probe(worktree, prompt)
        wait_for_capture(refused, {"status": "pending", "reason": "proposal-rejected"})
        assert preference_path.read_bytes() == original

    corrected, _ = probe(original_checkout, PREFERENCE_CORRECTION)
    wait_for_capture(corrected, {"status": "applied", "paths": [PREFERENCE_NOTE]})
    retained = preference_path.read_text()
    assert "Conflicting guidance retained for user resolution." in retained
    assert PREFERENCE_STATEMENT in retained and CORRECTED_PREFERENCE in retained
    assert retained.count("Durable user confirmation ") == 2


def _verify_marked_launcher(
    client: subprocess.Popen[bytes],
    descriptor: Path,
    standalone: Path,
    checkout: Path,
    initial_turn: str,
    provider: SyntheticProvider,
) -> None:
    """Verify marked work stayed at its real Location and scoped recall at dispatch."""
    assert not (standalone / ".git").exists()
    native = _pilot_loopback(client, descriptor.parent.parent)
    deadline = Deadline.after(30)
    roots = object_list(
        object_value(native.request("/api/session", deadline=deadline).data)["data"]
    )
    top = [row for row in roots if row.get("parentID") is None]
    assert len(top) == 1 and top[0]["location"] == {"directory": str(standalone)}
    received = [
        item.text
        for item in provider.receipts
        if json.dumps(initial_turn) in user_text(item)
    ]
    assert received and any("ALPHA_REGISTRY_PROOF" in item for item in received)

    # A new tab at an ordinary checkout cannot inherit the launch's marker.
    opened = native.request(
        "/api/session",
        {"agent": "plan", "location": {"directory": str(checkout)}},
        deadline=deadline,
    )
    assert opened.status == 200
    session = text_field(object_value(object_value(opened.data)["data"]), "id")
    outside_prompt = (
        "Report the registry readiness marker from alpha in this ordinary checkout."
    )
    assert (
        native.request(
            f"/api/session/{session}/prompt",
            {"text": outside_prompt},
            deadline=deadline,
        ).status
        == 200
    )
    assert (
        native.request(
            f"/api/experimental/session/{session}/wait", {}, deadline=deadline
        ).status
        == 204
    )
    received = [
        item.text
        for item in provider.receipts
        if json.dumps(outside_prompt) in user_text(item)
    ]
    assert received and all(
        "REGISTRY_PROOF" not in item and "# Prepared work memory" not in item
        for item in received
    )


_INTERRUPT_FIRST_CAPTURE_FILE = """
import os
import signal
import sys
from types import CodeType

from work_memory_runtime.deployment import main

boundary = sys.argv.pop(1)

def interrupt_first_capture_file(code: CodeType, offset: int, result: object) -> None:
    if boundary == 'receipt':
        if code.co_name != '_write_record' or not code.co_filename.endswith('/jobs.py'):
            return
        record = sys._getframe(1).f_locals['record']
        if record.cursor != 1 or record.intent is not None:
            return
        if len(record.envelope.files) < 2:
            return
    else:
        if code.co_name != 'commit':
            return
        if not code.co_filename.endswith('/capture_authority.py'):
            return
        if sys._getframe(2).f_code.co_name != 'resume_job':
            return
    sys.monitoring.set_events(5, 0)
    os.kill(os.getpid(), signal.SIGTERM)
    raise OSError('Synthetic interruption while recording the first capture file')

sys.monitoring.use_tool_id(5, 'synthetic-storage-interruption')
sys.monitoring.register_callback(
    5, sys.monitoring.events.PY_RETURN, interrupt_first_capture_file
)
sys.monitoring.set_events(5, sys.monitoring.events.PY_RETURN)
raise SystemExit(main())
"""


def _recover_after_installed_interruption(
    selection: PilotSelection,
    sibling: Path,
    launch: list[str],
    environment: dict[str, str],
    provider: SyntheticProvider,
    *,
    receipted: bool,
) -> None:
    """Cold-start the installed owner and retry only the untouched file."""
    state, vault = selection.state, selection.vault
    controller = state / "controller.json"
    assert json.loads(private_bytes(controller))["data"]["paused"] is True
    jobs = list((state / "jobs").glob("*.json"))
    assert len(jobs) == 1
    job = jobs[0]
    before = json.loads(private_bytes(job))["data"]
    assert before["cursor"] == int(receipted) and len(before["receipts"]) == int(
        receipted
    )
    if receipted:
        assert before["intent"] is None
    else:
        assert before["intent"]["index"] == 0
    daily, finding = (file["destination"] for file in before["envelope"]["files"])
    assert (
        daily.startswith("dev/daily/") and finding == "wiki/concepts/alpha findings.md"
    )
    saved = (vault / daily).read_bytes()
    saved_info = (vault / daily).stat()
    assert b"Continue the fictional debugging check." in saved
    assert not (vault / finding).exists()
    inputs = private_bytes(state / "inputs.json", limit=8 * 1024**2)
    assert any(
        record["job_id"] == job.stem
        for record in json.loads(inputs)["data"]["records"].values()
    )
    provider_count = len(provider.receipts)
    assert any(
        "evidenced-memory-proposal-v1" in item.text for item in provider.receipts
    )

    def operator(
        *flags: str, cwd: Path = selection.project
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [*launch, *flags],
            cwd=cwd,
            env=environment,
            capture_output=True,
            timeout=10,
        )

    def approved(*flags: str, cwd: Path = selection.project) -> dict[str, JSONValue]:
        reply = operator(*flags, cwd=cwd)
        assert reply.returncode == 0, reply.stderr
        return object_value(json.loads(reply.stdout))

    def unchanged_daily() -> None:
        observed = (vault / daily).stat()
        assert (observed.st_ino, observed.st_mtime_ns) == (
            saved_info.st_ino,
            saved_info.st_mtime_ns,
        )
        assert (vault / daily).read_bytes() == saved

    master, slave = pty.openpty()
    client: subprocess.Popen[bytes] | None = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
        client = subprocess.Popen(
            launch,
            cwd=selection.project,
            env=environment,
            stdin=slave,
            stdout=slave,
            stderr=slave,
        )
        deadline = Deadline.after(35)
        screen = bytearray()
        while b"Ask anything" not in screen:
            deadline.remaining()
            assert client.poll() is None, bytes(screen)
            if select.select([master], [], [], 0.025)[0]:
                chunk = os.read(master, 65536)
                screen.extend(chunk)
                if b"\x1b[6n" in chunk:
                    os.write(master, b"\x1b[1;1R")
        progress = {
            "job_id": job.stem,
            "saved": [daily] if receipted else [],
            "remaining": [finding] if receipted else [daily, finding],
        }
        assert approved("--pending-captures") == {
            "status": "listed",
            "paused": True,
            "jobs": [progress],
        }
        assert approved("--pending-captures", cwd=sibling)["jobs"] == []
        assert operator("--retry-capture", job.stem).returncode == 2
        assert not (vault / finding).exists()
        unchanged_daily()
        for command in ("confirm-policy", "resume-all"):
            assert approved("--control", command) == {"status": "effective"}
        assert operator("--retry-capture", job.stem, cwd=sibling).returncode == 2
        completed = {"job_id": job.stem, "saved": [daily, finding], "remaining": []}
        assert approved("--retry-capture", job.stem) == {
            "status": "applied",
            **completed,
        }
        assert (vault / finding).is_file()
        unchanged_daily()
        assert approved("--pending-captures") == {
            "status": "listed",
            "paused": False,
            "jobs": [],
        }
        finished = private_bytes(job)
        after = json.loads(finished)["data"]
        assert after["envelope"] == before["envelope"] and after["cursor"] == 2
        assert (
            after["intent"] is None
            and after["receipts"][: int(receipted)] == before["receipts"]
        )
        assert approved("--retry-capture", job.stem) == {
            "status": "already-applied",
            **completed,
        }
        assert private_bytes(job) == finished
        assert list((state / "jobs").glob("*.json")) == jobs
        assert private_bytes(state / "inputs.json", limit=8 * 1024**2) == inputs
        assert len(provider.receipts) == provider_count
    finally:
        try:
            if client is not None and client.poll() is None:
                client.terminate()
                try:
                    assert client.wait(timeout=20) == 0
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=3)
                    raise
        finally:
            os.close(slave)
            os.close(master)
    assert json.loads(private_bytes(controller))["data"]["paused"] is True


@pytest.mark.parametrize(
    ("mode", "api", "version"),
    [
        ("recall", "chat-completions", "2.2.7"),
        ("capture", "chat-completions", "2.2.7"),
        ("recall", "responses", "2.2.7"),
        ("capture", "responses", "2.2.7"),
        ("recall", "chat-completions", STOCK_RUNTIME_VERSION),
        ("capture", "chat-completions", STOCK_RUNTIME_VERSION),
        ("recall", "responses", STOCK_RUNTIME_VERSION),
        ("capture", "responses", STOCK_RUNTIME_VERSION),
        ("registry", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-jira", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-start", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-denied", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-finding", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-project", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-result", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-rejected", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-picker", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-rollover", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-session-resume", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-preference", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-shutdown-fault", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-work-marker", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-work-marker", "chat-completions", STOCK_RUNTIME_VERSION),
        ("registry-capture-interruption", "chat-completions", STOCK_RUNTIME_VERSION),
        (
            "registry-capture-intent-interruption",
            "chat-completions",
            STOCK_RUNTIME_VERSION,
        ),
    ],
)
def test_production_installed_startup_gates_readonly_client_and_preserves_state(
    tmp_path: Path,
    mode: str,
    api: str,
    version: str,
) -> None:
    """Real installed owner and official TUI start without fixture bootstrap glue.

    A fictional vault/credential/loopback endpoint are the only inputs. No actual
    work source, provider or configuration is read. Public service controls remain
    effective; runtime/source/terminal/I/O errors fail the test, never skip it.
    """
    current = version == STOCK_RUNTIME_VERSION
    jira = mode == "registry-jira"
    use_registry = mode.startswith("registry")
    registry_capture = mode.startswith("registry-capture")
    capture = mode == "capture" or registry_capture
    typed_destination = {
        "registry-capture-finding": "wiki/concepts/alpha findings.md",
        "registry-capture-project": "dev/projects/alpha/state.md",
        "registry-capture-interruption": "wiki/concepts/alpha findings.md",
        "registry-capture-intent-interruption": "wiki/concepts/alpha findings.md",
    }.get(mode)
    rejected = mode == "registry-capture-rejected"
    picker = mode == "registry-capture-picker"
    rollover = mode == "registry-capture-rollover"
    same_session = mode == "registry-capture-session-resume"
    preference_capture = mode == "registry-capture-preference"
    shutdown_fault = mode == "registry-capture-shutdown-fault"
    marked = mode in ("registry-work-marker", "registry-capture-work-marker")
    interrupt_at = {
        "registry-capture-interruption": "receipt",
        "registry-capture-intent-interruption": "intent",
    }.get(mode)
    declare_marker = marked or mode == "registry"
    check_result = (
        rejected
        or picker
        or rollover
        or same_session
        or mode == "registry-capture-result"
    )
    resume_capture = (
        check_result
        or preference_capture
        or shutdown_fault
        or mode == "registry-capture-work-marker"
        or typed_destination is not None
        or mode
        in (
            "registry-capture-start",
            "registry-capture-denied",
        )
    )
    denied = mode == "registry-capture-denied"
    executable = os.environ.get(
        "WORK_MEMORY_PINNED_OPENCODE",
        "/tmp/opencode/vault-spec-1/227-pilot/official/opencode",
    )
    candidate = os.environ.get("WORK_MEMORY_DEPLOY_PYTHON")
    if current:
        executable = os.environ.get("WORK_MEMORY_STOCK_OPENCODE", "")
    python = Path(
        candidate or "/tmp/opencode/vault-spec-1/227-pilot/installed-python/bin/python"
    )
    if (
        not executable
        or not Path(executable).is_file()
        or not candidate
        and not python.is_file()
    ):
        pytest.skip(
            f"Supply the reviewed {version} binary and isolated candidate wheel"
        )
    # Unix client addresses are limited to 107 bytes; retain a short private root.
    short_parent = (
        Path("/tmp/opencode")
        if Path("/tmp/opencode").is_dir()
        else Path(tempfile.gettempdir())
    )
    short_root = Path(tempfile.mkdtemp(prefix="d-", dir=short_parent))
    (tmp_path / "retained-synthetic-root").write_text(str(short_root))
    tmp_path = short_root
    release = python.parent.parent / "lib/python3.12/site-packages"
    assert python.is_file(), "Explicit noneditable synthetic installation required"
    for name in ("config", "project", "vault", "state", "runs", "native", "cache"):
        (tmp_path / name).mkdir(mode=0o700)
    vault = tmp_path / "vault"
    for name in (
        "dev/projects/synthetic-project",
        "dev/daily",
        "wiki/concepts",
        "wiki/entities",
    ):
        (vault / name).mkdir(parents=True, exist_ok=True)
    (vault / "AGENTS.md").write_text(
        "---\ntitle: Synthetic safeguards\ntype: project\ntags: [synthetic]\n"
        "sources: []\nowner: human\n---\n# Safeguards\nNever send without approval.\n"
    )
    for name in (
        "dev/projects/sample-project-state.md",
        "wiki/concepts/Sample Project Findings.md",
        "wiki/entities/sample-project.md",
    ):
        (vault / name).write_text(
            "---\ntitle: Synthetic pilot\ntype: project\ntags: [synthetic]\n"
            "sources: []\ncreated: 2026-11-11\nupdated: 2026-11-11\n---\n"
            "# Fictional pilot\nNo claimed completed work.\n"
        )
    searched = vault / "raw/clippings/Spindle fixture.md"
    searched.parent.mkdir(parents=True)
    searched.write_text(
        "# Spindle fixture\n\nSpindle rotation records all 18 samples.\n"
    )
    worktree, abc, unassigned = (
        tmp_path / name for name in ("worktree", "abc", "unassigned")
    )
    standalone = tmp_path / "standalone"
    launch_location = standalone if marked else tmp_path / "project"
    registry = tmp_path / "config/projects.json"
    catalog = tmp_path / "config/shared.json"
    if use_registry:
        for directory in (worktree, abc, unassigned):
            directory.mkdir(mode=0o700)
        if declare_marker:
            standalone.mkdir(mode=0o700)
        (vault / "dev/projects/alpha").mkdir()
        for key, marker in (
            ("alpha", "ALPHA_REGISTRY_PROOF"),
            ("abc", "ABC_REGISTRY_PROOF"),
        ):
            text = f"# Registry readiness\n\nThe readiness marker is {marker}.\n"
            if jira and key == "alpha":
                text += "\nThe old saved OPS-42 status was Closed.\n"
            (vault / f"wiki/entities/{key}.md").write_text(text)
        shared = "wiki/concepts/Registry snapshot readiness.md"
        (vault / shared).write_text(
            "# Snapshot readiness\n\n"
            "The shared snapshot readiness marker is SHARED_REGISTRY_PROOF.\n"
        )
        alpha = (tmp_path / "project", worktree)
        if declare_marker:
            alpha += (standalone,)
        projects = _registry_document(vault, alpha=alpha, abc=(abc,))
        if mode in ("registry", "registry-capture"):
            entry = object_value(object_value(projects["projects"])["abc"])
            readonly = object_value(entry["memory"])
            del readonly["project_state"], readonly["findings"]
        if preference_capture:
            memory = object_value(
                object_value(object_value(projects["projects"])["alpha"])["memory"]
            )
            memory["recall_notes"] = [PREFERENCE_NOTE]
        write_private(registry, projects)
        write_private(
            catalog,
            {
                "version": 1,
                "purpose": "work-memory-shared-knowledge",
                "vault": str(vault),
                "notes": [shared],
            },
        )
    originals = {p: p.read_bytes() for p in vault.rglob("*.md")}

    expected_route = "/v1/" + (
        "responses" if api == "responses" else "chat/completions"
    )

    def chat_reply(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Return fictional text or one proposal derived from the actual prompt."""
        deadline.remaining()
        if jira and "Check the current status" in user_text(request):
            if not tool_reply_count(request):
                assert "The old saved OPS-42 status was Closed" in request.text
                return one_tool("jira_issue_status", {"issue_key": "OPS-42"})(
                    request, deadline
                )
            assert "Reopened" in request.text and "checked_at" in request.text
            return ProviderReply(content="Live Jira verified fixture status Reopened.")
        if "evidenced-memory-proposal-v1" in request.text and not tool_reply_count(
            request
        ):
            assert "set source_role exactly to worker-analysis" in request.text
            assert "Never put destination inside a daily change" in request.text
            assert "Never use a string for follow_up." in request.text
            assert "Example canonical content:" in request.text
            if preference_capture:
                return _preference_analysis(request, deadline)
            if picker or rollover:
                return empty_analysis(request, deadline)
            if registry_capture and not check_result:
                return registry_analysis(
                    request, deadline, vault=vault, typed_destination=typed_destination
                )
            prompt = actual_prompt(request)
            evidence = str(prompt["evidence"])
            after_resume = same_session and "Continue after re-enable" in evidence
            source_text = (
                "Continue after re-enable" if after_resume else "Continue debugging"
            )
            assert source_text in evidence and "Excluded disabled turn" not in evidence
            plan = JobPlan(
                str(prompt["logical_id"]),
                (
                    DailyChange(
                        DailyOutcome(
                            "resume-planned-check"
                            if after_resume
                            else "synthetic-planned-check",
                            "Continue the fictional check after re-enable."
                            if after_resume
                            else "Continue the fictional debugging check.",
                            "planned",
                            (Evidence(source_text),),
                            "synthetic-project",
                        )
                    ),
                ),
            )
            canonical = canonical_job_payload(plan)
            if rejected:
                malformed = json.loads(canonical)
                change = malformed["changes"][0]
                payload = json.loads(change["payload"])
                payload["follow_up"] = "Private malformed proposal text"
                change["payload"] = json.dumps(payload, sort_keys=True)
                canonical = json.dumps(malformed, sort_keys=True)
            return one_tool(
                "memory_propose",
                {
                    "destination": str(prompt["anchor"]),
                    "content": canonical,
                },
            )(request, deadline)
        return ProviderReply(content="Synthetic ordinary work only.")

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Answer the real request on the selected wire route only."""
        assert request.path == expected_route
        if api == "chat-completions":
            return chat_reply(request, deadline)
        assert request.body.get("store") is False and request.body.get("stream") is True
        messages: list[JSONValue] = []
        for item in object_list(request.body.get("input")):
            if item.get("role") == "user":
                content = item.get("content", "")
                if isinstance(content, list):
                    content = "".join(
                        str(part.get("text", "")) for part in object_list(content)
                    )
                messages.append({"role": "user", "content": content})
            elif item.get("type") == "function_call_output":
                messages.append({"role": "tool"})
        translated = ProviderRequest(
            request.path, request.authorization, request.text, {"messages": messages}
        )
        return responses_reply(chat_reply(translated, deadline))

    with synthetic_provider(respond) as provider:
        inventory: dict[str, JSONValue] = {
            p.relative_to(release).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in (release / "work_memory_runtime").rglob("*.py")
        }
        for name in REQUIRED_SOURCES:
            inventory[name] = sha256((release / name).read_bytes()).hexdigest()
        config = tmp_path / "config/selection.json"
        write_private(
            config,
            {
                "version": 1,
                **{
                    key: str(tmp_path / key)
                    for key in ("project", "vault", "state", "runs", "native", "cache")
                },
                "release": str(release),
                "python": str(python),
                "executable": executable,
                **({"runtime_version": version} if current else {}),
                **(
                    {"project_registry": str(registry), "shared_catalog": str(catalog)}
                    if use_registry
                    else {
                        "project_memory": _fixture_project_memory("synthetic-project")
                    }
                    if current
                    else {}
                ),
                "provider_id": "fictional",
                "model_id": "fixture",
                "upstream_model_id": "fixture",
                "endpoint": provider.url + "/v1",
                **({"provider_api": api} if api == "responses" else {}),
                "credential_env": "PILOT_TEST_KEY",
                "credential_sha256": sha256(b"fictional-key").hexdigest(),
                "actor_id": "synthetic-owner",
                "project_key": "synthetic-project",
                "environment": "synthetic",
                "context_tokens": 32000,
                "output_tokens": 2000,
                "instructions": [],
                "sources": inventory,
                **({"work_marker_root": str(standalone)} if declare_marker else {}),
            },
        )
        selection = load_selection(config)
        activation = tmp_path / "config/activation.json"
        write_private(
            activation,
            {
                "version": 1,
                "purpose": "work-memory-pilot-activation",
                "selection_revision": selection.revision,
                "project": str(selection.project),
                "vault": str(vault),
                "timezone": "Europe/Warsaw",
                "destinations": [
                    "dev/projects/alpha/state.md",
                    "wiki/concepts/alpha findings.md",
                    "dev/daily/YYYY-MM-DD.md",
                    *([PREFERENCE_NOTE] if preference_capture else []),
                ]
                if registry_capture
                else []
                if use_registry
                else [*selection.destinations, "dev/daily/YYYY-MM-DD.md"],
                "mode": "capture" if capture else "recall",
                **(
                    {
                        "registry_capture": {
                            "project": "alpha",
                            "registry_revision": sha256(
                                registry.read_bytes()
                            ).hexdigest(),
                            **(
                                {"preference": PREFERENCE_NOTE}
                                if preference_capture
                                else {}
                            ),
                        }
                    }
                    if registry_capture
                    else {}
                ),
            },
        )
        seeded = _seed_pending_daily_jobs(selection) if picker else {}
        findings = "wiki/concepts/alpha findings.md"
        rollover_jobs = _seed_rollover_jobs(selection, findings) if rollover else None
        if resume_capture and not picker and rollover_jobs is None:
            authority = CaptureAuthority(vault)
            read = ReadAccess(vault, "verified-work", PROFILE)
            with open_jobs(authority, read, state_directory=selection.state) as jobs:
                authority.global_pause(True)
                if denied:
                    jobs.confirm_policy(allowed=False)
        controller = selection.state / "controller.json"
        master, slave = pty.openpty()
        # Clip the review's full receipt lines so it cannot acknowledge and close
        # before the picker is opened. The retry dialog still fits a full job ID.
        columns = 96 if picker or rollover else 120
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, columns, 0, 0))
        diagnostic = tmp_path / "supervisor.log"
        environment = {
            "PATH": "/usr/bin:/bin",
            "PILOT_TEST_KEY": "fictional-key",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
        }
        jira_flags: list[str] = []
        if jira:
            jira_flags = [
                "--jira-lookup",
                str(_fixture_jira_approval(selection, config.parent)),
            ]
            environment["JIRA_PERSONAL_TOKEN"] = "synthetic-jira-token"
        base_command = [
            str(python),
            "-I",
            "-m",
            "work_memory_runtime.deployment",
            str(config),
            str(activation),
        ]

        def operator_cli(
            *args: str, location: Path = selection.project
        ) -> subprocess.CompletedProcess[bytes]:
            """Run the installed protected CLI without a supplied descriptor."""
            return subprocess.run(
                [*base_command, *args],
                cwd=location,
                env=environment,
                capture_output=True,
                timeout=10,
            )

        def control_cli(
            command: str, *args: str, location: Path = selection.project
        ) -> subprocess.CompletedProcess[bytes]:
            return operator_cli("--control", command, *args, location=location)

        client: subprocess.Popen[bytes] | None = None
        observed = bytearray()
        try:
            with diagnostic.open("wb") as errors:
                if jira:
                    assert operator_cli(*jira_flags, location=abc).returncode == 2
                    assert not list(selection.runs.iterdir())
                if mode == "registry-capture":
                    refused = subprocess.run(
                        [*base_command, "--capture"],
                        cwd=abc,
                        env=environment,
                        stdin=slave,
                        stdout=slave,
                        stderr=errors,
                        timeout=10,
                    )
                    assert refused.returncode == 2
                    assert not list(selection.runs.iterdir()) and not provider.receipts
                if marked:
                    denied_launches = [
                        (standalone, []),
                        (selection.project, ["--work"]),
                        (unassigned, ["--work"]),
                    ]
                    if not capture:
                        denied_launches.append((standalone, ["--work", "--capture"]))
                    for cwd, flags in denied_launches:
                        refused = subprocess.run(
                            [*base_command, *flags],
                            cwd=cwd,
                            env=environment,
                            stdin=slave,
                            stdout=slave,
                            stderr=errors,
                            timeout=10,
                        )
                        assert refused.returncode == 2
                        assert (
                            not list(selection.runs.iterdir()) and not provider.receipts
                        )
                client = subprocess.Popen(
                    [
                        *(
                            [
                                str(python),
                                "-I",
                                "-c",
                                _INTERRUPT_FIRST_CAPTURE_FILE,
                                interrupt_at,
                                str(config),
                                str(activation),
                            ]
                            if interrupt_at is not None
                            else base_command
                        ),
                        *(["--work"] if marked else []),
                        *(["--capture"] if resume_capture else []),
                        *jira_flags,
                    ],
                    cwd=launch_location,
                    env=environment,
                    stdin=slave,
                    stdout=slave,
                    stderr=errors,
                )
            if denied:
                assert client.wait(timeout=45) == 2
                assert "Work memory unavailable" in diagnostic.read_text()
                state = json.loads(private_bytes(controller))["data"]
                assert state["paused"] is True and state["allowed"] is False
                assert not provider.receipts
                assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                return
            deadline = Deadline.after(45)
            descriptor: Path | None = None
            while descriptor is None:
                deadline.remaining()
                assert client.poll() is None, diagnostic.read_text()
                if select.select([master], [], [], 0.025)[0]:
                    chunk = os.read(master, 65536)
                    observed.extend(chunk)
                    if b"\x1b[6n" in chunk:
                        os.write(master, b"\x1b[1;1R")
                matches = list(selection.runs.glob("*/control/service-ingress.json"))
                if matches:
                    assert len(matches) == 1
                    descriptor = matches[0]
            while b"Ask anything" not in observed:
                deadline.remaining()
                assert client.poll() is None, diagnostic.read_text()
                if select.select([master], [], [], 0.025)[0]:
                    chunk = os.read(master, 65536)
                    observed.extend(chunk)
                    if b"\x1b[6n" in chunk:
                        os.write(master, b"\x1b[1;1R")
            state = json.loads(private_bytes(controller))["data"]
            if resume_capture:
                assert state["paused"] is False and state["ready"] is True
                if shutdown_fault:
                    runtime_config = descriptor.parent.parent / "opencode.json"
                    runtime_config.write_bytes(private_bytes(runtime_config) + b"\n")
                    with pytest.raises(ValueError, match="Human control unavailable"):
                        human_control(descriptor, "pause-all")
                    client.terminate()
                    exit_code = client.wait(timeout=25)
                    closed = json.loads(private_bytes(controller))["data"]
                    assert closed["paused"] is True
                    assert closed["generation"] > state["generation"]
                    assert exit_code == 0, diagnostic.read_text()
                    assert not provider.receipts
                    assert not list((selection.state / "jobs").glob("*.json"))
                    assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                    return
                if rollover_jobs is not None:
                    _verify_rollover_retry(
                        selection, descriptor, rollover_jobs, findings
                    )
                    assert not provider.receipts
            else:
                if use_registry:
                    assert state["paused"] is True
                assert human_control(descriptor, "pause-all") == {"status": "effective"}
                if mode == "registry":
                    with pytest.raises(ValueError):
                        human_control(descriptor, "resume-all")
                if capture:
                    assert human_control(descriptor, "resume-all") == {
                        "status": "effective"
                    }
                    assert human_control(descriptor, "confirm-policy") == {
                        "status": "effective"
                    }
            # Ordinary real TUI input creates the observed root, not test navigation.
            initial_turn = (
                PREFERENCE_TURN if preference_capture else "Continue debugging"
            )
            if marked:
                initial_turn += " alpha and report the registry readiness marker."
            if jira:
                initial_turn = "Check the current status of alpha issue OPS-42."
            os.write(master, initial_turn.encode() + b"\r")
            if jira:
                while b"Live Jira verified fixture status Reopened" not in observed:
                    deadline.remaining()
                    assert client.poll() is None, diagnostic.read_text()
                    if select.select([master], [], [], 0.025)[0]:
                        chunk = os.read(master, 65536)
                        observed.extend(chunk)
                        if b"\x1b[6n" in chunk:
                            os.write(master, b"\x1b[1;1R")
                assert (config.parent / "jira-calls").read_text() == "lookup\n"
                assert all(
                    "synthetic-jira-token" not in request.text
                    for request in provider.receipts
                )
                assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                assert not (selection.state / "inputs.json").exists()
                assert not list((selection.state / "jobs").glob("*.json"))
                return
            if interrupt_at is not None:
                while client.poll() is None:
                    deadline.remaining()
                    if select.select([master], [], [], 0.025)[0]:
                        chunk = os.read(master, 65536)
                        observed.extend(chunk)
                        if b"\x1b[6n" in chunk:
                            os.write(master, b"\x1b[1;1R")
                assert client.returncode == 0, diagnostic.read_text()
                _recover_after_installed_interruption(
                    selection,
                    worktree,
                    base_command,
                    environment,
                    provider,
                    receipted=interrupt_at == "receipt",
                )
                assert all(path.read_bytes() == raw for path, raw in originals.items())
                return
            while b"Memory:" not in observed:
                deadline.remaining()
                assert client.poll() is None, diagnostic.read_text()
                if select.select([master], [], [], 0.025)[0]:
                    chunk = os.read(master, 65536)
                    observed.extend(chunk)
                    if b"\x1b[6n" in chunk:
                        os.write(master, b"\x1b[1;1R")
            if not capture:
                assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                assert not list((selection.state / "jobs").glob("*.json"))
            while not any(
                "Never send without approval." in r.text for r in provider.receipts
            ):
                deadline.remaining()
                assert client.poll() is None, diagnostic.read_text()
                if select.select([master], [], [], 0.025)[0]:
                    chunk = os.read(master, 65536)
                    observed.extend(chunk)
                    if b"\x1b[6n" in chunk:
                        os.write(master, b"\x1b[1;1R")
            assert all(
                r.authorization == "Bearer fictional-key" and r.path == expected_route
                for r in provider.receipts
            )
            day = datetime.now(ZoneInfo("Europe/Warsaw")).date()
            daily = vault / f"dev/daily/{day.isoformat()}.md"
            if preference_capture:
                assert client is not None
                preference_path = vault / PREFERENCE_NOTE
                while not preference_path.exists():
                    deadline.remaining()
                    assert client.poll() is None, diagnostic.read_text()
                    if select.select([master], [], [], 0.025)[0]:
                        observed.extend(os.read(master, 65536))
                _verify_installed_preference(
                    client,
                    descriptor,
                    selection.project,
                    worktree,
                    abc,
                    preference_path,
                    provider,
                )
                assert not daily.exists()
                assert len(list((selection.state / "jobs").glob("*.json"))) == 2
                assert originals == {
                    p: p.read_bytes()
                    for p in vault.rglob("*.md")
                    if p != preference_path
                }
                return
            written = (
                daily,
                *(
                    vault / path
                    for path in (
                        "wiki/concepts/alpha findings.md",
                        "dev/projects/alpha/state.md",
                    )
                    if use_registry
                    and not check_result
                    and typed_destination in (None, path)
                ),
            )
            if capture and not rejected and not (picker or rollover):
                while not all(note.exists() for note in written):
                    deadline.remaining()
                    assert client.poll() is None, diagnostic.read_text()
                    if select.select([master], [], [], 0.025)[0]:
                        observed.extend(os.read(master, 65536))
            if marked:
                _verify_marked_launcher(
                    client,
                    descriptor,
                    standalone,
                    selection.project,
                    initial_turn,
                    provider,
                )
                assert originals == {
                    p: p.read_bytes()
                    for p in vault.rglob("*.md")
                    if not capture or p not in written
                }
                assert len(list((selection.state / "jobs").glob("*.json"))) == int(
                    capture
                )
                return
            if check_result:
                native = _pilot_loopback(client, descriptor.parent.parent)
                sessions = object_list(
                    object_value(
                        native.request(
                            "/api/session",
                            deadline=deadline,
                        ).data
                    )["data"]
                )
                roots = [row for row in sessions if row.get("parentID") is None]
                assert len(roots) == 1
                host = HostClient(descriptor)
                context = host.request("observe", session_id=roots[0]["id"])["context"]
                assert isinstance(context, str)
                daily_name = daily.relative_to(vault).as_posix()
                expected: dict[str, JSONValue] = {
                    "status": "applied",
                    "paths": [daily_name],
                }
                if rejected:
                    expected = {"status": "pending", "reason": "proposal-rejected"}
                elif picker or rollover:
                    expected = {"status": "no-change"}
                while (
                    host.request("status", context=context)["capture_result"]
                    != expected
                ):
                    deadline.remaining()
                    if select.select([master], [], [], 0.025)[0]:
                        observed.extend(os.read(master, 65536))

                fixture = Path(os.environ["WORK_MEMORY_TUI_FIXTURE"])
                sys.path.insert(0, str(fixture / "python"))
                try:
                    pyte = pytest.importorskip("pyte")
                finally:
                    sys.path.pop(0)
                screen = pyte.Screen(columns, 32)
                terminal = pyte.ByteStream(screen)
                terminal.feed(bytes(observed))
                os.write(master, b"\x1b[I")
                label = (
                    "Capture result: Pending - proposal rejected"
                    if rejected
                    else "Capture result: No change"
                    if picker or rollover
                    else f"Capture result: Applied - {daily_name}"
                )

                def wait_label(expected_text: str, *, present: bool = True) -> None:
                    """Wait for text to appear or clear in the actual Full TUI."""
                    while (
                        any(expected_text in row for row in screen.display) != present
                    ):
                        deadline.remaining()
                        assert client is not None and client.poll() is None, (
                            diagnostic.read_text()
                        )
                        if select.select([master], [], [], 0.025)[0]:
                            chunk = os.read(master, 65536)
                            observed.extend(chunk)
                            terminal.feed(chunk)

                def open_pending() -> None:
                    os.write(master, b"\x10")
                    wait_label("Search commands")
                    os.write(master, b"Pending capture jobs")
                    wait_label("Pending capture jobs")
                    os.write(master, b"\r")
                    wait_label("Search commands", present=False)

                wait_label(label)
                if same_session:
                    session_id = roots[0]["id"]
                    assert isinstance(session_id, str)

                    def control(command: str, *args: str) -> dict[str, JSONValue]:
                        result = control_cli(command, *args)
                        assert result.returncode == 0, result.stderr
                        return object_value(json.loads(result.stdout))

                    def turn(text: str) -> None:
                        assert (
                            native.request(
                                f"/api/session/{session_id}/prompt",
                                {"text": text},
                                deadline=deadline,
                            ).status
                            == 200
                        )
                        assert (
                            native.request(
                                f"/api/experimental/session/{session_id}/wait",
                                {},
                                deadline=deadline,
                            ).status
                            == 204
                        )

                    selectors = ("--session", session_id)
                    effective = {"status": "effective"}
                    assert control("status", *selectors)["capture"] is True
                    assert control("off", *selectors) == effective
                    assert control("status", *selectors)["capture"] is False
                    request, tokens = _control_transport(descriptor)
                    for ingress in ("/host", "/control"):
                        with pytest.raises(
                            ValueError, match="Human control unavailable"
                        ):
                            request(
                                ingress,
                                {"command": "on", "context": context},
                                tokens["host_token"],
                            )
                    before = daily.read_bytes()
                    job_paths = sorted((selection.state / "jobs").glob("*.json"))
                    ledger = {path: private_bytes(path) for path in job_paths}
                    turn("Excluded disabled turn")
                    assert daily.read_bytes() == before
                    assert (
                        host.request("checkpoint-status", context=context)["status"]
                        == "ok"
                    )

                    assert control("pause-all") == effective
                    paused = control_cli("on", *selectors)
                    assert paused.returncode == 2 and not paused.stdout
                    assert control("resume-all") == effective
                    assert control("on", *selectors) == effective
                    assert control("on", *selectors) == effective
                    assert control("status", *selectors)["capture"] is True
                    turn("Continue after re-enable")
                    while (
                        b"Continue the fictional check after re-enable."
                        not in daily.read_bytes()
                    ):
                        deadline.remaining()
                        assert client.poll() is None, diagnostic.read_text()
                        if select.select([master], [], [], 0.025)[0]:
                            observed.extend(os.read(master, 65536))
                    assert all(
                        private_bytes(path) == raw for path, raw in ledger.items()
                    )
                    assert b"Excluded disabled turn" not in daily.read_bytes()
                    inputs = private_bytes(
                        selection.state / "inputs.json", limit=8 * 1024**2
                    )
                    assert b"Excluded disabled turn" not in inputs
                    assert (
                        b"Continue debugging" in inputs
                        and b"Continue after re-enable" in inputs
                    )

                    assert (
                        request(
                            "/control",
                            {"command": "revoke", "context": context},
                            tokens["control_token"],
                        )
                        == effective
                    )
                    revoked = control_cli("on", *selectors)
                    assert revoked.returncode == 2 and not revoked.stdout
                    assert control("status", *selectors)["capture"] is False
                if rollover_jobs is not None:
                    prior_daily, _, unsaved = rollover_jobs
                    ledger = selection.state / "jobs" / f"{unsaved}.json"
                    before_retry = private_bytes(ledger)
                    before_list = len(provider.receipts)
                    wait_label("Pending memory review")
                    open_pending()
                    wait_label(f"Job {unsaved[:12]} - {prior_daily}")
                    os.write(master, b"\r")
                    wait_label(
                        "The current capture grant does not cover every remaining path."
                    )
                    wait_label("Last listed progress:")
                    wait_label(f"Remaining: {prior_daily}")
                    assert not any("[A] Retry" in row for row in screen.display)
                    assert private_bytes(ledger) == before_retry
                    assert len(provider.receipts) == before_list
                if rejected:
                    before_list = len(provider.receipts)
                    via_cli = json.loads(
                        subprocess.check_output(
                            [
                                str(python),
                                "-I",
                                "-m",
                                "work_memory_runtime.deployment",
                                str(config),
                                str(activation),
                                "--pending-captures",
                            ],
                            cwd=selection.project,
                            env=environment,
                            timeout=10,
                        )
                    )
                    assert via_cli == {"status": "listed", "paused": False, "jobs": []}
                    open_pending()
                    wait_label("No accepted jobs are pending in this checkout.")
                    assert len(provider.receipts) == before_list
                    assert b"Private malformed proposal text" not in observed
                    assert not list((selection.state / "jobs").glob("*.json"))
                    assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                if picker:
                    before_list = len(provider.receipts)
                    other, chosen = sorted(seeded)
                    session_id = roots[0]["id"]
                    assert isinstance(session_id, str)
                    for outside in (abc, unassigned):
                        refusal = control_cli("pause-all", location=outside)
                        assert refusal.returncode == 2 and not refusal.stdout
                        denied_health = operator_cli(
                            "--capture-health", location=outside
                        )
                        assert (
                            denied_health.returncode == 2 and not denied_health.stdout
                        )
                    status = control_cli("status", "--session", session_id)
                    assert (
                        status.returncode == 0
                        and json.loads(status.stdout)["paused"] is False
                    )
                    wait_label("Pending memory review")
                    pause = control_cli("pause-all", location=worktree)
                    assert pause.returncode == 0 and json.loads(pause.stdout) == {
                        "status": "effective"
                    }
                    input_path = selection.state / "inputs.json"
                    job_paths = tuple((selection.state / "jobs").glob("*.json"))
                    snapshot = {
                        path: private_bytes(path)
                        for path in (controller, input_path, *job_paths)
                    }
                    reported = operator_cli("--capture-health")
                    assert reported.returncode == 0, reported.stderr
                    health = json.loads(reported.stdout)
                    assert health["status"] == "health" and health["paused"] is True
                    assert health["application_policy"] == "ready"
                    assert health["jobs"] == {
                        "retained": 2,
                        "limit": 128,
                        "bytes_used": sum(len(snapshot[path]) for path in job_paths),
                        "byte_limit": 64 * 1024**2,
                        "at_limit": False,
                        "pending_here": 2,
                    }
                    assert health["checkpoints"] == {
                        "retained": len(
                            json.loads(snapshot[input_path])["data"]["records"]
                        ),
                        "limit": 256,
                        "bytes_used": len(snapshot[input_path]),
                        "byte_limit": 8 * 1024**2,
                        "at_limit": False,
                    }
                    sibling_health = operator_cli("--capture-health", location=worktree)
                    assert sibling_health.returncode == 0, sibling_health.stderr
                    assert json.loads(sibling_health.stdout) == {
                        **health,
                        "jobs": {**health["jobs"], "pending_here": 0},
                    }
                    assert all(
                        private_bytes(path) == raw for path, raw in snapshot.items()
                    )
                    open_pending()
                    wait_label("Capture is paused. Resume capture before retrying.")
                    wait_label(f"Remaining: {daily_name}")
                    wait_label("Pending memory review", present=False)
                    os.write(master, b"\x1b")
                    wait_label("Capture is paused.", present=False)
                    resume = control_cli("resume-all")
                    assert resume.returncode == 0 and json.loads(resume.stdout) == {
                        "status": "effective"
                    }

                    def open_picker() -> None:
                        open_pending()
                        wait_label(f"Job {other[:12]} - {daily_name}")
                        wait_label(f"Job {chosen[:12]} - {daily_name}")

                    def preview_chosen() -> None:
                        open_picker()
                        os.write(master, b"\x1b[B\r")
                        wait_label("Retry this capture job?")
                        wait_label(f"Job {chosen}")
                        wait_label("Saved: none")
                        wait_label(f"Remaining: {daily_name}")
                        assert not daily.exists()

                    open_picker()
                    assert human_control(descriptor, "pause-all") == {
                        "status": "effective"
                    }
                    os.write(master, b"\x1b[B\r")
                    wait_label("Capture is paused. Resume capture before retrying.")
                    wait_label("Last listed progress:")
                    wait_label(f"Job {chosen}")
                    assert not daily.exists()
                    os.write(master, b"\x1b")
                    wait_label("Last listed progress:", present=False)
                    assert human_control(descriptor, "resume-all") == {
                        "status": "effective"
                    }

                    preview_chosen()
                    os.write(master, b"\x1b")
                    wait_label("Retry this capture job?", present=False)
                    assert not daily.exists()
                    listing = human_capture_recovery(descriptor, selection.project)
                    assert listing["jobs"] == [
                        {"job_id": job_id, "saved": [], "remaining": [daily_name]}
                        for job_id in (other, chosen)
                    ]
                    preview_chosen()
                    os.write(master, b"a")
                    wait_label("Capture retry result")
                    wait_label(f"Saved: {daily_name}")
                    assert seeded[chosen] in daily.read_text()
                    assert seeded[other] not in daily.read_text()
                    assert originals == {
                        p: p.read_bytes() for p in vault.rglob("*.md") if p != daily
                    }
                    assert human_capture_recovery(descriptor, selection.project)[
                        "jobs"
                    ] == [{"job_id": other, "saved": [], "remaining": [daily_name]}]
                    reported = operator_cli("--capture-health")
                    assert reported.returncode == 0, reported.stderr
                    remaining = json.loads(reported.stdout)
                    assert remaining["paused"] is False
                    assert remaining["jobs"]["retained"] == 2
                    assert remaining["jobs"]["pending_here"] == 1
                    off = control_cli("off", "--session", session_id)
                    assert off.returncode == 0 and json.loads(off.stdout) == {
                        "status": "effective"
                    }
                    status = control_cli("status", "--session", session_id)
                    assert (
                        status.returncode == 0
                        and json.loads(status.stdout)["capture"] is False
                    )
                    assert len(provider.receipts) == before_list
            if current and not resume_capture and (not capture or use_registry):
                assert all("Spindle rotation" not in r.text for r in provider.receipts)
                run = descriptor.parent.parent
                boot = object_value(
                    json.loads(
                        (run / "client/client-runtime-bootstrap.json").read_bytes()
                    )
                )
                assert object_value(boot["data"])["app_version"] == version
                fixture = Path(os.environ["WORK_MEMORY_TUI_FIXTURE"])
                sys.path.insert(0, str(fixture / "python"))
                try:
                    pyte = pytest.importorskip("pyte")
                finally:
                    sys.path.pop(0)
                screen = pyte.Screen(120, 32)
                terminal = pyte.ByteStream(screen)
                terminal.feed(bytes(observed))

                def painted(text: str) -> None:
                    """Wait for the real local Full TUI to paint the expected text."""
                    while not any(text in row for row in screen.display):
                        deadline.remaining()
                        assert client is not None and client.poll() is None
                        if select.select([master], [], [], 0.025)[0]:
                            chunk = os.read(master, 65536)
                            observed.extend(chunk)
                            terminal.feed(chunk)
                            if b"\x1b[6n" in chunk:
                                os.write(master, b"\x1b[1;1R")

                os.write(master, b"\x1b[I")
                painted(
                    "Memory: available | Capture: on | Pause: no"
                    if capture
                    else "Memory: available | Capture: off | Pause: yes"
                )
                if use_registry:
                    painted("Profile: alpha")
                painted("Synthetic ordinary work only.")
                if not capture:
                    # A pending-review panel can take focus during the capture cases.
                    before_search = len(provider.receipts)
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
                    painted("raw/clippings/Spindle fixture.md:3-3")
                    painted("Spindle rotation records all 18 samples.")
                    assert len(provider.receipts) == before_search
                    os.write(master, b"\x1b")
                if use_registry:
                    native = _pilot_loopback(client, run)
                    deadline = Deadline.after(60)

                    def new_session(title: str, directory: Path) -> str:
                        """Create and return one actual selected native root."""
                        response = native.request(
                            "/api/session",
                            {
                                "title": title,
                                "agent": "plan",
                                "location": {"directory": str(directory)},
                            },
                            deadline=deadline,
                        )
                        assert response.status == 200
                        session_id = object_value(object_value(response.data)["data"])[
                            "id"
                        ]
                        assert isinstance(session_id, str)
                        return session_id

                    def recalls(session_id: str, marker: str | None) -> None:
                        """Check profile recall at actual provider dispatch."""
                        count = len(provider.receipts)
                        prompt = (
                            f"Probe {count}: for alpha and abc, what are the registry "
                            "and shared snapshot readiness markers?"
                        )
                        assert (
                            native.request(
                                f"/api/session/{session_id}/prompt",
                                {"text": prompt},
                                deadline=deadline,
                            ).status
                            == 200
                        )
                        assert (
                            native.request(
                                f"/api/experimental/session/{session_id}/wait",
                                {},
                                deadline=deadline,
                            ).status
                            == 204
                        )
                        requests = [
                            request
                            for request in provider.receipts[count:]
                            if json.dumps(prompt) in user_text(request)
                        ]
                        assert requests
                        combined = "\n".join(request.text for request in requests)
                        if marker is None:
                            assert (
                                "REGISTRY_PROOF" not in combined
                                and "# Prepared work memory" not in combined
                            )
                        else:
                            assert (
                                marker in combined
                                and "SHARED_REGISTRY_PROOF" in combined
                            )
                            other = (
                                "ABC_REGISTRY_PROOF"
                                if marker.startswith("ALPHA")
                                else "ALPHA_REGISTRY_PROOF"
                            )
                            assert other not in combined

                    def open_session(title: str, label: str) -> None:
                        """Open another native Location with the stock picker."""
                        os.write(master, b"\x0f")
                        painted("Search sessions and projects")
                        os.write(master, title.encode())
                        painted(title)
                        os.write(master, b"\r")
                        painted(label)

                    deferred = new_session("Registry deferred session", unassigned)
                    sibling = new_session("Registry sibling session", worktree)
                    other = new_session("Registry ABC session", abc)
                    outside = new_session("Registry unassigned session", unassigned)
                    recalls(sibling, "ALPHA_REGISTRY_PROOF")
                    if capture:
                        assert (
                            human_control(descriptor, "status", session_id=sibling)[
                                "capture"
                            ]
                            is True
                        )
                    recalls(other, "ABC_REGISTRY_PROOF")
                    recalls(outside, None)
                    if declare_marker:
                        without_marker = new_session(
                            "Standalone without a work marker", standalone
                        )
                        recalls(without_marker, None)
                    if capture:
                        for excluded in (other, outside):
                            with pytest.raises(ValueError):
                                human_control(descriptor, "status", session_id=excluded)
                    spoof = prepare_host(
                        run / "recall.json",
                        {
                            "sessionID": sibling,
                            "parentID": None,
                            "location": str(abc),
                            "prompt": "Find the readiness marker",
                            "previous": None,
                        },
                    )
                    assert spoof["status"] == "denied" and spoof["packet"] == ""
                    if not capture:
                        open_session("Registry ABC session", "Profile: abc")
                        open_session(
                            "Registry unassigned session", "No assigned profile"
                        )

                    replacement = registry.with_name("projects.next.json")
                    write_private(
                        replacement,
                        _registry_document(
                            vault,
                            alpha=(selection.project,),
                            abc=(abc, worktree, unassigned),
                        ),
                    )
                    os.replace(replacement, registry)
                    if capture:
                        with pytest.raises(ValueError):
                            human_control(descriptor, "resume-all")
                    recalls(sibling, None)
                    recalls(deferred, None)
                    enrolled = new_session("Registry newly assigned session", worktree)
                    recalls(enrolled, "ABC_REGISTRY_PROOF")
                    assert (
                        native.request(
                            f"/api/session/{other}/move",
                            {"directory": str(selection.project)},
                            deadline=deadline,
                        ).status
                        == 204
                    )
                    recalls(other, None)
                if not capture:
                    assert originals == {p: p.read_bytes() for p in vault.rglob("*.md")}
                    assert not (selection.state / "inputs.json").exists()
            if capture and not rejected and not (picker or rollover):
                assert "Continue the fictional debugging check." in daily.read_text()
                assert originals == {
                    p: p.read_bytes() for p in vault.rglob("*.md") if p not in written
                }
                records = list((selection.state / "jobs").glob("*.json"))
                assert len(records) == (2 if same_session else 1)
                if api == "responses":
                    while not any(
                        item.get("type") == "function_call_output"
                        and item.get("call_id") == "call_synthetic_worker"
                        for request in provider.receipts
                        for item in object_list(request.body.get("input"))
                    ):
                        deadline.remaining()
                        assert client.poll() is None, diagnostic.read_text()
                        if select.select([master], [], [], 0.025)[0]:
                            observed.extend(os.read(master, 65536))
                if not resume_capture:
                    assert human_control(descriptor, "pause-all") == {
                        "status": "effective"
                    }
        finally:
            (tmp_path / "terminal-bytes.bin").write_bytes(observed)
            if client is not None:
                client.terminate()
                try:
                    client.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=3)
            os.close(master)
            os.close(slave)
        if resume_capture:
            assert json.loads(private_bytes(controller))["data"]["paused"] is True
        if picker:
            closed = control_cli("resume-all")
            assert closed.returncode == 2 and not closed.stdout
            closed_health = operator_cli("--capture-health")
            assert closed_health.returncode == 2 and not closed_health.stdout
