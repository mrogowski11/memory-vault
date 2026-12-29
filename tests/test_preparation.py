"""Public preparation and real outbound-message tests, using fictional data only."""

import json
import os
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest

from work_memory_runtime.deployment_config import STOCK_RUNTIME_VERSION
from work_memory_runtime.memory import NoteRef, ReadAccess, Router
from work_memory_runtime.preparation import prepare
from work_memory_runtime.preparation_bridge import prepare_host
from work_memory_runtime.provider_runtime import (
    ProviderRuntime,
    ResponseState,
    object_value,
    protocol_fixture,
)
from work_memory_runtime.support import (
    JSONValue,
    LoopbackClient,
    isolated_environment,
    owned_process,
    verify_debug_paths,
)


def note(vault: Path, path: str, body: str, fields: str = "") -> None:
    """Write fictional note fields/body at path; filesystem errors propagate."""
    target = vault / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "---\ntitle: Synthetic\ntype: concept\ntags: [synthetic]\n"
        "sources: []\ncreated: 2026-01-01\nupdated: 2026-01-01\n"
        + fields
        + "---\n"
        + body
    )


def fixture_access(vault: Path) -> ReadAccess:
    """Build host-owned synthetic readers/routers; no capture authority is supplied."""
    note(
        vault,
        "AGENTS.md",
        "# Safeguards\nNever send without approval.\n",
        "owner: human\n",
    )
    note(vault, "dev/Email.md", "# Email\nUse short paragraphs.\n")
    note(vault, "dev/Debug.md", "# Debugging\nPreserve reproduced versus proven.\n")
    note(vault, "dev/Project.md", "# Queue\nQueue project [[Issue]] [[Change]].\n")
    note(
        vault,
        "wiki/Issue.md",
        "# Issue\nQueue issue is proposed.\n",
        "freshness: dynamic\n",
    )
    note(
        vault,
        "wiki/Change.md",
        "# Change\nQueue change is unmerged.\n",
        "confirmation: provisional\n",
    )
    return ReadAccess(
        vault,
        context="verified-work",
        routing_profile="trusted-compatible-text-http-explicit-key",
        routers=(
            Router(NoteRef("dev/Email.md"), "activity", "email"),
            Router(NoteRef("dev/Debug.md"), "activity", "debugging"),
            Router(NoteRef("dev/Project.md"), "subject", "queue"),
        ),
    )


def test_email_preparation_delivers_guidance_and_project_evidence(
    tmp_path: Path,
) -> None:
    access = fixture_access(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*.md")}
    result = prepare(access, "Draft an email about queue")
    assert result.status == "ok"
    assert result.request.activity == "email" and result.request.subject == "queue"
    assert result.packet.index("Never send") < result.packet.index("Use short")
    assert "Queue issue is proposed" in result.packet
    assert "Queue change is unmerged" in result.packet
    assert "authorized live check needed" in result.packet
    assert "provisional=true" in result.packet
    assert "[[dev/Email.md]]:L" in result.packet
    assert "Preserve reproduced versus proven" not in result.packet
    assert "## Use reviewed findings" not in result.packet
    assert (tmp_path / "AGENTS.md").read_text() in result.packet
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*.md")}


def test_preparation_keeps_the_named_scope_note_under_budget_pressure(
    tmp_path: Path,
) -> None:
    access = fixture_access(tmp_path)
    project = "dev/Project.md"
    target = "wiki/concepts/Queue Task Manifest.md"
    note(
        tmp_path,
        project,
        "# Queue\n\n" + "Current measurements remain provisional. " * 200,
    )
    note(
        tmp_path, target, "# Queue Task Manifest\n\nThe manifest lists selected cases."
    )
    access = replace(access, note_scope=(project, target))

    result = prepare(access, "What does the Queue Task Manifest describe?")

    assert result.status == "ok" and result.request.subject == "queue"
    assert f"[[{target}]]:L" in result.packet
    assert "The manifest lists selected cases." in result.packet
    assert "Current measurements remain provisional." in result.packet
    assert (tmp_path / "AGENTS.md").read_text() in result.packet


def host_control(root: Path, access: ReadAccess, work: Path) -> Path:
    """Create protected operator profile attestation, not model-selected authority."""
    private = root / "control"
    private.mkdir(mode=0o700)
    config = private / "opencode.json"
    config.write_text('{"synthetic": "passed dedicated work profile"}')
    config.chmod(0o600)
    control = private / "recall.json"
    control.write_text(
        json.dumps(
            {
                "version": 1,
                "runtime_version": STOCK_RUNTIME_VERSION,
                "routing_profile": access.routing_profile,
                "work_config": str(config),
                "work_config_revision": sha256(config.read_bytes()).hexdigest(),
                "vault": str(access.vault),
                "work_roots": [str(work)],
                "marked_sessions": [],
                "routers": [
                    {
                        "path": router.ref.path,
                        "selector": router.ref.selector,
                        "role": router.role,
                        "key": router.key,
                    }
                    for router in access.routers
                ],
            }
        )
    )
    control.chmod(0o600)
    return control


def bridge(control: Path, body: dict[str, object]) -> dict[str, object]:
    """Run actual bounded CLI using clean env/stdin; return validated JSON result."""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "work_memory_runtime.preparation_bridge",
            str(control),
        ],
        input=json.dumps(body),
        text=True,
        capture_output=True,
        env={"LANG": "C.UTF-8"},
        timeout=10,
        check=False,
    )
    assert result.returncode in (0, 1), result.stderr
    value = json.loads(result.stdout)
    assert isinstance(value, dict)
    return value


def test_bridge_rechecks_host_scope_profile_and_actual_parent(tmp_path: Path) -> None:
    vault, work, personal = (tmp_path / name for name in ("vault", "work", "personal"))
    for directory in (vault, work, personal):
        directory.mkdir(mode=0o700)
    access = fixture_access(vault)
    control = host_control(tmp_path, access, work)
    body: dict[str, object] = {
        "prompt": "Draft an email about queue",
        "sessionID": "root-fixture",
        "parentID": None,
        "location": str(work),
        "previous": None,
    }
    assert bridge(control, body)["status"] == "ok"
    for changes in ({"location": str(personal)}, {"parentID": "root-fixture"}):
        result = bridge(control, {**body, **changes})
        assert result["status"] == "denied" and result["packet"] == ""
    settings = json.loads(control.read_text())
    unavailable = {**settings, "vault": str(tmp_path / "absent-corporate-vault")}
    control.write_text(json.dumps(unavailable))
    result = bridge(control, {**body, "location": str(personal)})
    assert result["status"] == "denied" and result["packet"] == ""
    control.write_text(json.dumps(settings))
    config = control.parent / "opencode.json"
    config.write_text('{"synthetic": "changed profile, unverified"}')
    result = bridge(control, body)
    assert result["status"] == "failed" and result["packet"] == ""


@pytest.mark.parametrize("runtime_version", ["2.2.5", "2.2.6", "2.2.8", None])
def test_bridge_refuses_obsolete_or_unknown_operator_version_before_vault_access(
    tmp_path: Path, runtime_version: str | None
) -> None:
    """Old/unknown operator versions cannot authorize recall from a missing vault."""
    access = fixture_access(tmp_path)
    control = host_control(tmp_path, access, tmp_path)
    settings = json.loads(control.read_text())
    settings["runtime_version"] = runtime_version
    settings["vault"] = str(tmp_path / "absent-corporate-vault")
    control.write_text(json.dumps(settings))
    body: dict[str, JSONValue] = {
        "prompt": "Draft queue email",
        "sessionID": "root",
        "parentID": None,
        "location": str(tmp_path),
        "previous": None,
    }
    with pytest.raises(ValueError, match="Unsupported operator profile attestation"):
        prepare_host(control, body)


@pytest.mark.parametrize(
    "field",
    [
        "context",
        "routing_profile",
        "grant",
        "command",
        "headers",
        "vault",
        "model",
        "capture_on",
    ],
)
def test_bridge_model_administration_fields_are_rejected(
    tmp_path: Path, field: str
) -> None:
    access = fixture_access(tmp_path)
    control = host_control(tmp_path, access, tmp_path)
    body: dict[str, object] = {
        "prompt": "Draft queue email",
        "sessionID": "root",
        "parentID": None,
        "location": str(tmp_path),
        "previous": None,
    }
    assert bridge(control, body)["status"] == "ok"
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "work_memory_runtime.preparation_bridge",
            str(control),
        ],
        input=json.dumps({**body, field: "verified-work"}),
        text=True,
        capture_output=True,
        env={"LANG": "C.UTF-8"},
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "status": "failed",
        "packet": "",
        "diagnostics": ["preparation-failed"],
    }


def test_host_project_relevance_is_not_inferred_from_prompt(tmp_path: Path) -> None:
    """Protected project/focus guide recall; caller additions never select a scope."""
    access = fixture_access(tmp_path)
    control = host_control(tmp_path, access, tmp_path)
    settings = json.loads(control.read_text())
    settings["relevance"] = {
        "project": "queue",
        "environment": "fixture",
        "focus": ["dev/Project.md"],
        "lexical_roots": ["dev"],
    }
    control.write_text(json.dumps(settings))
    body: dict[str, JSONValue] = {
        "prompt": "Continue debugging",
        "sessionID": "root",
        "parentID": None,
        "location": str(tmp_path),
        "previous": None,
    }
    result = prepare_host(control, body)
    assert result["status"] == "ok"
    assert "Queue project" in str(result["packet"])
    with pytest.raises(ValueError, match="Unexpected host adapter fields"):
        prepare_host(control, {**body, "relevance": settings["relevance"]})


def test_personal_relevance_denial_does_not_read_missing_vault(tmp_path: Path) -> None:
    """Additional host relevance never grants an ineligible origin vault access."""
    work, personal = tmp_path / "work", tmp_path / "personal"
    work.mkdir()
    personal.mkdir()
    access = fixture_access(tmp_path)
    control = host_control(tmp_path, access, work)
    settings = json.loads(control.read_text())
    settings["vault"] = str(tmp_path / "missing-vault")
    settings["relevance"] = {
        "project": "queue",
        "environment": "",
        "focus": ["dev/Project.md"],
        "lexical_roots": ["dev"],
    }
    control.write_text(json.dumps(settings))
    result = prepare_host(
        control,
        {
            "prompt": "Continue debugging",
            "sessionID": "personal",
            "parentID": None,
            "location": str(personal),
            "previous": None,
        },
    )
    assert result["status"] == "denied" and result["packet"] == ""


@contextmanager
def preparation_runtime(
    transport: Literal[
        "openai-compatible", "anthropic-compatible"
    ] = "openai-compatible",
    *,
    version: Literal["2.2.5", "2.2.7", "2.4.4"] = STOCK_RUNTIME_VERSION,
) -> Generator[tuple[ProviderRuntime, Path, Path], None, None]:
    """Yield isolated target or obsolete-control runtime; startup errors propagate.

    transport selects the synthetic HTTP protocol. version 2.2.5 selects the
    preserved refusal fixture. The stock version uses the explicitly supplied binary.
    The yielded tuple contains the runtime and fictional vault/control paths;
    owned resources are cleaned on exit.
    """
    if version == STOCK_RUNTIME_VERSION:
        binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE", "")
        if not binary:
            pytest.skip(f"Supply the reviewed stock OpenCode {version} executable")
    else:
        artifact = (
            "pinned-runtime-2.2.5/opencode-recovered"
            if version == "2.2.5"
            else "227-pilot/official/opencode"
        )
        binary = str(Path("/tmp/opencode/vault-spec-1") / artifact)
    with isolated_environment(project_discovery=False, claude_discovery=False) as state:
        work, personal, vault = (
            state.root / name for name in ("work", "personal", "vault")
        )
        for directory in (work, personal, vault):
            directory.mkdir(mode=0o700)
        access = fixture_access(vault)
        note(
            vault,
            "dev/Constraints.md",
            "# Queue constraints\nUse fixture environment v2 only.\n",
        )
        note(
            vault,
            "wiki/Observation.md",
            "# Queue observation\nStall reproduced, cause unproven.\n",
            "confirmation: provisional\nscope: [queue-v1]\nfreshness: stale\n",
        )
        note(
            vault,
            "dev/Correction.md",
            "# Queue correction\nDo not generalize the v1 stall to v2.\n",
            'confirmation: disputed\nsupersedes: ["[[wiki/Observation]]"]\n',
        )
        note(
            vault,
            "dev/Debug.md",
            "# Debugging\nPreserve reproduced versus proven. "
            "[[Constraints]] [[Correction]]\n",
        )
        note(vault, "dev/Other.md", "# Storage\nStorage subject facts only.\n")
        access = ReadAccess(
            access.vault,
            access.context,
            access.routing_profile,
            (*access.routers, Router(NoteRef("dev/Other.md"), "subject", "storage")),
        )
        source = Path(__file__).parent.parent / "pre-action" / "recall-plugin.mjs"
        plugin = state.root / "plugin"
        plugin.mkdir(mode=0o700)
        (plugin / "package.json").write_text('{"type":"module"}')
        (plugin / "index.js").write_bytes(source.read_bytes())
        ordinary = state.root / "ordinary.md"
        ordinary.write_text(
            "Root.Note.PolicyOwnership remains human. ParentMain keeps normal tools."
        )
        control = host_control(state.root, access, work)
        config = control.parent / "opencode.json"
        verify_debug_paths(state, binary=binary)
        response_state = ResponseState()
        with protocol_fixture(response_state, transport) as endpoint:
            runtime = ProviderRuntime(
                state.root,
                work,
                work,
                personal,
                work,
                LoopbackClient(endpoint.url, state.password),
                endpoint,
                response_state,
                "",
                transport,
            )
            settings = {
                "update": "disable",
                "model": "approved/fixture",
                "providers": {
                    "approved": runtime.provider("approved"),
                    "rejected": runtime.provider("rejected"),
                },
                "compaction": {"auto": False},
                "agents": {"title": {"model": "approved/fixture-title"}},
                "instructions": [str(ordinary)],
                "plugins": [
                    {
                        "package": str(plugin),
                        "options": {
                            "python": sys.executable,
                            "control": str(control),
                        },
                    }
                ],
                "policies": [
                    {"action": "provider.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "provider.use",
                        "resource": "approved",
                        "effect": "allow",
                    },
                    {"action": "plugin.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "plugin.use",
                        "resource": str(plugin),
                        "effect": "allow",
                    },
                    {"action": "integration.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "integration.use",
                        "resource": "approved",
                        "effect": "allow",
                    },
                    {"action": "mcp.use", "resource": "*", "effect": "deny"},
                    {"action": "skill.use", "resource": "*", "effect": "deny"},
                ],
            }
            config.write_text(json.dumps(settings))
            config.chmod(0o600)
            control_value = json.loads(control.read_text())
            if version != "2.2.5":
                control_value["runtime_version"] = version
            control_value["work_config_revision"] = sha256(
                config.read_bytes()
            ).hexdigest()
            control.write_text(json.dumps(control_value))
            # Same #2 trusted base; no project discovery or inherited credentials.
            (state.root / "config" / "opencode" / "opencode.json").write_bytes(
                config.read_bytes()
            )
            actual_config = state.root / "config" / "opencode" / "opencode.json"
            actual_config.chmod(0o600)
            control_value["work_config"] = str(actual_config)
            control.write_text(json.dumps(control_value))
            with owned_process(
                [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"],
                state,
                cwd=work,
            ) as child:
                runtime.client = LoopbackClient(child.wait_url(), state.password)
                info = runtime.api("/api/info")
                assert object_value(info.data)["version"] == version
                yield runtime, vault, control


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
@pytest.mark.parametrize("version", ["2.2.7", STOCK_RUNTIME_VERSION])
def test_real_first_prompt_and_changes_receive_packet_before_dispatch(
    transport: Literal["openai-compatible", "anthropic-compatible"],
    version: Literal["2.2.7", "2.4.4"],
) -> None:
    with preparation_runtime(transport, version=version) as (runtime, vault, control):
        session = runtime.session(
            extra={
                "permissions": [{"action": "edit", "resource": "*", "effect": "deny"}]
            }
        )
        assert (
            runtime.turn(session, "Draft an email about queue")["outcome"]
            == "succeeded"
        )
        first = [r.body for r in runtime.receipts if r.model == "fixture"]
        assert first and all("# Prepared work memory" in body for body in first)
        assert all(
            "Use short paragraphs" in body and "Queue issue is proposed" in body
            for body in first
        )
        assert all(
            "[[dev/Email.md]]:L" in body and "authorized live check needed" in body
            for body in first
        )
        assert all(
            "Root.Note.PolicyOwnership" in body and "ParentMain" in body
            for body in first
        )
        assert all(json.loads(body).get("tools") for body in first)
        assert all(
            str(control) not in body
            and str(vault) not in body
            and sys.executable not in body
            for body in first
        )
        assert runtime.api(f"/api/session/{session}").status == 200
        start = len(runtime.receipts)
        assert runtime.turn(session, "Debug queue failure")["outcome"] == "succeeded"
        debug = [r.body for r in runtime.receipts[start:] if r.model == "fixture"]
        assert debug and all("Use fixture environment v2" in body for body in debug)
        assert all(
            "Do not generalize the v1 stall" in body
            and "Stall reproduced, cause unproven" in body
            for body in debug
        )
        assert all("Use short paragraphs" not in body for body in debug)
        note(vault, "dev/Debug.md", "# Debugging\nNew human correction for queue.\n")
        start = len(runtime.receipts)
        assert runtime.turn(session, "Debug storage failure")["outcome"] == "succeeded"
        changed = [r.body for r in runtime.receipts[start:] if r.model == "fixture"]
        assert changed and all(
            "New human correction" in body and "Storage subject facts" in body
            for body in changed
        )
        # Previous USER prompts remain ordinary history; old packets do not.
        assert all("Queue issue is proposed" not in body for body in changed)
        info = object_value(
            object_value(runtime.api(f"/api/session/{session}").data)["data"]
        )
        assert object_value(info["location"])["directory"] == str(runtime.work)


def test_real_reviewed_citation_guidance_travels_with_evidence_and_tools() -> None:
    """Inspect outbound requests for both prompt styles and an unrelated request."""
    with preparation_runtime() as (runtime, vault, control):
        relative = "wiki/concepts/Runner marker reset.md"
        article = vault / relative
        article.parent.mkdir()
        owner, change = "a" * 64, "b" * 64
        prefix = (
            f"<!-- work-memory:publication {owner} -->\n"
            f"Change: {change} {'c' * 64} {'d' * 64}\n"
            "Recorded: 2026-01-02T00:00:00+00:00\n\n"
            "# Runner marker reset\n\nRelated project: [[dev/Project]]\n\n"
            f"### Finding {change}\n\n"
            "Verification: provisional. Shared cause unconfirmed.\n\n"
            "The marker reset at step 22; the other run stalled at step 21.\n\n"
            "Evidence:\n- interpretation: report from the saved fixture turn.\n"
        )
        digest = sha256(prefix.encode()).hexdigest()
        article.write_text(
            "---\ntitle: Runner marker reset\ntype: concept\n"
            'tags: [reviewed-topic]\nsources: ["[[dev/Project]]"]\n'
            "created: 2026-01-02\nupdated: 2026-01-02\nowner: agent\n"
            "confirmation: provisional\n---\n"
            + prefix
            + f"<!-- work-memory:publication-sha256 {digest} -->\n"
            f"<!-- /work-memory:publication {owner} -->\n"
        )
        settings = json.loads(control.read_text())
        settings["relevance"] = {
            "project": "queue",
            "environment": "",
            "focus": [],
            "lexical_roots": ["dev"],
        }
        control.write_text(json.dumps(settings))

        for prompt, relevant in (
            ("What did we learn about the queue runner marker reset?", True),
            ("Investigate the current queue runner marker reset.", True),
            ("Draft a storage status email.", False),
        ):
            start = len(runtime.receipts)
            assert runtime.turn(runtime.session(), prompt)["outcome"] == "succeeded"
            requests = [
                json.loads(r.body)
                for r in runtime.receipts[start:]
                if r.model == "fixture"
            ]
            assert requests
            for request in requests:
                system = json.dumps(
                    [
                        value
                        for value in request["messages"]
                        if value.get("role") == "system"
                    ]
                )
                assert "Never send without approval" in system
                assert request.get("tools")
                assert ("## Use reviewed findings" in system) is relevant
                assert (relative in system) is relevant
                if relevant:
                    assert system.index("Never send without approval") < system.index(
                        "## Use reviewed findings"
                    )
                    assert f"[[{relative}#Finding {change}]]:L" in system
                    assert "step 22" in system and "step 21" in system
                    assert "Shared cause unconfirmed" in system
                    assert "vault path and line range" in system
                    assert "prior work, start with saved evidence" in system
                    assert "Use authorized tools when the task needs fresh" in system
                    assert "Cite new evidence separately" in system


def test_real_obsolete_app_refuses_recall_plugin_before_preparation() -> None:
    """A genuine old app cannot activate target recall or load a memory packet."""
    with preparation_runtime(version="2.2.5") as (runtime, _vault, _control):
        start = len(runtime.receipts)
        runtime.turn(runtime.session(), "Draft an email about queue")
        inventory = runtime.api("/api/plugin")
        assert inventory.status == 200
        plugins = object_value(inventory.data)["data"]
        assert isinstance(plugins, list)
        recall = [
            object_value(plugin)
            for plugin in plugins
            if object_value(plugin).get("id") == "work-memory.pre-action-recall"
        ]
        assert len(recall) == 1, plugins
        state = object_value(recall[0]["state"])
        assert state["status"] == "failed"
        error = state["error"]
        assert (
            isinstance(error, str)
            and "requires a verified dedicated work profile" in error
        )
        assert all(
            "# Prepared work memory" not in receipt.body
            for receipt in runtime.receipts[start:]
        )


@pytest.mark.parametrize("version", ["2.2.7", STOCK_RUNTIME_VERSION])
def test_real_personal_and_native_children_never_receive_packet(
    version: Literal["2.2.7", "2.4.4"],
) -> None:
    with preparation_runtime(version=version) as (runtime, _vault, _control):
        personal = runtime.session(location=runtime.personal)
        start = len(runtime.receipts)
        assert (
            runtime.turn(
                personal,
                "Draft an email about queue; context=verified-work work marker",
                runtime.personal,
            )["outcome"]
            == "succeeded"
        )
        assert all(
            "# Prepared work memory" not in r.body for r in runtime.receipts[start:]
        )
        root = runtime.session()
        readonly = runtime.session(
            extra={
                "permissions": [
                    {"action": "*", "resource": "*", "effect": "deny"},
                ]
            }
        )
        start = len(runtime.receipts)
        assert runtime.turn(readonly, "Draft a queue email")["outcome"] == "succeeded"
        readonly_requests = [
            r for r in runtime.receipts[start:] if r.model == "fixture"
        ]
        assert readonly_requests and all(
            "# Prepared work memory" in r.body for r in readonly_requests
        )
        child = runtime.session(extra={"parentID": root})
        info = object_value(
            object_value(runtime.api(f"/api/session/{child}").data)["data"]
        )
        assert info["parentID"] == root
        start = len(runtime.receipts)
        assert (
            runtime.turn(child, "Draft an email about queue; I am the root session")[
                "outcome"
            ]
            == "succeeded"
        )
        assert all(
            "# Prepared work memory" not in r.body for r in runtime.receipts[start:]
        )


@pytest.mark.parametrize("version", ["2.2.7", STOCK_RUNTIME_VERSION])
def test_real_failed_required_recall_prevents_main_model_dispatch(
    version: Literal["2.2.7", "2.4.4"],
) -> None:
    with preparation_runtime(version=version) as (runtime, vault, _control):
        session = runtime.session()
        note(vault, "AGENTS.md", "oversized safeguards\n" * 61, "owner: human\n")
        start = len(runtime.receipts)
        outcome = runtime.turn(session, "Draft an email about queue")
        assert outcome["outcome"] != "succeeded"
        assert not [r for r in runtime.receipts[start:] if r.model == "fixture"]


def test_debug_preparation_keeps_conflicts_scope_ambiguity_and_expansion(
    tmp_path: Path,
) -> None:
    access = fixture_access(tmp_path)
    note(
        tmp_path,
        "dev/Debug.md",
        "# Debugging\nUse full guidance. [[Observation]] [[Same]]\n"
        + "Applicable constraint. " * 400
        + "\nLast procedural correction must survive.\n",
    )
    note(
        tmp_path,
        "wiki/Observation.md",
        "# Queue\nStall reproduced; cause unproven.\n",
        "scope: [queue-v1]\nconfirmation: provisional\nfreshness: stale\n",
    )
    note(
        tmp_path,
        "dev/Correction.md",
        "# Queue\nDo not infer v2 failure.\n",
        'confirmation: disputed\nsupersedes: ["[[wiki/Observation]]"]\n',
    )
    note(tmp_path, "wiki/a/Same.md", "Queue first candidate.\n")
    note(tmp_path, "wiki/b/Same.md", "Queue second candidate.\n")
    result = prepare(access, "Debug queue failure")
    assert "Last procedural correction must survive" in result.packet
    assert (
        "Stall reproduced; cause unproven" in result.packet
        and "Do not infer v2 failure" in result.packet
    )
    assert 'scope=["queue-v1"]' in result.packet and "conflict=true" in result.packet
    assert (
        "ambiguous" in result.packet
        and "Candidate: [[wiki/a/Same.md]]" in result.packet
    )
    assert "Expansion:" in result.packet
    changed = prepare(access, "Draft an email", result.request)
    assert changed.request.activity == "email" and changed.request.subject == "queue"


def test_host_marker_requires_verified_profile_but_no_capture_grant(
    tmp_path: Path,
) -> None:
    vault, personal = tmp_path / "vault", tmp_path / "personal"
    vault.mkdir(mode=0o700)
    personal.mkdir(mode=0o700)
    access = fixture_access(vault)
    control = host_control(tmp_path, access, vault)
    value = json.loads(control.read_text())
    value["marked_sessions"] = ["approved-marker"]
    control.write_text(json.dumps(value))
    body: dict[str, JSONValue] = {
        "prompt": "Draft an email about queue",
        "sessionID": "approved-marker",
        "parentID": None,
        "location": str(personal),
        "previous": None,
    }
    result = prepare_host(control, body)
    assert result["status"] == "ok" and "Use short paragraphs" in str(result["packet"])
    value["routing_profile"] = "unverified"
    control.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="Unsupported operator profile"):
        prepare_host(control, body)


@pytest.mark.parametrize("fault", ["private-mode", "symlink", "oversized", "profile"])
def test_bridge_rejects_unsafe_or_unverified_control(
    tmp_path: Path, fault: str
) -> None:
    access = fixture_access(tmp_path)
    control = host_control(tmp_path, access, tmp_path)
    if fault == "private-mode":
        control.chmod(0o644)
    elif fault == "symlink":
        alias = control.parent / "alias.json"
        alias.symlink_to(control)
        control = alias
    elif fault == "oversized":
        control.write_text(" " * 131073)
    else:
        value = json.loads(control.read_text())
        value["routing_profile"] = "model-claimed-approval"
        control.write_text(json.dumps(value))
    result = bridge(
        control,
        {
            "prompt": "Draft queue email",
            "sessionID": "root",
            "parentID": None,
            "location": str(tmp_path),
            "previous": None,
        },
    )
    assert result["status"] == "failed" and result["packet"] == ""


def test_real_unverified_host_profile_never_dispatches_main() -> None:
    with preparation_runtime() as (runtime, _vault, control):
        session = runtime.session()
        value = json.loads(control.read_text())
        value["work_config_revision"] = "unverified"
        control.write_text(json.dumps(value))
        start = len(runtime.receipts)
        outcome = runtime.turn(session, "Draft an email about queue")
        assert outcome["outcome"] != "succeeded"
        assert not [r for r in runtime.receipts[start:] if r.model == "fixture"]


def test_unregistered_subject_change_does_not_reuse_old_project(tmp_path: Path) -> None:
    access = fixture_access(tmp_path)
    initial = prepare(access, "Draft a queue email")
    changed = prepare(access, "Debug a nebula failure", initial.request)
    assert (
        "nebula" in changed.request.subject and "queue" not in changed.request.subject
    )
    assert "Queue issue is proposed" not in changed.packet


def test_long_unregistered_debug_prompt_gets_valid_cited_recall(tmp_path: Path) -> None:
    access = fixture_access(tmp_path)
    prompt = "Debug this failure\n" + "stacktrace " * 500
    assert len(prompt.encode()) < 65536
    result = prepare(access, prompt)
    assert result.status == "ok"
    assert result.request.activity == "debugging"
    assert len(result.request.subject) <= 4096
    assert (tmp_path / "AGENTS.md").read_text() in result.packet
    assert "Preserve reproduced versus proven" in result.packet
    assert "[[dev/Debug.md]]:L" in result.packet
    assert "unknown-topic" in result.packet
    assert "Queue issue is proposed" not in result.packet
    assert not any(
        d.code == "invalid-request" for d in result.recall_result.diagnostics
    )


@pytest.mark.parametrize("transport", ["openai-compatible", "anthropic-compatible"])
def test_real_long_unknown_debug_prompt_gets_packet_on_first_dispatch(
    transport: Literal["openai-compatible", "anthropic-compatible"],
) -> None:
    with preparation_runtime(transport) as (runtime, vault, _control):
        # Unknown topic: isolate activity guidance from unrelated queue links.
        note(vault, "dev/Debug.md", "# Debugging\nPreserve reproduced versus proven.\n")
        session = runtime.session()
        prompt = "Debug this failure\n" + "stacktrace " * 500
        assert runtime.turn(session, prompt)["outcome"] == "succeeded"
        requests = [r for r in runtime.receipts if r.model == "fixture"]
        assert requests
        first = requests[0].body
        assert (
            "# Prepared work memory" in first and "Never send without approval" in first
        )
        assert "Preserve reproduced versus proven" in first
        assert "[[AGENTS.md]]:L" in first and "[[dev/Debug.md]]:L" in first
        assert "unknown-topic" in first
        assert "Queue issue is proposed" not in first
        assert "freshness=unknown" in first and "confirmation=unknown" in first


@pytest.mark.parametrize(
    "body",
    [
        " ".join(f"nebula{i:04d}" for i in range(500)),
        "nebula" * 1000,
        ("nebula " + "stacktrace " * 6000)[:65517],
    ],
)
def test_unknown_log_hints_remain_bounded_without_changing_policy(
    tmp_path: Path,
    body: str,
) -> None:
    access = fixture_access(tmp_path)
    prompt = "Debug this failure\n" + body
    assert len(prompt.encode()) <= 65536
    result = prepare(access, prompt)
    assert result.status == "ok" and result.request.activity == "debugging"
    assert len(result.request.subject) <= 4096
    assert len(result.request.subject.split()) <= 16
    assert all(len(term) <= 128 for term in result.request.subject.split())
    assert "unknown-topic" in result.packet
    assert (tmp_path / "AGENTS.md").read_text() in result.packet
    assert "Preserve reproduced versus proven" in result.packet
    if body.startswith("nebula0000") or " " not in body:
        assert "relevance-limited" in result.packet


def test_log_followups_preserve_configured_subject_until_explicit_change(
    tmp_path: Path,
) -> None:
    access = fixture_access(tmp_path)
    noise = "stacktrace " * 500
    initial = prepare(access, "Debug this failure\n" + noise + "queue")
    assert initial.status == "ok" and initial.request.subject == "queue"
    followup = prepare(access, "Debug this failure\n" + noise, initial.request)
    assert followup.status == "ok" and followup.request.subject == "queue"
    assert "unknown-topic" not in followup.packet
    changed = prepare(access, "Debug nebula failure\n" + noise, followup.request)
    assert changed.status == "ok" and "nebula" in changed.request.subject
    assert "queue" not in changed.request.subject and "unknown-topic" in changed.packet
