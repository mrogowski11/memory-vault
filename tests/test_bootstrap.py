"""Public bootstrap seams, legacy recovery, and real synthetic discovery evidence."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Generator
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from work_memory_runtime.bootstrap import (
    Manifest,
    create_backup,
    restore_backup,
    validate_policy_change,
    validate_tier0,
    verify_backup,
)
from work_memory_runtime.support import (
    JSONValue,
    LoopbackClient,
    decode_json,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)

REPOSITORY = Path(__file__).resolve().parents[1] / "templates"


@pytest.fixture
def private_root() -> Generator[Path, None, None]:
    """Yield owned private synthetic root; cleanup may raise OSError."""
    with TemporaryDirectory(prefix="bootstrap-test-", dir="/tmp/opencode") as root:
        yield Path(root)


def save_manifest(directory: Path, manifest: object) -> None:
    """Save synthetic manifest with matching digest; return None or raise OSError."""
    text = json.dumps(manifest).encode()
    (directory / "manifest.json").write_bytes(text)
    (directory / "SHA256").write_text(hashlib.sha256(text).hexdigest())


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", {"lines": 0, "bytes": 0}),
        ("rule\n" * 60, {"lines": 60, "bytes": 300}),
        ("é" * 4096, {"lines": 1, "bytes": 8192}),
    ],
)
def test_tier0_accepts_exact_bounds(text: str, expected: dict[str, int]) -> None:
    """Check text against expected size; assertions raise on incorrect delivery."""
    assert validate_tier0(text) == expected


@pytest.mark.parametrize(
    ("text", "error"), [("rule\n" * 61, "60 lines"), ("é" * 4097, "8192 bytes")]
)
def test_tier0_rejects_overflow(text: str, error: str) -> None:
    """Reject text with error, without truncation; return None or AssertionError."""
    with pytest.raises(ValueError, match=error):
        validate_tier0(text)


@pytest.mark.parametrize(
    ("actor", "approved", "error"),
    [
        ("memory-worker", True, "human-owned"),
        ("bootstrap", True, "human-owned"),
        ("human", False, "approval"),
    ],
)
def test_policy_proposal_requires_human(actor: str, approved: bool, error: str) -> None:
    """Reject actor/approved proposal with error; return None or AssertionError."""
    with pytest.raises(ValueError, match=error):
        validate_policy_change("rule", actor=actor, approved=approved)
    assert validate_policy_change("rule", actor="human", approved=True) == {
        "lines": 1,
        "bytes": 4,
    }


def test_repository_tier0_is_human_owned_within_limits() -> None:
    """Read local policy size only; return None or raise OSError/AssertionError."""
    text = (REPOSITORY / "AGENTS.md").read_text()
    assert "\nowner: human\n" in text.split("\n---\n", 1)[0]
    size = validate_tier0(text)
    assert size["lines"] <= 60 and size["bytes"] <= 8192


@pytest.fixture
def snapshot(private_root: Path) -> tuple[Path, Path, Manifest]:
    """Create synthetic source/backup/receipt; raises OSError/ValueError on failure."""
    source = private_root / "source"
    source.mkdir()
    (source / "rule.md").write_text("protected")
    backup = private_root / "backup"
    return source, backup, create_backup(sources=[source], directory=backup)


def test_private_backup_preserves_links_targets_modes_and_lockfiles(
    private_root: Path,
) -> None:
    """Verify synthetic private_root snapshot; return None or assertion/I/O error."""
    source = private_root / "source"
    source.mkdir(mode=0o755)
    for name in ("node_modules", ".venv", "__pycache__"):
        (source / name).mkdir()
        (source / name / "excluded").write_text("reinstallable dependency")
    for name in ("package.json", "package-lock.json", "pyproject.toml", "uv.lock"):
        (source / name).write_text("saved manifest or lock")
        (source / name).chmod(0o644)
    linked = private_root / "linked.md"
    linked.write_text("human original")
    (source / "rules.md").symlink_to("../linked.md")
    backup = private_root / "private"
    manifest = create_backup(sources=[source], directory=backup)
    assert manifest["version"] == 1
    assert len(manifest["roots"]) == 2
    assert {Path(name).name for name in manifest["excluded"]} == {
        "node_modules",
        ".venv",
        "__pycache__",
    }
    assert stat.S_IMODE(backup.stat().st_mode) == 0o700
    assert all(
        stat.S_IMODE(p.stat().st_mode) == 0o600
        for p in backup.rglob("*")
        if p.is_file()
    )
    assert verify_backup(backup) == manifest
    assert any(e["mode"] == 0o644 for e in manifest["entries"] if e["type"] == "file")
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    assert restore_backup(backup, stage)["roots"] == 2
    assert os.readlink(stage / "0" / "rules.md") == "../linked.md"
    assert (stage / "1").read_text() == "human original"
    assert linked.read_text() == "human original"
    for name in ("package.json", "package-lock.json", "pyproject.toml", "uv.lock"):
        assert (stage / "0" / name).read_text() == "saved manifest or lock"
        assert stat.S_IMODE((stage / "0" / name).stat().st_mode) == 0o600
    with pytest.raises(ValueError, match="empty"):
        restore_backup(backup, stage)
    (backup / "manifest.json").chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        verify_backup(backup)
    (backup / "manifest.json").chmod(0o600)
    file = next(e for e in manifest["entries"] if e["type"] == "file")
    (backup / "objects" / file["object"]).write_text("corrupted")
    with pytest.raises(ValueError, match="integrity"):
        verify_backup(backup)


def test_backup_preflights_overlap_dangling_and_cycles(private_root: Path) -> None:
    """Check safety before creating backups under private_root; raises on failure."""
    source = private_root / "source"
    source.mkdir()
    (source / "cycle").symlink_to(".")
    backup = private_root / "backup"
    # A late overlapping root must be rejected before scanning the first source.
    with pytest.raises(ValueError, match="outside"):
        create_backup(sources=[source, Path("/")], directory=backup)
    assert not backup.exists()
    with pytest.raises(ValueError, match="outside"):
        create_backup(sources=[source], directory=source / "backup")
    manifest = create_backup(sources=[source], directory=backup)
    assert len(manifest["roots"]) == 1
    assert len(manifest["entries"]) == 2
    (source / "dangling").symlink_to("absent")
    with pytest.raises(FileNotFoundError, match="absent"):
        create_backup(sources=[source], directory=private_root / "dangling-backup")
    assert not (private_root / "dangling-backup").exists()


def test_unresolvable_link_cycle_rejected_before_backup(private_root: Path) -> None:
    """Deny pure link cycle in private_root; return None or assertion/I/O error."""
    source = private_root / "self-link"
    source.symlink_to("self-link")
    backup = private_root / "backup"
    with pytest.raises(ValueError, match="symlink"):
        create_backup(sources=[source], directory=backup)
    assert not backup.exists()


def test_recovery_after_originals_disappear_denies_symlink_stage(
    snapshot: tuple[Path, Path, Manifest],
    private_root: Path,
) -> None:
    """Restore synthetic snapshot after removal; return None or assertion/I/O error."""
    source, backup, _ = snapshot
    (source / "rule.md").unlink()
    source.rmdir()
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    alias = private_root / "alias"
    alias.symlink_to(stage)
    with pytest.raises(ValueError, match="private directory"):
        restore_backup(backup, alias)
    restore_backup(backup, stage)
    assert (stage / "0" / "rule.md").read_text() == "protected"
    assert not source.exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("relative", "../escaped.md"),
        ("relative", "/escaped.md"),
        ("relative", "./rule.md"),
        ("relative", "node_modules/rule.md"),
        ("relative", "rule\x00.md"),
        ("relative", "nested//rule.md"),
        ("root", True),
        ("root", -1),
        ("root", 3),
        ("mode", True),
        ("mode", 512),
        ("object", "../1"),
        ("object", 1),
        ("sha256", "not-a-digest"),
        ("type", "device"),
    ],
)
def test_malformed_manifest_never_touches_stage(
    snapshot: tuple[Path, Path, Manifest],
    private_root: Path,
    field: str,
    value: JSONValue,
) -> None:
    """Mutate snapshot field/value; expect denial before stage writes or raise."""
    source, backup, baseline = snapshot
    manifest = decode_json(json.dumps(baseline))
    assert isinstance(manifest, dict)
    entries = manifest["entries"]
    assert isinstance(entries, list) and isinstance(entries[1], dict)
    entries[1][field] = value
    save_manifest(backup, manifest)
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="Unsafe"):
        restore_backup(backup, stage)
    assert list(stage.iterdir()) == []
    assert (source / "rule.md").read_text() == "protected"


def test_symlink_manifest_ancestor_denied_before_staging(
    snapshot: tuple[Path, Path, Manifest],
    private_root: Path,
) -> None:
    """Deny self-consistent snapshot link ancestor; return None or raise on failure."""
    source, backup, baseline = snapshot
    manifest = decode_json(json.dumps(baseline))
    assert isinstance(manifest, dict)
    entries = manifest["entries"]
    assert isinstance(entries, list)
    entries[0] = {
        "root": 0,
        "relative": "",
        "mode": 0o777,
        "type": "symlink",
        "target": str(source),
    }
    save_manifest(backup, manifest)
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="ancestor"):
        restore_backup(backup, stage)
    assert list(stage.iterdir()) == []
    assert (source / "rule.md").read_text() == "protected"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", True),
        ("version", 2),
        ("roots", []),
        ("roots", ["relative"]),
        ("roots", ["/escaped/../original"]),
        ("roots", [False]),
        ("entries", {}),
        ("excluded", None),
    ],
)
def test_manifest_top_level_shape_is_not_path_authority(
    snapshot: tuple[Path, Path, Manifest],
    private_root: Path,
    field: str,
    value: JSONValue,
) -> None:
    """Deny changed snapshot field/value before stage writes; raise on failure."""
    _, backup, baseline = snapshot
    manifest = decode_json(json.dumps(baseline))
    assert isinstance(manifest, dict)
    manifest[field] = value
    save_manifest(backup, manifest)
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="Unsupported|Unsafe"):
        restore_backup(backup, stage)
    assert list(stage.iterdir()) == []


@pytest.mark.parametrize(
    "damage",
    [
        "manifest",
        "extra-object",
        "object-link",
        "duplicate",
        "missing-root",
        "missing-mode",
    ],
)
def test_backup_receipt_corruption_is_denied(
    snapshot: tuple[Path, Path, Manifest],
    damage: str,
) -> None:
    """Deny synthetic snapshot damage; return None or assertion/I/O error."""
    source, backup, baseline = snapshot
    file = next(e for e in baseline["entries"] if e["type"] == "file")
    if damage == "manifest":
        (backup / "manifest.json").write_text("{}")
    elif damage == "extra-object":
        (backup / "objects" / "unexpected").write_text("untracked")
    elif damage == "object-link":
        saved = backup / "objects" / file["object"]
        saved.unlink()
        saved.symlink_to(source / "rule.md")
    else:
        manifest = decode_json(json.dumps(baseline))
        assert isinstance(manifest, dict)
        entries = manifest["entries"]
        assert isinstance(entries, list)
        if damage == "duplicate":
            entries.append(entries[1])
        elif damage == "missing-root":
            entries.clear()
        else:
            assert isinstance(entries[1], dict)
            del entries[1]["mode"]
        save_manifest(backup, manifest)
    with pytest.raises(
        ValueError, match="integrity|Untracked|private|Duplicate|Missing|Unsafe"
    ):
        verify_backup(backup)
    assert (source / "rule.md").read_text() == "protected"


def test_restore_rejects_original_and_backup_overlap_and_symlink_ancestors(
    snapshot: tuple[Path, Path, Manifest],
    private_root: Path,
) -> None:
    """Deny unsafe stages for snapshot/private_root; return None or raise on failure."""
    source, backup, _ = snapshot
    nested = source / "stage"
    nested.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="outside"):
        restore_backup(backup, nested)
    inside_backup = backup / "stage"
    inside_backup.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="outside"):
        restore_backup(backup, inside_backup)
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    alias = private_root / "alias"
    alias.symlink_to(private_root)
    with pytest.raises(ValueError, match="ancestor"):
        restore_backup(backup, alias / "stage")
    with pytest.raises(ValueError, match="ancestor"):
        verify_backup(alias / "backup")
    (source / "rule.md").unlink()
    nested.rmdir()
    source.rmdir()
    # Recreating a vanished original as a stage still must not authorize restore.
    source.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="outside"):
        restore_backup(backup, source)
    assert list(source.iterdir()) == []
    assert list(stage.iterdir()) == []


def test_saved_javascript_v1_manifest_remains_usable(private_root: Path) -> None:
    """Verify/restore independent JS-schema fixture in private_root or raise."""
    backup = private_root / "old-js-backup"
    backup.mkdir(mode=0o700)
    (backup / "objects").mkdir(mode=0o700)
    # Literal shape and indices from the old writer, not generated by Python.
    digest = hashlib.sha256(b"saved original").hexdigest()
    manifest = {
        "version": 1,
        "roots": [str(private_root / "gone"), str(private_root / "linked.md")],
        "entries": [
            {"root": 0, "relative": "", "mode": 493, "type": "directory"},
            {
                "root": 0,
                "relative": "lock",
                "mode": 420,
                "type": "file",
                "sha256": digest,
                "object": "1",
            },
            {
                "root": 0,
                "relative": "rules",
                "mode": 511,
                "type": "symlink",
                "target": "../linked.md",
            },
            {
                "root": 1,
                "relative": "",
                "mode": 420,
                "type": "file",
                "sha256": digest,
                "object": "3",
            },
        ],
        "excluded": [str(private_root / "gone" / "node_modules")],
    }
    for name in ("1", "3"):
        (backup / "objects" / name).write_bytes(b"saved original")
    (backup / "RESTORE.txt").write_text(
        "Verify with verifyBackup(directory). "
        "Restore with restoreBackup(directory, NEW_EMPTY_PRIVATE_STAGE).\n"
    )
    save_manifest(backup, manifest)
    for path in backup.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    assert verify_backup(backup) == manifest
    stage = private_root / "stage"
    stage.mkdir(mode=0o700)
    assert restore_backup(backup, stage) == {"roots": 2, "entries": 4}
    assert (stage / "0" / "lock").read_text() == "saved original"
    assert os.readlink(stage / "0" / "rules") == "../linked.md"
    assert (stage / "1").read_text() == "saved original"
    assert not (private_root / "gone").exists()


def test_installed_runtime_deduplicates_tier0_preserves_jsonc_commands_skills() -> None:
    """Observe real synthetic model payloads; return None or assertion/runtime error."""
    config_text = (REPOSITORY / "opencode.json").read_text()
    config = decode_json(config_text)
    assert isinstance(config, dict)
    assert sorted(config) == ["$schema", "instructions"]
    assert config["instructions"] == ["AGENTS.md"]
    binary = os.environ.get("BOOTSTRAP_OPENCODE_BINARY", "opencode")
    if "/" in binary:
        binary = str(Path(binary).resolve(strict=True))
    with isolated_environment(project_discovery=True, claude_discovery=True) as state:
        project = state.root / "project"
        project.mkdir(mode=0o700)
        global_dir = Path(state.env["XDG_CONFIG_HOME"]) / "opencode"
        marker = "SYNTHETIC_HUMAN_OWNED_TIER_ZERO"
        global_marker = "SYNTHETIC_UNRELATED_GLOBAL_INSTRUCTION"
        detailed = "SYNTHETIC_DETAIL_NOT_ALWAYS_LOADED"
        (project / "AGENTS.md").write_text(
            f"# Human-owned rules\n{marker}\n"
            "Read Vault-Conventions.md before editing notes.\n"
        )
        (project / "CLAUDE.md").write_text("SYNTHETIC_COMPATIBILITY_NOT_AUTOLOADED")
        (project / "Vault-Conventions.md").write_text(detailed)
        (project / "opencode.json").write_text(config_text)
        (global_dir / "AGENTS.md").write_text(global_marker)
        skill_dir = project / ".claude" / "skills" / "fixture"
        skill_dir.mkdir(parents=True, mode=0o700)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: Fixture\ndescription: Synthetic compatibility discovery\n"
            "---\nSYNTHETIC_SKILL_BODY_NOT_ALWAYS_LOADED\n"
        )
        verify_debug_paths(state, binary=binary)
        with synthetic_provider() as provider:
            baseline: JSONValue = {
                "update": "disable",
                "shell": "/bin/sh",
                "model": "fixture/fixture",
                "commands": {
                    "unrelated": {
                        "description": "Synthetic existing command",
                        "template": "SYNTHETIC_EXISTING_COMMAND",
                    }
                },
                "providers": {
                    "fixture": {
                        "package": "@opencode/ai/providers/openai-compatible",
                        "settings": {
                            "baseURL": provider.url + "/v1",
                            "apiKey": "synthetic",
                            "encoding": "none",
                        },
                        "models": {
                            "fixture": {
                                "name": "Fixture",
                                "limit": {"context": 32000, "output": 1024},
                            }
                        },
                    }
                },
                "policies": [
                    {"action": "tool.use", "resource": "*", "effect": "deny"},
                    {"action": "mcp.use", "resource": "*", "effect": "deny"},
                    {"action": "plugin.use", "resource": "*", "effect": "deny"},
                    {"action": "provider.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "provider.use",
                        "resource": "fixture",
                        "effect": "allow",
                    },
                ],
            }
            jsonc = "// Preserve this unrelated configuration comment.\n" + json.dumps(
                baseline, indent=2
            )
            global_config = global_dir / "opencode.jsonc"
            global_config.write_text(jsonc)
            global_config.chmod(0o600)
            with owned_process(
                [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"],
                state,
                cwd=project,
            ) as child:
                client = LoopbackClient(child.wait_url(), state.password)
                info = client.request("/api/info", location=project)
                assert info.status == 200 and isinstance(info.data, dict)
                print(f"Installed isolated runtime: {info.data.get('version')}")
                response = client.request(
                    "/api/session",
                    {
                        "title": "Synthetic bootstrap",
                        "location": {"directory": str(project)},
                        "model": {"providerID": "fixture", "id": "fixture"},
                    },
                    location=project,
                )
                assert response.status == 200 and isinstance(response.data, dict)
                data = response.data["data"]
                assert isinstance(data, dict) and isinstance(data["id"], str)
                session = data["id"]
                for text in ("Synthetic first turn", "Synthetic second turn"):
                    before = len(provider.receipts)
                    prompt = client.request(
                        f"/api/session/{session}/prompt",
                        {"text": text},
                        location=project,
                    )
                    assert prompt.status == 200
                    wait = client.request(
                        f"/api/experimental/session/{session}/wait",
                        {},
                        location=project,
                    )
                    assert 200 <= wait.status < 300
                    matching = [
                        r
                        for r in provider.receipts[before:]
                        if text in json.dumps(r.body.get("messages"))
                    ]
                    assert matching, "Actual model request was observed"
                    for request in matching:
                        loaded = json.dumps(request.body.get("messages"))
                        assert loaded.count(marker) == 1
                        assert loaded.count(global_marker) == 1
                        assert detailed not in loaded
                        assert "SYNTHETIC_COMPATIBILITY_NOT_AUTOLOADED" not in loaded
                        assert "SYNTHETIC_SKILL_BODY_NOT_ALWAYS_LOADED" not in loaded
                        assert "Synthetic compatibility discovery" in loaded
                commands = client.request("/api/command", location=project)
                assert commands.status == 200 and isinstance(commands.data, dict)
                command_data = commands.data["data"]
                assert isinstance(command_data, list)
                assert any(
                    isinstance(c, dict) and "unrelated" in (c.get("id"), c.get("name"))
                    for c in command_data
                )
                assert global_config.read_text() == jsonc
                assert (project / "opencode.json").read_text() == config_text
