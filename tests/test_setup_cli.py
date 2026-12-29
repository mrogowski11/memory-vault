"""Tests for the memory-vault setup, project management, upgrade, and doctor CLI."""

from __future__ import annotations

import json
import stat
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from work_memory_runtime.bootstrap import validate_tier0
from work_memory_runtime.deployment_config import private_bytes
from work_memory_runtime.project_registry import load_project_registry
from work_memory_runtime.setup_cli import (
    add_project,
    configure_installation,
    init_vault,
    install_release,
    main,
    run_doctor,
    upgrade_installation,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def built_release(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Build one real offline release wheel+venv once per module for fast reuse."""
    releases = tmp_path_factory.mktemp("releases")
    releases.chmod(0o700)
    return install_release(
        source=REPO_ROOT,
        releases_dir=releases,
        name="normal-fixture",
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}",
        offline=True,
    )


def test_init_vault_scaffolds_valid_tier0_and_preserves_existing_notes(
    tmp_path: Path,
) -> None:
    """init_vault creates expected structure and never overwrites human notes."""
    vault = tmp_path / "vault"
    created = init_vault(vault, source=REPO_ROOT, project="alpha", articles=True)
    assert "AGENTS.md" in created
    assert "opencode.json" in created
    assert "dev/projects/alpha-state.md" in created
    assert "wiki/concepts/alpha-findings.md" in created
    assert "wiki/concepts/alpha" in created
    tier0 = (vault / "AGENTS.md").read_text(encoding="utf-8")
    size = validate_tier0(tier0)
    assert size["lines"] <= 60 and size["bytes"] <= 8192

    # Human edits must remain untouched on a second run.
    custom = "# Human note\n\nKeep this prose.\n"
    (vault / "dev/projects/alpha-state.md").write_text(custom, encoding="utf-8")
    second = init_vault(vault, source=REPO_ROOT, project="alpha", articles=True)
    assert second == []
    assert (vault / "dev/projects/alpha-state.md").read_text(encoding="utf-8") == custom


def test_install_release_sets_private_modes_and_hashes(
    built_release: dict[str, str],
) -> None:
    """install_release builds a frozen wheel and copies mode-600 JS assets."""
    release = Path(built_release["release"])
    assert stat.S_IMODE(release.stat().st_mode) == 0o700
    assert Path(built_release["python"]).is_file()
    tui = Path(built_release["tui"])
    renderer = Path(built_release["renderer"])
    assert stat.S_IMODE(tui.stat().st_mode) == 0o600
    assert stat.S_IMODE(renderer.stat().st_mode) == 0o600
    assert sha256(tui.read_bytes()).hexdigest() == built_release["tui_revision"]
    assert (
        sha256(renderer.read_bytes()).hexdigest() == built_release["renderer_revision"]
    )


def test_configure_add_project_doctor_and_opencode_json_preservation(
    tmp_path: Path, built_release: dict[str, str]
) -> None:
    """configure writes valid approvals, preserves opencode.json, and passes doctor."""
    vault = tmp_path / "vault"
    work_a = tmp_path / "repo-a"
    work_b = tmp_path / "repo-b"
    personal = tmp_path / "personal"
    for folder in (work_a, work_b, personal):
        folder.mkdir(mode=0o700)
    init_vault(vault, source=REPO_ROOT)

    cfg = tmp_path / "config/opencode-work-memory"
    state = tmp_path / "state/opencode-work-memory"
    oc_cfg = tmp_path / "config/opencode/opencode.json"
    oc_cfg.parent.mkdir(parents=True, mode=0o700)
    original_oc = {
        "$schema": "https://opencode.ai/config.json",
        "model": "chosen/example",
        "mcp": {"servers": {"demo": {"type": "local", "command": ["echo"]}}},
        "plugins": ["/home/example/unrelated-plugin"],
    }
    oc_cfg.write_text(json.dumps(original_oc, indent=2) + "\n", encoding="utf-8")
    oc_cfg.chmod(0o600)

    summary = configure_installation(
        vault=vault,
        project="alpha",
        roots=[work_a],
        config_dir=cfg,
        state_dir=state,
        release_dir=Path(built_release["release"]),
        service_file=tmp_path / "state/opencode/service.json",
        actor_id="fixture-user",
        enable_capture=True,
        auto_resume=True,
        timezone="America/New_York",
        articles=True,
        personal_roots=[personal],
        opencode_config=oc_cfg,
        update_opencode_config=True,
        enable_service=False,
        source=REPO_ROOT,
    )
    assert Path(summary["capture"]).is_file()
    assert stat.S_IMODE((cfg / "normal-recall.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((cfg / "normal-capture.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((cfg / "capture-service.env").stat().st_mode) == 0o600

    # Unrelated OpenCode settings and plugins must be preserved intact.
    updated_oc = json.loads(oc_cfg.read_text(encoding="utf-8"))
    assert updated_oc["model"] == original_oc["model"]
    assert updated_oc["mcp"] == original_oc["mcp"]
    assert updated_oc["plugins"] == [
        "/home/example/unrelated-plugin",
        built_release["plugin"],
    ]
    assert stat.S_IMODE(oc_cfg.stat().st_mode) == 0o600

    capture_doc = json.loads(private_bytes(cfg / "normal-capture.json").decode())
    assert capture_doc["timezone"] == "America/New_York"
    assert capture_doc["auto_resume"] is True

    healthy, report = run_doctor(
        config_dir=cfg, opencode_config=oc_cfg, check_live_service=False
    )
    assert healthy, "\n".join(report)

    # Adding a second checkout root re-pins registry_revision and stays healthy.
    added = add_project(
        config_dir=cfg,
        state_dir=state,
        project="alpha",
        roots=[work_b],
        enable_capture=False,
        articles=False,
    )
    profiles = load_project_registry(cfg / "registry.json", vault)
    assert len(profiles) == 1 and set(profiles[0].roots) == {work_a, work_b}
    capture_after = json.loads(private_bytes(cfg / "normal-capture.json").decode())
    assert (
        capture_after["registry_capture"]["registry_revision"]
        == added["registry_revision"]
    )
    healthy_after, report_after = run_doctor(
        config_dir=cfg, opencode_config=oc_cfg, check_live_service=False
    )
    assert healthy_after, "\n".join(report_after)

    # Doctor detects broken file permissions and stale hashes.
    (cfg / "normal-recall.json").chmod(0o644)
    bad_health, bad_report = run_doctor(
        config_dir=cfg, opencode_config=oc_cfg, check_live_service=False
    )
    assert not bad_health
    assert any("[FAIL]" in line for line in bad_report)


def test_configure_leaves_jsonc_opencode_config_untouched(
    tmp_path: Path, built_release: dict[str, str]
) -> None:
    """When opencode.json has JSONC comments, configure prints instructions safely."""
    vault = tmp_path / "vault"
    work = tmp_path / "repo"
    work.mkdir(mode=0o700)
    init_vault(vault, source=REPO_ROOT)
    oc_cfg = tmp_path / "config/opencode/opencode.json"
    oc_cfg.parent.mkdir(parents=True, mode=0o700)
    jsonc = '// keep comment\n{\n  "plugins": [],\n}\n'
    oc_cfg.write_text(jsonc, encoding="utf-8")

    summary = configure_installation(
        vault=vault,
        project="alpha",
        roots=[work],
        config_dir=tmp_path / "config/opencode-work-memory",
        state_dir=tmp_path / "state/opencode-work-memory",
        release_dir=Path(built_release["release"]),
        service_file=tmp_path / "state/opencode/service.json",
        opencode_config=oc_cfg,
        update_opencode_config=True,
        source=REPO_ROOT,
    )
    assert oc_cfg.read_text(encoding="utf-8") == jsonc
    assert "manually" in summary["opencode_config"]


def test_upgrade_backs_up_and_switches_release_atomically(
    tmp_path: Path, built_release: dict[str, str]
) -> None:
    """upgrade installs a new release, creates a verified backup, and updates pins."""
    vault = tmp_path / "vault"
    work = tmp_path / "repo"
    work.mkdir(mode=0o700)
    init_vault(vault, source=REPO_ROOT)
    cfg = tmp_path / "config/opencode-work-memory"
    state = tmp_path / "state/opencode-work-memory"
    releases_dir = tmp_path / "share/opencode-work-memory/releases"
    oc_cfg = tmp_path / "config/opencode/opencode.json"
    oc_cfg.parent.mkdir(parents=True, mode=0o700)
    oc_cfg.write_text('{"plugins": []}\n', encoding="utf-8")
    oc_cfg.chmod(0o600)

    configure_installation(
        vault=vault,
        project="alpha",
        roots=[work],
        config_dir=cfg,
        state_dir=state,
        release_dir=Path(built_release["release"]),
        service_file=tmp_path / "state/opencode/service.json",
        actor_id="fixture-user",
        enable_capture=True,
        auto_resume=True,
        opencode_config=oc_cfg,
        update_opencode_config=True,
        source=REPO_ROOT,
    )

    upgraded = upgrade_installation(
        config_dir=cfg,
        state_dir=state,
        releases_dir=releases_dir,
        opencode_config=oc_cfg,
        source=REPO_ROOT,
        name="normal-v2",
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}",
        offline=True,
        manage_service=False,
    )
    assert Path(upgraded["backup"]).is_dir()
    assert Path(upgraded["release"]).name == "normal-v2"
    oc_data = json.loads(oc_cfg.read_text(encoding="utf-8"))
    assert upgraded["plugin"] in oc_data["plugins"]
    healthy, report = run_doctor(
        config_dir=cfg, opencode_config=oc_cfg, check_live_service=False
    )
    assert healthy, "\n".join(report)


def test_cli_entrypoint_init_vault_and_doctor(tmp_path: Path) -> None:
    """CLI main() supports init-vault and doctor exit codes."""
    vault = tmp_path / "cli-vault"
    assert main(["init-vault", str(vault), "--project", "beta"]) == 0
    assert (vault / "AGENTS.md").is_file()
    assert main(["doctor", "--config-dir", str(tmp_path / "missing"), "--no-live"]) == 1
