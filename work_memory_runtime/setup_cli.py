"""Operator setup, project management, upgrade, and diagnostics CLI."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .bootstrap import create_backup, restore_backup, validate_tier0, verify_backup
from .deployment_config import private_bytes
from .project_registry import load_project_registry
from .support import JSONValue

_PROJECT_KEY = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_ACTOR_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_RELEASE_FILES: tuple[tuple[str, str], ...] = (
    ("normal-recall/index.js", "normal-recall/index.js"),
    ("normal-recall/tui.js", "normal-recall/tui.js"),
    ("normal-recall/package.json", "normal-recall/package.json"),
    ("background/capture-plugin.mjs", "background/capture-plugin.mjs"),
    ("background/capture-client/tui.tsx", "background/capture-client/tui.tsx"),
)


def _repo_root() -> Path:
    """Return the memory-vault source checkout containing this module."""
    return Path(__file__).resolve().parents[1]


def _default_timezone() -> str:
    """Detect the host's IANA timezone, falling back cleanly to UTC."""
    candidates: list[str] = []
    tz_env = os.environ.get("TZ", "").strip().lstrip(":")
    if tz_env:
        candidates.append(tz_env)
    localtime = Path("/etc/localtime")
    if localtime.is_symlink():
        target = str(localtime.resolve())
        marker = "/zoneinfo/"
        if marker in target:
            candidates.append(target.split(marker, 1)[1])
    tz_file = Path("/etc/timezone")
    if tz_file.is_file():
        candidates.append(tz_file.read_text().strip())
    for name in candidates:
        if not name:
            continue
        try:
            ZoneInfo(name)
            return name
        except ZoneInfoNotFoundError:
            continue
    return "UTC"


def _ensure_private_dir(path: Path) -> Path:
    """Create path as an owner-only mode-700 directory and return its canonical path."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    resolved = path.resolve(strict=True)
    info = resolved.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError(f"Private mode-700 directory required: {resolved}")
    return resolved


def _atomic_write(path: Path, content: bytes, *, mode: int = 0o600) -> None:
    """Atomically write content to path with exact mode and fsynced parent directory."""
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        temp.unlink(missing_ok=True)


def _atomic_json(path: Path, data: object, *, mode: int = 0o600) -> bytes:
    """Encode data as formatted UTF-8 JSON, write atomically, and return exact bytes."""
    raw = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    _atomic_write(path, raw, mode=mode)
    return raw


def _sha256_file(path: Path) -> str:
    """Return the hex SHA-256 digest of a regular file."""
    return sha256(path.read_bytes()).hexdigest()


def _snapshot_backup(sources: Sequence[Path], backup_parent: Path) -> Path | None:
    """Create, verify, and restore-check a private backup for existing sources."""
    existing = sorted({path.resolve(strict=True) for path in sources if path.exists()})
    if not existing:
        return None
    _ensure_private_dir(backup_parent)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    stage = Path(tempfile.mkdtemp(prefix=f"backup-{stamp}-", dir=backup_parent))
    stage.chmod(0o700)
    backup_dir = stage / "backup"
    manifest = create_backup(sources=existing, directory=backup_dir)
    if verify_backup(backup_dir) != manifest:
        raise ValueError("Backup verification mismatch")
    restore_dir = stage / "restore-check"
    restore_dir.mkdir(mode=0o700)
    restore_backup(backup_dir, restore_dir)
    return backup_dir


def _validate_project_key(key: str) -> str:
    """Validate project key syntax matching load_project_registry."""
    if not _PROJECT_KEY.fullmatch(key):
        raise ValueError(
            f"Project key must match [a-z0-9][a-z0-9_.-]{{0,63}} (got {key!r})"
        )
    return key


def _validate_actor_id(actor: str) -> str:
    """Validate operator actor_id syntax matching normal_native."""
    if not _ACTOR_ID.fullmatch(actor):
        raise ValueError(
            f"Actor ID must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}} (got {actor!r})"
        )
    return actor


def _project_note_paths(
    project: str, *, articles: bool = False
) -> tuple[str, str, str | None]:
    """Return default (project_state, findings, article_directory) vault paths."""
    state_note = f"dev/projects/{project}-state.md"
    findings_note = f"wiki/concepts/{project}-findings.md"
    article_dir = f"wiki/concepts/{project}" if articles else None
    return state_note, findings_note, article_dir


def _scaffold_project_notes(
    vault: Path,
    project: str,
    *,
    articles: bool = False,
) -> tuple[str, str, str | None]:
    """Create starter project notes if absent without touching existing files."""
    state_note, findings_note, article_dir = _project_note_paths(
        project, articles=articles
    )
    today = datetime.now(UTC).date().isoformat()
    templates = {
        state_note: (
            f"---\ntitle: {project} state\ntype: project\n"
            f'tags: [work-memory, {project}]\nsources: ["[[AGENTS]]"]\n'
            f"created: {today}\nupdated: {today}\n---\n"
            f"# {project} state\n\n## Goals\n\n## Current blockers\n\n"
            "## Next steps\n"
        ),
        findings_note: (
            f"---\ntitle: {project} findings\ntype: concept\n"
            f'tags: [work-memory, {project}]\nsources: ["[[AGENTS]]"]\n'
            f"created: {today}\nupdated: {today}\n---\n"
            f"# {project} findings\n\nRecorded technical observations for {project}.\n"
        ),
    }
    for rel, body in templates.items():
        target = vault / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text(body, encoding="utf-8")
    if article_dir is not None:
        (vault / article_dir).mkdir(parents=True, exist_ok=True)
    return state_note, findings_note, article_dir


def init_vault(
    vault: Path,
    *,
    source: Path | None = None,
    project: str | None = None,
    articles: bool = False,
) -> list[str]:
    """Initialize a Markdown vault directory from templates without overwriting notes.

    Returns a list of created vault-relative paths.
    """
    repo = (source or _repo_root()).resolve(strict=True)
    templates_dir = repo / "templates"
    if not (templates_dir / "AGENTS.md").is_file():
        raise ValueError(f"Starter templates missing under {templates_dir}")
    vault.mkdir(parents=True, exist_ok=True)
    canonical = vault.resolve(strict=True)
    created: list[str] = []
    for folder in ("raw", "dev/daily", "dev/projects", "dev/adr", "wiki/concepts"):
        target = canonical / folder
        if not target.exists():
            target.mkdir(parents=True, exist_ok=True)
            created.append(folder + "/")
    for name in ("AGENTS.md", "opencode.json"):
        dest = canonical / name
        if not dest.exists():
            content = (templates_dir / name).read_text(encoding="utf-8")
            if name == "AGENTS.md":
                validate_tier0(content)
            dest.write_text(content, encoding="utf-8")
            created.append(name)
    if project is not None:
        key = _validate_project_key(project)
        state_note, findings_note, article_dir = _project_note_paths(
            key, articles=articles
        )
        before = {
            path
            for path in (state_note, findings_note, article_dir)
            if path is not None and (canonical / path).exists()
        }
        _scaffold_project_notes(canonical, key, articles=articles)
        for path in (state_note, findings_note, article_dir):
            if path is not None and path not in before and (canonical / path).exists():
                created.append(path)
    return created


def _default_release_name(source: Path) -> str:
    """Derive a stable release folder name from git HEAD or UTC timestamp."""
    result = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0 and re.fullmatch(
        r"[0-9a-f]{7,12}", result.stdout.strip()
    ):
        return f"normal-{result.stdout.strip()}"
    return "normal-" + datetime.now(UTC).strftime("%Y%m%d%H%M%S")


def install_release(
    *,
    source: Path | None = None,
    releases_dir: Path | None = None,
    name: str | None = None,
    python_version: str = "3.12",
    offline: bool = False,
) -> dict[str, str]:
    """Build and install a frozen private release outside checkouts and vault.

    Returns paths and SHA-256 digests for the installed release.
    """
    repo = (source or _repo_root()).resolve(strict=True)
    if not (repo / "pyproject.toml").is_file():
        raise ValueError(f"Expected memory-vault repository root at {repo}")
    parent = _ensure_private_dir(
        releases_dir or (Path.home() / ".local/share/opencode-work-memory/releases")
    )
    release_name = name or _default_release_name(repo)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", release_name):
        raise ValueError(f"Invalid release name: {release_name!r}")
    release = parent / release_name
    if release.exists():
        suffix = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
        release = parent / f"{release_name}-{suffix}"
    release.mkdir(mode=0o700)
    release.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix="mv-wheel-") as wheel_tmp:
        wheel_dir = Path(wheel_tmp)
        build_cmd = ["uv", "build", "--wheel", str(repo), "--out-dir", str(wheel_dir)]
        if offline:
            build_cmd.insert(2, "--offline")
        subprocess.run(build_cmd, check=True)
        wheels = sorted(wheel_dir.glob("work_memory_runtime-*.whl"))
        if len(wheels) != 1:
            raise RuntimeError("Expected one built work_memory_runtime wheel")
        venv = release / "venv"
        subprocess.run(
            ["uv", "venv", "--python", python_version, str(venv)], check=True
        )
        interpreter = venv / "bin/python"
        install_cmd = [
            "uv",
            "pip",
            "install",
            "--python",
            str(interpreter),
            str(wheels[0]),
        ]
        if offline:
            install_cmd.insert(3, "--offline")
        subprocess.run(install_cmd, check=True)
    for rel_src, rel_dst in _RELEASE_FILES:
        src_file = repo / rel_src
        if not src_file.is_file():
            raise ValueError(f"Missing release asset: {src_file}")
        dst_file = release / rel_dst
        _ensure_private_dir(dst_file.parent)
        _atomic_write(dst_file, src_file.read_bytes(), mode=0o600)
    tui_path = release / "normal-recall/tui.js"
    renderer_path = release / "background/capture-client/tui.tsx"
    canonical_release = release.resolve(strict=True)
    return {
        "release": str(canonical_release),
        "python": str(canonical_release / "venv/bin/python"),
        "plugin": str((canonical_release / "normal-recall").resolve(strict=True)),
        "tui": str(tui_path.resolve(strict=True)),
        "tui_revision": _sha256_file(tui_path),
        "renderer": str(renderer_path.resolve(strict=True)),
        "renderer_revision": _sha256_file(renderer_path),
    }


def _update_opencode_plugins(
    opencode_config: Path,
    plugin_dir: Path,
    *,
    backup_parent: Path,
) -> tuple[bool, str]:
    """Safely update plain JSON opencode.json plugins; never overwrite JSONC."""
    plugin_str = str(plugin_dir.resolve(strict=True))
    if not opencode_config.exists():
        opencode_config.parent.mkdir(parents=True, exist_ok=True)
        _atomic_json(
            opencode_config,
            {
                "$schema": "https://opencode.ai/config.json",
                "plugins": [plugin_str],
            },
            mode=0o600,
        )
        return True, f"Created {opencode_config} with plugin {plugin_str}"
    raw = opencode_config.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return (
            False,
            f"{opencode_config} uses JSONC or non-standard JSON; "
            f'add "{plugin_str}" to its "plugins" array manually.',
        )
    if not isinstance(data, dict):
        return False, f"Unexpected root JSON type in {opencode_config}; edit manually."
    plugins = data.get("plugins")
    if plugins is None:
        updated_plugins: list[object] = [plugin_str]
    elif isinstance(plugins, list):
        updated_plugins = []
        replaced = False
        for item in plugins:
            if (
                isinstance(item, str)
                and item.endswith("/normal-recall")
                and "opencode-work-memory/releases/" in item
            ):
                if not replaced:
                    updated_plugins.append(plugin_str)
                    replaced = True
                continue
            if item == plugin_str:
                replaced = True
            updated_plugins.append(item)
        if not replaced:
            updated_plugins.append(plugin_str)
    else:
        return (
            False,
            f'Unexpected "plugins" field in {opencode_config}; '
            f'add "{plugin_str}" manually.',
        )
    if plugins == updated_plugins:
        return True, f"{opencode_config} already registers {plugin_str}"
    _snapshot_backup([opencode_config], backup_parent)
    mode = stat.S_IMODE(opencode_config.lstat().st_mode)
    data["plugins"] = updated_plugins
    _atomic_json(opencode_config, data, mode=mode)
    return True, f"Updated {opencode_config} plugins entry to {plugin_str}"


def _verify_installed_approvals(
    interpreter: Path,
    recall_path: Path,
    first_root: Path,
    capture_path: Path | None,
) -> None:
    """Validate written configs using the installed interpreter in isolated mode."""
    payload = json.dumps(
        {
            "location": str(first_root),
            "explicit": None,
            "prompt": None,
            "previous": None,
        }
    )
    recall_check = subprocess.run(
        [
            str(interpreter),
            "-I",
            "-B",
            "-m",
            "work_memory_runtime.normal_recall",
            str(recall_path),
        ],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    recall_result = json.loads(recall_check.stdout)
    if recall_result.get("status") not in ("ready", "override"):
        raise ValueError(f"Recall verification failed: {recall_result}")
    if capture_path is not None:
        capture_check = subprocess.run(
            [
                str(interpreter),
                "-I",
                "-B",
                "-c",
                "import sys; from pathlib import Path; "
                "from work_memory_runtime.normal_capture import load_approval; "
                "load_approval(Path(sys.argv[1]))",
                str(capture_path),
            ],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        if capture_check.returncode != 0:
            raise ValueError(
                "Capture approval verification failed: "
                + (capture_check.stderr.strip() or capture_check.stdout.strip())
            )


def _systemd_user_running() -> bool:
    """Return whether the current user has an active systemd user manager."""
    result = subprocess.run(
        ["systemctl", "--user", "is-system-running"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() in ("running", "degraded")


def _install_systemd_unit(
    *,
    source: Path,
    unit_dir: Path | None = None,
    enable_now: bool = False,
) -> str:
    """Install work-memory-capture.service and optionally enable and start it."""
    unit_src = source / "deployment/work-memory-capture.service"
    if not unit_src.is_file():
        raise ValueError(f"Missing systemd unit template: {unit_src}")
    dest_dir = unit_dir or (Path.home() / ".config/systemd/user")
    dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    unit_dst = dest_dir / "work-memory-capture.service"
    _atomic_write(unit_dst, unit_src.read_bytes(), mode=0o644)
    if not enable_now:
        return f"Installed systemd unit at {unit_dst} (not enabled)."
    if not _systemd_user_running():
        return (
            f"Installed systemd unit at {unit_dst}, but systemd --user is offline. "
            "On WSL2, set [boot] systemd=true in /etc/wsl.conf and restart WSL, "
            "or run normal_capture serve manually."
        )
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    subprocess.run(
        ["systemctl", "--user", "enable", "--now", "work-memory-capture.service"],
        check=True,
    )
    return f"Installed, enabled, and started {unit_dst}."


def _build_project_entry(
    vault: Path,
    project: str,
    roots: Sequence[Path],
    *,
    capture: bool,
    articles: bool,
) -> dict[str, JSONValue]:
    """Build one validated project entry for registry.json."""
    canonical_roots: list[JSONValue] = [
        str(root.resolve(strict=True)) for root in roots
    ]
    state_note, findings_note, article_dir = _scaffold_project_notes(
        vault, project, articles=articles
    )
    memory: dict[str, JSONValue] = {
        "routers": [
            {
                "path": state_note,
                "selector": "",
                "role": "subject",
                "key": project,
            }
        ],
        "recall_notes": [findings_note],
    }
    if capture:
        memory["project_state"] = state_note
        memory["findings"] = findings_note
        if article_dir is not None:
            memory["article_directory"] = article_dir
    return {"roots": canonical_roots, "memory": memory}


def _find_latest_release(releases_dir: Path) -> Path | None:
    """Return the newest installed normal-* release directory, if any."""
    if not releases_dir.is_dir():
        return None
    candidates = [
        item
        for item in releases_dir.iterdir()
        if item.is_dir()
        and (item / "venv/bin/python").is_file()
        and (item / "normal-recall/index.js").is_file()
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda item: item.stat().st_mtime_ns)


def _release_info(release: Path) -> dict[str, str]:
    """Read paths and SHA-256 hashes from an already installed release directory."""
    canonical = release.resolve(strict=True)
    tui_path = canonical / "normal-recall/tui.js"
    renderer_path = canonical / "background/capture-client/tui.tsx"
    interpreter = canonical / "venv/bin/python"
    if not all(path.is_file() for path in (interpreter, tui_path, renderer_path)):
        raise ValueError(f"Incomplete release installation at {canonical}")
    return {
        "release": str(canonical),
        "python": str(interpreter),
        "plugin": str((canonical / "normal-recall").resolve(strict=True)),
        "tui": str(tui_path),
        "tui_revision": _sha256_file(tui_path),
        "renderer": str(renderer_path),
        "renderer_revision": _sha256_file(renderer_path),
    }


def configure_installation(
    *,
    vault: Path,
    project: str,
    roots: Sequence[Path],
    config_dir: Path,
    state_dir: Path,
    release_dir: Path,
    service_file: Path,
    environment: str = "work",
    actor_id: str | None = None,
    enable_capture: bool = False,
    auto_resume: bool = False,
    timezone: str | None = None,
    articles: bool = False,
    personal_roots: Sequence[Path] = (),
    opencode_config: Path | None = None,
    update_opencode_config: bool = False,
    enable_service: bool = False,
    source: Path | None = None,
) -> dict[str, str]:
    """Write validated recall and optional capture approvals with private backups."""
    key = _validate_project_key(project)
    actor = _validate_actor_id(actor_id or getpass.getuser())
    if not roots:
        raise ValueError("At least one project checkout root is required")
    tz_name = timezone or _default_timezone()
    try:
        ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as error:
        raise ValueError(f"Invalid IANA timezone: {tz_name!r}") from error
    vault_path = vault.resolve(strict=True)
    cfg = _ensure_private_dir(config_dir)
    ledger = _ensure_private_dir(state_dir / "ledger")
    backups = _ensure_private_dir(state_dir / "backups")
    release = _release_info(release_dir)

    registry_path = cfg / "registry.json"
    recall_path = cfg / "normal-recall.json"
    capture_path = cfg / "normal-capture.json"
    env_path = cfg / "capture-service.env"

    _snapshot_backup(
        [registry_path, recall_path, capture_path, env_path],
        backups,
    )

    if registry_path.is_file():
        registry_doc: dict[str, object] = json.loads(
            private_bytes(registry_path, limit=65536).decode()
        )
        if registry_doc.get("vault") != str(vault_path):
            raise ValueError(
                f"Existing {registry_path} targets a different vault: "
                f"{registry_doc.get('vault')}"
            )
    else:
        registry_doc = {
            "version": 1,
            "purpose": "work-memory-project-registry",
            "vault": str(vault_path),
            "projects": {},
        }
    projects_map = registry_doc.get("projects")
    if not isinstance(projects_map, dict):
        raise ValueError(f"Malformed projects table in {registry_path}")
    projects_map[key] = _build_project_entry(
        vault_path, key, roots, capture=enable_capture, articles=articles
    )
    registry_raw = _atomic_json(registry_path, registry_doc, mode=0o600)
    load_project_registry(registry_path, vault_path, reserved=(ledger,))

    recall_doc: dict[str, JSONValue] = {
        "version": 1,
        "python": release["python"],
        "vault": str(vault_path),
        "registry": str(registry_path),
        "environment": environment,
        "standalone_root": None,
    }
    if personal_roots:
        recall_doc["personal_roots"] = [
            str(path.resolve(strict=True)) for path in personal_roots
        ]
    recall_raw = _atomic_json(recall_path, recall_doc, mode=0o600)

    written_capture: Path | None = None
    if enable_capture:
        capture_doc: dict[str, JSONValue] = {
            "version": 1,
            "recall_revision": sha256(recall_raw).hexdigest(),
            "actor_id": actor,
            "state": str(ledger),
            "service": str(service_file.resolve()),
            "auto_resume": auto_resume,
            "timezone": tz_name,
            "registry_capture": {
                "project": key,
                "registry_revision": sha256(registry_raw).hexdigest(),
            },
            "digest": {
                "tui": {
                    "path": release["tui"],
                    "revision": release["tui_revision"],
                },
                "renderer": {
                    "path": release["renderer"],
                    "revision": release["renderer_revision"],
                },
            },
        }
        _atomic_json(capture_path, capture_doc, mode=0o600)
        _atomic_write(
            env_path,
            f'WORK_MEMORY_PYTHON="{release["python"]}"\n'.encode(),
            mode=0o600,
        )
        written_capture = capture_path

    _verify_installed_approvals(
        Path(release["python"]),
        recall_path,
        roots[0].resolve(strict=True),
        written_capture,
    )

    summary = {
        "registry": str(registry_path),
        "recall": str(recall_path),
        "plugin": release["plugin"],
        "python": release["python"],
    }
    if written_capture is not None:
        summary["capture"] = str(written_capture)
        summary["service_env"] = str(env_path)
    if opencode_config is not None:
        if update_opencode_config:
            _ok, note = _update_opencode_plugins(
                opencode_config,
                Path(release["plugin"]),
                backup_parent=backups,
            )
            summary["opencode_config"] = note
        else:
            summary["opencode_config"] = (
                f'Add "{release["plugin"]}" to "plugins" in {opencode_config}'
            )
    if enable_capture and enable_service:
        summary["systemd"] = _install_systemd_unit(
            source=(source or _repo_root()).resolve(strict=True),
            enable_now=True,
        )
    return summary


def add_project(
    *,
    config_dir: Path,
    state_dir: Path,
    project: str,
    roots: Sequence[Path],
    enable_capture: bool = False,
    articles: bool = False,
) -> dict[str, str]:
    """Add a project or extra checkout roots to registry.json and re-pin capture."""
    key = _validate_project_key(project)
    if not roots:
        raise ValueError("At least one checkout root is required")
    cfg = _ensure_private_dir(config_dir)
    backups = _ensure_private_dir(state_dir / "backups")
    recall_path = cfg / "normal-recall.json"
    registry_path = cfg / "registry.json"
    capture_path = cfg / "normal-capture.json"
    recall_doc = json.loads(private_bytes(recall_path).decode())
    vault = Path(recall_doc["vault"]).resolve(strict=True)
    registry_doc = json.loads(private_bytes(registry_path, limit=65536).decode())
    _snapshot_backup([registry_path, capture_path], backups)

    canonical_new = [str(root.resolve(strict=True)) for root in roots]
    existing = registry_doc["projects"].get(key)
    if existing is None:
        registry_doc["projects"][key] = _build_project_entry(
            vault, key, roots, capture=enable_capture, articles=articles
        )
    else:
        merged_roots = list(existing["roots"])
        for root_str in canonical_new:
            if root_str not in merged_roots:
                merged_roots.append(root_str)
        existing["roots"] = merged_roots
        if enable_capture or articles:
            state_note, findings_note, article_dir = _scaffold_project_notes(
                vault, key, articles=articles
            )
            memory = existing["memory"]
            if enable_capture:
                memory.setdefault("project_state", state_note)
                memory.setdefault("findings", findings_note)
            if article_dir is not None:
                memory["article_directory"] = article_dir

    registry_raw = _atomic_json(registry_path, registry_doc, mode=0o600)
    ledger = (
        Path(json.loads(private_bytes(capture_path).decode())["state"])
        if capture_path.is_file()
        else state_dir / "ledger"
    )
    load_project_registry(registry_path, vault, reserved=(ledger,))

    result = {
        "registry": str(registry_path),
        "project": key,
        "registry_revision": sha256(registry_raw).hexdigest(),
    }
    if capture_path.is_file():
        capture_doc = json.loads(private_bytes(capture_path).decode())
        capture_doc["registry_capture"]["registry_revision"] = result[
            "registry_revision"
        ]
        if enable_capture:
            capture_doc["registry_capture"]["project"] = key
        _atomic_json(capture_path, capture_doc, mode=0o600)
        _verify_installed_approvals(
            Path(recall_doc["python"]),
            recall_path,
            roots[0].resolve(strict=True),
            capture_path,
        )
        result["capture"] = str(capture_path)
    else:
        _verify_installed_approvals(
            Path(recall_doc["python"]),
            recall_path,
            roots[0].resolve(strict=True),
            None,
        )
    return result


def upgrade_installation(
    *,
    config_dir: Path,
    state_dir: Path,
    releases_dir: Path,
    opencode_config: Path | None = None,
    source: Path | None = None,
    name: str | None = None,
    python_version: str = "3.12",
    offline: bool = False,
    manage_service: bool = True,
) -> dict[str, str]:
    """Install a new release, back up configs/ledger, and switch approvals cleanly."""
    cfg = _ensure_private_dir(config_dir)
    backups = _ensure_private_dir(state_dir / "backups")
    recall_path = cfg / "normal-recall.json"
    capture_path = cfg / "normal-capture.json"
    env_path = cfg / "capture-service.env"
    recall_doc = json.loads(private_bytes(recall_path).decode())
    registry_path = Path(recall_doc["registry"]).resolve(strict=True)
    capture_doc = (
        json.loads(private_bytes(capture_path).decode())
        if capture_path.is_file()
        else None
    )

    release = install_release(
        source=source,
        releases_dir=releases_dir,
        name=name,
        python_version=python_version,
        offline=offline,
    )

    was_active = False
    if manage_service and capture_doc is not None and _systemd_user_running():
        active = subprocess.run(
            ["systemctl", "--user", "is-active", "work-memory-capture.service"],
            capture_output=True,
            text=True,
            check=False,
        )
        was_active = active.stdout.strip() == "active"
        if was_active:
            subprocess.run(
                ["systemctl", "--user", "stop", "work-memory-capture.service"],
                check=True,
            )

    try:
        backup_sources: list[Path] = [recall_path, registry_path]
        if opencode_config is not None and opencode_config.is_file():
            backup_sources.append(opencode_config)
        if capture_doc is not None:
            backup_sources.extend(
                path for path in (capture_path, env_path) if path.is_file()
            )
            ledger = Path(capture_doc["state"])
            for entry in ("controller.json", "inputs.json", "jobs"):
                item = ledger / entry
                if item.exists():
                    backup_sources.append(item)
        backup_dir = _snapshot_backup(backup_sources, backups)

        recall_doc["python"] = release["python"]
        recall_raw = _atomic_json(recall_path, recall_doc, mode=0o600)

        if capture_doc is not None:
            capture_doc["recall_revision"] = sha256(recall_raw).hexdigest()
            capture_doc["registry_capture"]["registry_revision"] = _sha256_file(
                registry_path
            )
            if "digest" in capture_doc:
                capture_doc["digest"] = {
                    "tui": {
                        "path": release["tui"],
                        "revision": release["tui_revision"],
                    },
                    "renderer": {
                        "path": release["renderer"],
                        "revision": release["renderer_revision"],
                    },
                }
            _atomic_json(capture_path, capture_doc, mode=0o600)
            _atomic_write(
                env_path,
                f'WORK_MEMORY_PYTHON="{release["python"]}"\n'.encode(),
                mode=0o600,
            )

        profiles = load_project_registry(
            registry_path, Path(recall_doc["vault"]).resolve(strict=True)
        )
        _verify_installed_approvals(
            Path(release["python"]),
            recall_path,
            profiles[0].roots[0],
            capture_path if capture_doc is not None else None,
        )

        opencode_note = ""
        if opencode_config is not None:
            _ok, opencode_note = _update_opencode_plugins(
                opencode_config,
                Path(release["plugin"]),
                backup_parent=backups,
            )
    finally:
        if was_active:
            subprocess.run(
                ["systemctl", "--user", "start", "work-memory-capture.service"],
                check=True,
            )

    summary = {
        "release": release["release"],
        "python": release["python"],
        "plugin": release["plugin"],
        "backup": str(backup_dir) if backup_dir is not None else "",
    }
    if opencode_note:
        summary["opencode_config"] = opencode_note
    if capture_doc is not None:
        summary["next_step"] = (
            "Approval revision changed; from an approved checkout run "
            f'"{release["python"]}" -I -B -m work_memory_runtime.normal_capture '
            "confirm-policy && resume-all"
        )
    return summary


def run_doctor(
    *,
    config_dir: Path,
    opencode_config: Path | None = None,
    check_live_service: bool = True,
) -> tuple[bool, list[str]]:
    """Run read-only diagnostics on permissions, hashes, plugin config, and service."""
    lines: list[str] = []
    ok = True

    def record(level: str, message: str) -> None:
        nonlocal ok
        if level == "FAIL":
            ok = False
        lines.append(f"[{level}] {message}")

    if not config_dir.is_dir():
        record("FAIL", f"Config directory missing: {config_dir}")
        return False, lines
    cfg_info = config_dir.lstat()
    if cfg_info.st_uid != os.getuid() or stat.S_IMODE(cfg_info.st_mode) != 0o700:
        record(
            "FAIL",
            f"Config directory must be owned by user with mode 700: {config_dir}",
        )
    else:
        record("OK", f"Config directory permissions valid (700): {config_dir}")

    recall_path = config_dir / "normal-recall.json"
    if not recall_path.is_file():
        record("FAIL", f"Missing recall approval: {recall_path}")
        return False, lines
    try:
        recall_raw = private_bytes(recall_path)
        recall_doc = json.loads(recall_raw.decode())
        record("OK", "normal-recall.json readable with mode 600")
    except (OSError, ValueError) as error:
        record("FAIL", f"normal-recall.json invalid: {error}")
        return False, lines

    interpreter = Path(str(recall_doc.get("python", "")))
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        record("FAIL", f"Configured Python interpreter unavailable: {interpreter}")
        return False, lines
    record("OK", f"Configured interpreter present: {interpreter}")

    registry_path = Path(str(recall_doc.get("registry", "")))
    vault_path = Path(str(recall_doc.get("vault", "")))
    try:
        profiles = load_project_registry(registry_path, vault_path)
        record(
            "OK",
            f"Project registry valid ({len(profiles)} project(s), vault {vault_path})",
        )
    except (OSError, ValueError) as error:
        record("FAIL", f"Project registry invalid: {error}")
        return False, lines

    expected_plugin = str((interpreter.parents[2] / "normal-recall").resolve())
    if opencode_config is not None:
        if opencode_config.is_file():
            text = opencode_config.read_text(encoding="utf-8", errors="replace")
            if expected_plugin in text:
                record("OK", f"OpenCode config references plugin {expected_plugin}")
            else:
                record(
                    "FAIL",
                    f"{opencode_config} does not reference plugin {expected_plugin}",
                )
        else:
            record("WARN", f"OpenCode global config not found at {opencode_config}")

    capture_path = config_dir / "normal-capture.json"
    if not capture_path.is_file():
        record("OK", "normal-capture.json absent (recall-only mode)")
    else:
        try:
            capture_raw = private_bytes(capture_path)
            capture_doc = json.loads(capture_raw.decode())
            if capture_doc.get("recall_revision") != sha256(recall_raw).hexdigest():
                record("FAIL", "normal-capture.json recall_revision is stale")
            else:
                record("OK", "normal-capture.json recall_revision matches")
            if capture_doc.get("registry_capture", {}).get(
                "registry_revision"
            ) != _sha256_file(registry_path):
                record("FAIL", "normal-capture.json registry_revision is stale")
            else:
                record("OK", "normal-capture.json registry_revision matches")
            for name, entry in capture_doc.get("digest", {}).items():
                asset = Path(str(entry.get("path", "")))
                if not asset.is_file() or _sha256_file(asset) != entry.get("revision"):
                    record(
                        "FAIL", f"digest.{name} revision mismatch or missing: {asset}"
                    )
                else:
                    record("OK", f"digest.{name} matches installed asset")
            _verify_installed_approvals(
                interpreter, recall_path, profiles[0].roots[0], capture_path
            )
            record("OK", "Isolated approval and recall self-check passed")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            record("FAIL", f"Capture approval check failed: {error}")
            capture_doc = None

        env_path = config_dir / "capture-service.env"
        if env_path.is_file():
            try:
                env_text = private_bytes(env_path).decode()
                if str(interpreter) in env_text:
                    record("OK", "capture-service.env matches configured interpreter")
                else:
                    record(
                        "FAIL", "capture-service.env points to a different interpreter"
                    )
            except (OSError, ValueError) as error:
                record("FAIL", f"capture-service.env permissions/read failed: {error}")
        else:
            record("WARN", "capture-service.env missing (needed for systemd unit)")

        if check_live_service and capture_doc is not None:
            if _systemd_user_running():
                unit_state = subprocess.run(
                    ["systemctl", "--user", "is-active", "work-memory-capture.service"],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout.strip()
                state_label = unit_state or "inactive"
                record(
                    "OK" if unit_state == "active" else "WARN",
                    f"systemd user service work-memory-capture.service: {state_label}",
                )
            else:
                record(
                    "WARN",
                    "systemd --user is not running (manual normal_capture serve mode)",
                )
            capture_project = capture_doc["registry_capture"]["project"]
            selected = next(
                (item for item in profiles if item.key == capture_project), None
            )
            if selected is not None:
                health = subprocess.run(
                    [
                        str(interpreter),
                        "-I",
                        "-B",
                        "-m",
                        "work_memory_runtime.normal_capture",
                        "health",
                        "--approval",
                        str(capture_path),
                    ],
                    cwd=selected.roots[0],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=8,
                )
                if health.returncode == 0:
                    data = json.loads(health.stdout)
                    policy_state = data["application_policy"]
                    record(
                        "OK",
                        f"Live capture owner healthy (paused={data['paused']}, "
                        f"policy={policy_state}, "
                        f"jobs={data['jobs']['retained']}, "
                        f"checkpoints={data['checkpoints']['retained']}, "
                        f"pending={data['jobs']['pending_here']})",
                    )
                else:
                    record(
                        "WARN",
                        "Live capture owner unreachable "
                        "(start service or OpenCode daemon)",
                    )
    return ok, lines


def _prompt_text(label: str, default: str | None = None) -> str:
    """Prompt interactively with an optional default value."""
    suffix = f" [{default}]" if default else ""
    value = input(f"{label}{suffix}: ").strip()
    return value or (default or "")


def _prompt_bool(label: str, *, default: bool = False) -> bool:
    """Prompt interactively for a yes/no choice."""
    hint = "Y/n" if default else "y/N"
    answer = input(f"{label} [{hint}]: ").strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the memory-vault operator helper."""
    home = Path.home()
    default_cfg = home / ".config/opencode-work-memory"
    default_state = home / ".local/state/opencode-work-memory"
    default_releases = home / ".local/share/opencode-work-memory/releases"
    default_opencode = home / ".config/opencode/opencode.json"
    default_service = home / ".local/state/opencode/service.json"

    parser = argparse.ArgumentParser(
        prog="memory-vault",
        description="Install, configure, upgrade, and diagnose OpenCode work-memory.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init-vault",
        help="Scaffold a Markdown vault from templates without overwriting notes",
    )
    p_init.add_argument("vault", type=Path, help="Vault directory path")
    p_init.add_argument("--project", help="Optional initial project key to scaffold")
    p_init.add_argument(
        "--articles",
        action="store_true",
        help="Also create wiki/concepts/<project>/ for automatic articles",
    )
    p_init.add_argument("--source", type=Path, default=None)

    p_rel = sub.add_parser(
        "install-release",
        help="Build wheel and install frozen runtime + plugins to private directory",
    )
    p_rel.add_argument("--releases-dir", type=Path, default=default_releases)
    p_rel.add_argument("--name", help="Optional release folder name")
    p_rel.add_argument("--python", default="3.12", help="Python version for uv venv")
    p_rel.add_argument("--offline", action="store_true")
    p_rel.add_argument("--source", type=Path, default=None)

    p_cfg = sub.add_parser(
        "configure",
        help="Create or update recall/capture approvals (interactive when omitted)",
    )
    p_cfg.add_argument("--vault", type=Path)
    p_cfg.add_argument("--project")
    p_cfg.add_argument("--root", type=Path, action="append", default=[])
    p_cfg.add_argument("--environment", default="work")
    p_cfg.add_argument("--actor")
    p_cfg.add_argument("--capture", action="store_true")
    p_cfg.add_argument("--auto-resume", action="store_true")
    p_cfg.add_argument("--timezone")
    p_cfg.add_argument("--articles", action="store_true")
    p_cfg.add_argument("--personal-root", type=Path, action="append", default=[])
    p_cfg.add_argument("--release", type=Path)
    p_cfg.add_argument("--releases-dir", type=Path, default=default_releases)
    p_cfg.add_argument("--config-dir", type=Path, default=default_cfg)
    p_cfg.add_argument("--state-dir", type=Path, default=default_state)
    p_cfg.add_argument("--service-file", type=Path, default=default_service)
    p_cfg.add_argument("--opencode-config", type=Path, default=default_opencode)
    p_cfg.add_argument("--update-opencode-config", action="store_true")
    p_cfg.add_argument("--enable-service", action="store_true")
    p_cfg.add_argument("--offline", action="store_true")
    p_cfg.add_argument("--source", type=Path, default=None)

    p_add = sub.add_parser(
        "add-project",
        help="Register a project or additional checkout roots and re-pin registry hash",
    )
    p_add.add_argument("--project", required=True)
    p_add.add_argument("--root", type=Path, action="append", required=True)
    p_add.add_argument("--capture", action="store_true")
    p_add.add_argument("--articles", action="store_true")
    p_add.add_argument("--config-dir", type=Path, default=default_cfg)
    p_add.add_argument("--state-dir", type=Path, default=default_state)

    p_up = sub.add_parser(
        "upgrade",
        help="Install a new release, back up configs/ledger, and switch approvals",
    )
    p_up.add_argument("--name")
    p_up.add_argument("--python", default="3.12")
    p_up.add_argument("--offline", action="store_true")
    p_up.add_argument("--no-service", action="store_true")
    p_up.add_argument("--config-dir", type=Path, default=default_cfg)
    p_up.add_argument("--state-dir", type=Path, default=default_state)
    p_up.add_argument("--releases-dir", type=Path, default=default_releases)
    p_up.add_argument("--opencode-config", type=Path, default=default_opencode)
    p_up.add_argument("--source", type=Path, default=None)

    p_doc = sub.add_parser(
        "doctor",
        help="Verify permissions, SHA-256 pins, plugin config, and live health",
    )
    p_doc.add_argument("--config-dir", type=Path, default=default_cfg)
    p_doc.add_argument("--opencode-config", type=Path, default=default_opencode)
    p_doc.add_argument("--no-live", action="store_true")

    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the memory-vault operator helper CLI."""
    args = _parse_args(argv)
    try:
        if args.command == "init-vault":
            created = init_vault(
                args.vault.expanduser(),
                source=args.source,
                project=args.project,
                articles=args.articles,
            )
            print(
                json.dumps(
                    {
                        "vault": str(args.vault.expanduser().resolve()),
                        "created": created,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "install-release":
            info = install_release(
                source=args.source,
                releases_dir=args.releases_dir.expanduser(),
                name=args.name,
                python_version=args.python,
                offline=args.offline,
            )
            print(json.dumps(info, indent=2))
            return 0

        if args.command == "configure":
            vault = args.vault
            project = args.project
            roots: list[Path] = list(args.root)
            enable_capture = args.capture
            auto_resume = args.auto_resume
            articles = args.articles
            update_oc = args.update_opencode_config
            enable_svc = args.enable_service
            tz = args.timezone
            if vault is None:
                vault = Path(_prompt_text("Vault directory")).expanduser()
            else:
                vault = vault.expanduser()
            if not project:
                project = _prompt_text("Project key (e.g. my-project)")
            if not roots:
                raw_roots = _prompt_text(
                    "Project checkout root(s), comma-separated",
                    str(Path.cwd()),
                )
                roots = [
                    Path(item.strip()).expanduser()
                    for item in raw_roots.split(",")
                    if item.strip()
                ]
            else:
                roots = [item.expanduser() for item in roots]
            if args.vault is None:
                enable_capture = _prompt_bool(
                    "Enable automatic completed-turn capture?", default=True
                )
                if enable_capture:
                    auto_resume = _prompt_bool(
                        "Auto-resume capture at login and after restarts?", default=True
                    )
                    articles = _prompt_bool(
                        f"Enable automatic articles in wiki/concepts/{project}/?",
                        default=True,
                    )
                    tz = _prompt_text(
                        "IANA timezone for daily notes", _default_timezone()
                    )
                    enable_svc = _prompt_bool(
                        "Install and enable systemd user service?", default=True
                    )
                update_oc = _prompt_bool(
                    f"Update {args.opencode_config} plugins list?", default=True
                )
            if not (vault / "AGENTS.md").is_file():
                init_vault(
                    vault, source=args.source, project=project, articles=articles
                )
            release_dir = args.release
            if release_dir is None:
                latest = _find_latest_release(args.releases_dir.expanduser())
                if latest is not None:
                    release_dir = latest
                else:
                    installed = install_release(
                        source=args.source,
                        releases_dir=args.releases_dir.expanduser(),
                        offline=args.offline,
                    )
                    release_dir = Path(installed["release"])
            summary = configure_installation(
                vault=vault,
                project=project,
                roots=roots,
                config_dir=args.config_dir.expanduser(),
                state_dir=args.state_dir.expanduser(),
                release_dir=release_dir.expanduser(),
                service_file=args.service_file.expanduser(),
                environment=args.environment,
                actor_id=args.actor,
                enable_capture=enable_capture,
                auto_resume=auto_resume,
                timezone=tz,
                articles=articles,
                personal_roots=[p.expanduser() for p in args.personal_root],
                opencode_config=args.opencode_config.expanduser(),
                update_opencode_config=update_oc,
                enable_service=enable_svc,
                source=args.source,
            )
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "add-project":
            summary = add_project(
                config_dir=args.config_dir.expanduser(),
                state_dir=args.state_dir.expanduser(),
                project=args.project,
                roots=[p.expanduser() for p in args.root],
                enable_capture=args.capture,
                articles=args.articles,
            )
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "upgrade":
            summary = upgrade_installation(
                config_dir=args.config_dir.expanduser(),
                state_dir=args.state_dir.expanduser(),
                releases_dir=args.releases_dir.expanduser(),
                opencode_config=args.opencode_config.expanduser(),
                source=args.source,
                name=args.name,
                python_version=args.python,
                offline=args.offline,
                manage_service=not args.no_service,
            )
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "doctor":
            healthy, report = run_doctor(
                config_dir=args.config_dir.expanduser(),
                opencode_config=args.opencode_config.expanduser(),
                check_live_service=not args.no_live,
            )
            for line in report:
                print(line)
            return 0 if healthy else 1

    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
