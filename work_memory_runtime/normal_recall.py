"""Read-only recall for a plugin in the ordinary OpenCode service."""

import json
import os
import re
import stat
import sys
from hashlib import sha256
from pathlib import Path

from .background import _pairs
from .deployment_config import PROFILE, load_shared_catalog, private_bytes
from .memory import NoteRef, ReadAccess, RecallRequest, TaskFacts
from .memory.recall import search_work_vault
from .memory.review import ReviewAccess, inspect_review
from .preparation import prepare
from .preparation_bridge import LIMIT, _canonical, _object, _text
from .project_registry import load_project_registry, resolve_project_checkout
from .support import Deadline, JSONValue, decode_json

# Unrecognized project configuration may add routing in a future OpenCode release.
_LOCAL_TOOL_SETTINGS = frozenset(
    {
        "$schema",
        "mcp",
        "commands",
        "command",
        "instructions",
        "references",
        "permissions",
        "permission",
        "tools",
        "skills",
        "formatter",
        "lsp",
    }
)
_STRING = r'"(?:\\.|[^"\\])*"'
_COMMENTS = re.compile(rf"{_STRING}|//[^\n\r]*|/\*[\s\S]*?\*/")
_TRAILING = re.compile(rf"{_STRING}|,(?=\s*[}}\]])")
_PROJECT_EXECUTION_SOURCES = ("agent", "agents", "mode", "modes", "plugin", "plugins")


def _present(path: Path) -> bool:
    """Check the actual entry, including a symlink; unreadable paths raise OSError."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _ordinary_tools(path: Path) -> bool:
    """Return whether a local JSONC file contains only known tool settings."""
    if path.resolve(strict=True) != path:
        return False
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb"
    ) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return False
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        return False
    text = _COMMENTS.sub(
        lambda match: match[0] if match[0][0] == '"' else " ", raw.decode("utf-8-sig")
    )
    # Native config substitutes before parsing. Do not guess the effective keys.
    if "{env:" in text or "{file:" in text:
        return False
    cleaned = _TRAILING.sub(lambda match: match[0] if match[0][0] == '"' else "", text)
    data = json.loads(cleaned, object_pairs_hook=_pairs)
    return isinstance(data, dict) and data.keys() <= _LOCAL_TOOL_SETTINGS


def _repo_override(
    location: Path, explicit: JSONValue, roots: tuple[Path, ...]
) -> bool:
    """Detect possible route overrides in configuration applicable to location."""
    if explicit is not None:
        source = Path(_text(explicit, 4096))
        if any(
            source.is_relative_to(root) or source.resolve().is_relative_to(root)
            for root in roots
        ):
            if _present(source) and not _ordinary_tools(source):
                return True
    for folder in (location, *location.parents):
        project_config = folder / ".opencode"
        if project_config.is_symlink() or any(
            _present(project_config / name) for name in _PROJECT_EXECUTION_SOURCES
        ):
            return True
        for directory in (folder, project_config):
            for name in ("opencode.json", "opencode.jsonc"):
                path = directory / name
                if _present(path) and not _ordinary_tools(path):
                    return True
    return False


def _personal_roots(
    value: JSONValue, *, vault: Path, roots: tuple[Path, ...]
) -> tuple[Path, ...]:
    """Validate optional personal exclusion roots outside vault and work roots."""
    if not isinstance(value, list) or len(value) > 32:
        raise ValueError("Bounded personal exclusion roots required")
    resolved = tuple(_canonical(item) for item in value)
    for path in resolved:
        if (
            not path.is_dir()
            or path.is_relative_to(vault)
            or vault.is_relative_to(path)
            or any(
                path.is_relative_to(root) or root.is_relative_to(path) for root in roots
            )
        ):
            raise ValueError(
                "Personal roots must be distinct from work roots and vault"
            )
    return resolved


def normal_recall(control: Path, request: JSONValue) -> dict[str, JSONValue]:
    """Return scoped recall, search, unresolved references, or a scope check.

    The request selects the native location and operation. A null prompt checks
    scope only. Invalid approval or input raises; unassigned, moved, or overridden
    scope yields no memory. No writes or provider calls are made.
    """
    search = isinstance(request, dict) and "query" in request
    review = isinstance(request, dict) and "review_unresolved" in request
    fields = {"prompt", "previous"}
    if search:
        fields = {"query", "expected_scope"}
    elif review:
        fields = {"review_unresolved", "expected_scope"}
    elif isinstance(request, dict) and "expected_scope" in request:
        fields = {"prompt", "previous", "expected_scope"}
    body = _object(request, {"location", "explicit"} | fields)
    if review and body["review_unresolved"] is not True:
        raise ValueError("Explicit unresolved review request required")
    value = decode_json(private_bytes(control).decode())
    required = {
        "version",
        "python",
        "vault",
        "registry",
        "environment",
        "standalone_root",
    }
    optional = {"shared_catalog", "personal_roots"}
    config = _object(
        value,
        required | (optional & value.keys() if isinstance(value, dict) else set()),
    )
    if (
        type(config["version"]) is not int
        or config["version"] != 1
        or config["python"] != sys.executable
    ):
        raise ValueError("Current normal recall approval required")
    location = _canonical(body["location"])
    vault = Path(_text(config["vault"], 4096))
    if not vault.is_absolute():
        raise ValueError("Absolute approved vault required")
    profiles = load_project_registry(_canonical(config["registry"]), vault)
    all_roots = tuple(root for project in profiles for root in project.roots)
    if any(
        control.parent.is_relative_to(root) or root.is_relative_to(control.parent)
        for root in all_roots
    ):
        raise ValueError("Independent private approval directory required")
    standalone = (
        _canonical(config["standalone_root"])
        if config["standalone_root"] is not None
        else None
    )
    personal = (
        _personal_roots(config["personal_roots"], vault=vault, roots=all_roots)
        if "personal_roots" in config
        else ()
    )
    expected_raw = body.get("expected_scope")
    if expected_raw is not None and (
        not isinstance(expected_raw, str)
        or not re.fullmatch(r"[a-f0-9]{64}", expected_raw)
    ):
        raise ValueError("Invalid expected memory scope")
    excluded_paths: tuple[Path, ...] = (
        *personal,
        *((standalone,) if standalone is not None else ()),
    )
    in_excluded = any(location.is_relative_to(path) for path in excluded_paths)
    resolved = (
        None
        if in_excluded
        else resolve_project_checkout(
            profiles,
            location,
            allow_worktrees=True,
            excluded=(*excluded_paths, vault, control.parent),
        )
    )
    if resolved is None:
        if expected_raw is not None and not search and not review:
            if in_excluded:
                return {"status": "blocked"}
            try:
                overridden = _repo_override(location, body["explicit"], (location,))
            except (OSError, ValueError, RecursionError):
                overridden = True
            if overridden:
                return {"status": "override"}
            return {"status": "paused-outside-scope"}
        return {"status": "unassigned"}
    profile, _matched_root, checkout_root = resolved
    override_roots = (
        (checkout_root, *profile.roots)
        if checkout_root not in profile.roots
        else profile.roots
    )
    try:
        overridden = _repo_override(location, body["explicit"], override_roots)
    except (OSError, ValueError, RecursionError):
        overridden = True
    if overridden:
        return {"status": "override"}
    vault = _canonical(str(vault))
    scope = sha256(os.fsencode(vault) + b"\0" + profile.key.encode()).hexdigest()
    if search or review:
        if expected_raw is not None and expected_raw != scope:
            return {"status": "unavailable"}
    elif body["prompt"] is None:
        if expected_raw is not None and expected_raw != scope:
            return {"status": "paused-outside-scope"}
        return {"status": "ready", "scope": scope}

    catalog = (
        _canonical(config["shared_catalog"]) if "shared_catalog" in config else None
    )
    if catalog is not None and any(
        catalog.is_relative_to(root) for p in profiles for root in p.roots
    ):
        raise ValueError("Shared catalog must be outside every registered checkout")
    access = ReadAccess(
        vault,
        "verified-work",
        PROFILE,
        routers=profile.memory.routers,
        lexical_roots=profile.memory.note_scope,
        note_scope=profile.memory.note_scope,
        article_directory=profile.memory.article_directory,
        shared_notes=load_shared_catalog(catalog, vault) if catalog else (),
        allow_vault_search=search,
    )
    if search:
        return {
            "scope": scope,
            **search_work_vault(
                access, body["query"], Deadline.after(2), project_only=True
            ),
        }
    if review:
        result = inspect_review(ReviewAccess(access, scope), unresolved_only=True)
        if result.status != "ok":
            return {"status": "unavailable"}
        return {
            "status": "reviewed",
            "scope": scope,
            "notes": [
                {
                    "path": candidate.ref.path,
                    "selector": candidate.ref.selector,
                    "domain": candidate.domain,
                    "status": candidate.status,
                }
                for candidate in result.candidates
            ],
            "omitted": result.omitted,
        }
    previous = None
    if body["previous"] is not None:
        prior = _object(body["previous"], {"activity", "subject"})
        previous = RecallRequest(
            _text(prior["activity"], 256), _text(prior["subject"], 256)
        )
    result = prepare(
        access,
        _text(body["prompt"]),
        previous,
        task=TaskFacts("general", profile.key, _text(config["environment"], 256)),
        focus=tuple(NoteRef(path) for path in profile.memory.focus),
    )
    return {
        "status": result.status,
        "scope": scope,
        "packet": result.packet,
        "request": {
            "activity": result.request.activity,
            "subject": result.request.subject,
        },
    }


def main() -> int:
    """Return the result of one bounded host request, or a generic failure."""
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(sys.argv) != 2 or len(raw) > LIMIT:
            raise ValueError("Bounded normal recall input required")
        result = normal_recall(Path(sys.argv[1]), decode_json(raw.decode()))
    except (OSError, ValueError, RecursionError):
        result = {"status": "unavailable"}
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
