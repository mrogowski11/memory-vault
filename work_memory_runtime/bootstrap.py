"""Read-only policy checks and private version-1 backup/staged recovery.

The manifest format remains compatible with the original JavaScript writer.
These utilities never apply policy changes or restore over live configuration.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, TypedDict

from work_memory_runtime.support import JSONValue, decode_json


class DeliverySize(TypedDict):
    """Whole delivered UTF-8 instruction line and byte counts."""

    lines: int
    bytes: int


class EntryBase(TypedDict):
    """Numbered original root, root-relative path, and original permission bits."""

    root: int
    relative: str
    mode: int


class DirectoryEntry(EntryBase):
    """Directory restored privately, without applying the recorded original mode."""

    type: Literal["directory"]


class FileEntry(EntryBase):
    """Saved content object and SHA-256 digest, independent of live originals."""

    type: Literal["file"]
    sha256: str
    object: str


class SymlinkEntry(EntryBase):
    """Original link string, not followed during restoration."""

    type: Literal["symlink"]
    target: str


type Entry = DirectoryEntry | FileEntry | SymlinkEntry


class Manifest(TypedDict):
    """Unchanged version-1 JS backup schema, with private content objects."""

    version: int
    roots: list[str]
    entries: list[Entry]
    excluded: list[str]


class RestorationReceipt(TypedDict):
    """Counts of original roots and entries restored into a new private stage."""

    roots: int
    entries: int


# These are reinstallable dependencies/caches, not source manifests or lockfiles.
DEPENDENCY_DIRECTORIES = frozenset({"node_modules", ".venv", "__pycache__"})


def validate_tier0(text: str) -> DeliverySize:
    """Return whole delivered size of text; raise ValueError on either overflow.

    Args:
        text: Proposed or existing UTF-8 Tier 0 instructions, never truncated.
    Returns:
        Line count and UTF-8 byte count, including any trailing newline bytes.
    Raises:
        ValueError: More than 60 lines or 8192 bytes.
        UnicodeError: Text cannot be encoded as UTF-8.
    """
    lines = len(text.removesuffix("\n").split("\n")) if text else 0
    size = len(text.encode("utf-8"))
    if lines > 60:
        raise ValueError("Tier 0 exceeds 60 lines")
    if size > 8192:
        raise ValueError("Tier 0 exceeds 8192 bytes")
    return {"lines": lines, "bytes": size}


def validate_policy_change(text: str, *, actor: str, approved: bool) -> DeliverySize:
    """Validate a human proposal only; this function does not write any policy.

    Args:
        text: Proposed whole Tier 0 text.
        actor: Must be the human, not a worker or implementation session grant.
        approved: Must be the literal True, representing explicit human approval.
    Returns:
        Validated delivered size.
    Raises:
        ValueError: Ownership, approval, or size requirement fails.
        UnicodeError: Proposed text cannot be encoded as UTF-8.
    """
    if actor != "human":
        raise ValueError("Tier 0 is human-owned")
    if approved is not True:
        raise ValueError("Explicit human approval required")
    return validate_tier0(text)


def _absolute(path: Path) -> Path:
    """Return lexical absolute path for path; raise OSError on cwd failure."""
    return Path(os.path.abspath(path))


def _overlap(first: Path, second: Path) -> bool:
    """Return whether first/second overlap lexically; no filesystem access/errors."""
    return first.is_relative_to(second) or second.is_relative_to(first)


def _resolve(path: Path, *, strict: bool) -> Path:
    """Resolve path with strict existence check; raise ValueError/OSError on failure.

    Returns the canonical path. Unresolvable symlink cycles raise ValueError on
    all supported Python versions; other filesystem errors propagate unchanged.
    """
    try:
        return path.resolve(strict=strict)
    except RuntimeError as error:
        # Python 3.12 reports pathlib symlink loops as RuntimeError.
        raise ValueError("Unsafe unresolvable symlink cycle") from error
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("Unsafe unresolvable symlink cycle") from error
        raise


def _no_symlink_ancestors(path: Path) -> None:
    """Check path parents without following links; return None or ValueError/OSError."""
    for ancestor in path.parents:
        if ancestor.is_symlink():
            raise ValueError("Unsafe symlink ancestor")


def _private(path: Path, mode: int, directory: bool = False) -> None:
    """Check path has mode/type; return None or ValueError/OSError for unsafe paths."""
    info = path.lstat()
    correct_type = (
        stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    )
    if stat.S_IMODE(info.st_mode) != mode or not correct_type:
        raise ValueError("Backup paths must be private and nonsymlink")


def _write_private(path: Path, content: bytes) -> None:
    """Exclusively write content to mode-600 path; return None or raise OSError."""
    with path.open("xb") as stream:
        path.chmod(0o600)
        stream.write(content)


def create_backup(*, sources: Sequence[Path], directory: Path) -> Manifest:
    """Snapshot originals and linked targets into a new private directory.

    Args:
        sources: Original source files/directories/links. Relative paths use cwd.
        directory: New backup directory outside all original trees and targets.
    Returns:
        Version-1 manifest with original modes, hashes, and dependency exclusions.
    Raises:
        ValueError: Empty sources, overlapping paths, links in backup ancestors,
            unresolvable symlink cycles, special files, or no nonexcluded roots.
        OSError: Missing/dangling sources or targets, existing backup, or
            filesystem operations fail.
    """
    if not sources:
        raise ValueError("At least one source required")
    directory = _absolute(directory)
    _no_symlink_ancestors(directory)
    destination = directory.parent.resolve(strict=True) / directory.name
    manifest: Manifest = {"version": 1, "roots": [], "entries": [], "excluded": []}
    seen: set[Path] = set()
    contents: dict[str, bytes] = {}

    def check_source(source: Path) -> tuple[Path, Path]:
        """Return source lexical/canonical pair; raise ValueError/OSError if unsafe."""
        source = _absolute(source)
        canonical = _resolve(source, strict=True)
        if _overlap(canonical, destination) or _overlap(source, directory):
            raise ValueError("Backup must be outside source trees")
        return source, canonical

    # Check ALL initial source overlap before visiting any directory, including /.
    initial = [check_source(source) for source in sources]

    def add_root(source: Path, canonical: Path) -> None:
        """Collect source/canonical root once; return None or ValueError/OSError."""
        if source in seen:
            return
        seen.add(source)
        if DEPENDENCY_DIRECTORIES.intersection(source.parts + canonical.parts):
            manifest["excluded"].append(str(source))
            return
        root = len(manifest["roots"])
        manifest["roots"].append(str(source))
        visit(source, root, "")

    def visit(source: Path, root: int, relative: str) -> None:
        """Collect source at root/relative; return None or ValueError/OSError."""
        if source.name in DEPENDENCY_DIRECTORIES:
            manifest["excluded"].append(str(source))
            return
        info = source.lstat()
        mode = stat.S_IMODE(info.st_mode) & 0o777
        if stat.S_ISDIR(info.st_mode):
            manifest["entries"].append(
                {"root": root, "relative": relative, "mode": mode, "type": "directory"}
            )
            for child in sorted(source.iterdir()):
                visit(child, root, str(Path(relative) / child.name))
        elif stat.S_ISLNK(info.st_mode):
            manifest["entries"].append(
                {
                    "root": root,
                    "relative": relative,
                    "mode": mode,
                    "type": "symlink",
                    "target": os.readlink(source),
                }
            )
            # Preserve the link itself and separately protect its resolved target.
            _, canonical = check_source(source)
            add_root(canonical, canonical)
        elif stat.S_ISREG(info.st_mode):
            content = source.read_bytes()
            object_id = str(len(manifest["entries"]))
            contents[object_id] = content
            manifest["entries"].append(
                {
                    "root": root,
                    "relative": relative,
                    "mode": mode,
                    "type": "file",
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "object": object_id,
                }
            )
        else:
            raise ValueError("Special source files are unsupported")

    for source, canonical in initial:
        add_root(source, canonical)
    if not manifest["roots"]:
        raise ValueError("At least one nonexcluded source required")
    # Collection failures never create a partial backup or change an original.
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    (directory / "objects").mkdir(mode=0o700)
    (directory / "objects").chmod(0o700)
    for name, content in contents.items():
        _write_private(directory / "objects" / name, content)
    text = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()
    _write_private(directory / "manifest.json", text)
    _write_private(
        directory / "SHA256", (hashlib.sha256(text).hexdigest() + "\n").encode()
    )
    _write_private(
        directory / "RESTORE.txt",
        (
            b"Verify with verify_backup(directory). "
            b"Restore with restore_backup(directory, NEW_EMPTY_PRIVATE_STAGE).\n"
            b"Inspect each numbered root against manifest.json. "
            b"Links retain their original strings; targets are separate roots.\n"
            b"Do not follow staged links or restore over live files automatically. "
            b"Original modes are recorded, not applied to private copies.\n"
            b"Reinstall excluded node_modules/.venv from saved manifests "
            b"and lockfiles; "
            b"__pycache__ is regenerable. No deletion is authorized.\n"
        ),
    )
    return verify_backup(directory)


def _integer(value: JSONValue, maximum: int) -> int:
    """Return integer value in 0..maximum, excluding bool; otherwise ValueError."""
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= maximum
    ):
        raise ValueError("Unsafe manifest integer")
    return value


def _string(value: JSONValue) -> str:
    """Return NUL-free string value; raise ValueError for unsafe types/strings."""
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("Unsafe manifest string")
    return value


def _original_paths(value: JSONValue) -> list[str]:
    """Return absolute paths from value list; raise ValueError for unsafe shape."""
    if not isinstance(value, list):
        raise ValueError("Unsafe original paths")
    paths = [_string(item) for item in value]
    if any(
        not Path(p).is_absolute() or any(s in (".", "..") for s in p.split("/"))
        for p in paths
    ):
        raise ValueError("Unsafe original path")
    return paths


def _entry(value: JSONValue, roots: int) -> Entry:
    """Return validated entry value for roots count; raise ValueError if unsafe."""
    if not isinstance(value, dict):
        raise ValueError("Unsafe manifest entry")
    root = _integer(value.get("root"), roots - 1)
    mode = _integer(value.get("mode"), 0o777)
    relative = _string(value.get("relative"))
    if relative and (
        Path(relative).is_absolute()
        or any(s in ("", ".", "..", "node_modules") for s in relative.split("/"))
    ):
        raise ValueError("Unsafe manifest entry path")
    common: EntryBase = {"root": root, "relative": relative, "mode": mode}
    keys = {"root", "relative", "mode", "type"}
    kind = value.get("type")
    if kind == "directory" and set(value) == keys:
        return {**common, "type": "directory"}
    if kind == "symlink" and set(value) == keys | {"target"}:
        target = _string(value["target"])
        if not target:
            raise ValueError("Unsafe symlink target")
        return {**common, "type": "symlink", "target": target}
    if kind == "file" and set(value) == keys | {"object", "sha256"}:
        object_id = _string(value["object"])
        sha256 = _string(value["sha256"])
        if not re.fullmatch(r"[0-9]+", object_id) or not re.fullmatch(
            r"[0-9a-f]{64}", sha256
        ):
            raise ValueError("Unsafe object path or digest")
        return {**common, "type": "file", "object": object_id, "sha256": sha256}
    raise ValueError("Unsafe manifest entry shape")


def verify_backup(directory: Path) -> Manifest:
    """Verify private permissions, strict manifest shape, and saved file integrity.

    Args:
        directory: Private backup directory, with no symlink path/ancestors.
    Returns:
        Validated unchanged version-1 manifest, including legacy JS receipts.
        Live originals need not exist and are never read to verify a snapshot.
    Raises:
        ValueError: Unsafe shape/path/type/permissions, corruption, duplicates,
            missing roots/ancestors, or untracked objects.
        OSError: Required private paths cannot be inspected/read.
        UnicodeError: Manifest or digest is not UTF-8.
    """
    directory = _absolute(directory)
    _no_symlink_ancestors(directory)
    _private(directory, 0o700, True)
    _private(directory / "objects", 0o700, True)
    for name in ("manifest.json", "SHA256", "RESTORE.txt"):
        _private(directory / name, 0o600)
    text = (directory / "manifest.json").read_bytes()
    if hashlib.sha256(text).hexdigest() != (directory / "SHA256").read_text().strip():
        raise ValueError("Manifest integrity failure")
    value = decode_json(text.decode())
    if (
        not isinstance(value, dict)
        or set(value) != {"version", "roots", "entries", "excluded"}
        or type(value.get("version")) is not int
        or value["version"] != 1
    ):
        raise ValueError("Unsupported backup manifest")
    roots = _original_paths(value["roots"])
    excluded = _original_paths(value["excluded"])
    if not roots or len(set(roots)) != len(roots):
        raise ValueError("Unsafe original roots")
    raw_entries = value["entries"]
    if not isinstance(raw_entries, list):
        raise ValueError("Unsafe manifest entries")
    entries = [_entry(raw, len(roots)) for raw in raw_entries]
    by_path: dict[tuple[int, str], Entry] = {}
    objects: set[str] = set()
    for entry in entries:
        key = (entry["root"], entry["relative"])
        if key in by_path:
            raise ValueError("Duplicate manifest path")
        by_path[key] = entry
        if entry["type"] == "file":
            name = entry["object"]
            if name in objects:
                raise ValueError("Unsafe duplicate object path")
            objects.add(name)
            saved = directory / "objects" / name
            _private(saved, 0o600)
            if hashlib.sha256(saved.read_bytes()).hexdigest() != entry["sha256"]:
                raise ValueError("File integrity failure")
    for entry in entries:
        relative = entry["relative"]
        while relative:
            parent = str(Path(relative).parent)
            relative = "" if parent == "." else parent
            ancestor = by_path.get((entry["root"], relative))
            if ancestor is None or ancestor["type"] != "directory":
                raise ValueError("Unsafe manifest ancestor")
    if any((index, "") not in by_path for index in range(len(roots))):
        raise ValueError("Missing backup root")
    if {p.name for p in (directory / "objects").iterdir()} != objects:
        raise ValueError("Untracked backup object")
    return {"version": 1, "roots": roots, "entries": entries, "excluded": excluded}


def restore_backup(directory: Path, stage: Path) -> RestorationReceipt:
    """Restore verified content only into an existing empty private stage.

    Args:
        directory: Private version-1 backup, including saved JavaScript backups.
        stage: Existing mode-700 nonsymlink empty directory outside originals and
            backup. Links are created last, kept as strings, and never followed.
    Returns:
        Restored root and entry counts. Original modes remain metadata only.
    Raises:
        ValueError: Verification, stage privacy/emptiness, or overlap check fails.
        OSError: Required paths cannot be inspected or exclusive writes fail.
        UnicodeError: Manifest is not UTF-8.
    """
    manifest = verify_backup(directory)
    stage = _absolute(stage)
    _no_symlink_ancestors(stage)
    info = stage.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Stage must be a private directory")
    if any(stage.iterdir()):
        raise ValueError("Stage must be empty")
    canonical = stage.resolve(strict=True)
    for source in [*manifest["roots"], str(_absolute(directory))]:
        original = Path(source)
        # strict=False follows surviving ancestors after originals disappeared.
        if _overlap(_resolve(original, strict=False), canonical) or _overlap(
            original, stage
        ):
            raise ValueError("Stage must be outside originals and backup")
    ordered = sorted(
        manifest["entries"],
        key=lambda e: (
            e["type"] == "symlink",
            len(Path(e["relative"]).parts),
        ),
    )
    for entry in ordered:
        target = stage / str(entry["root"]) / entry["relative"]
        if entry["type"] == "directory":
            target.mkdir(mode=0o700)
            target.chmod(0o700)
        elif entry["type"] == "symlink":
            target.symlink_to(entry["target"])
        else:
            content = (directory / "objects" / entry["object"]).read_bytes()
            _write_private(target, content)
            if hashlib.sha256(target.read_bytes()).hexdigest() != entry["sha256"]:
                raise ValueError("Staged file integrity failure")
    return {"roots": len(manifest["roots"]), "entries": len(manifest["entries"])}
