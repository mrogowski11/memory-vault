"""Resolve protected project profiles for freshly observed native sessions."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

from .background import _pairs
from .capture_authority import CaptureDenied
from .deployment_config import (
    PROFILE,
    PilotSelection,
    ProjectMemory,
    _project_memory,
    load_shared_catalog,
    private_bytes,
)
from .memory.recall import ReadAccess, search_work_vault
from .support import Deadline, JSONValue, validate_json

if TYPE_CHECKING:
    from .capture_policy import RegistryCaptureGrant
    from .native_capture import NativeCapture, NativeOrigin


@dataclass(frozen=True)
class RegisteredProject:
    """One project identifier, its approved checkouts, and its scoped notes."""

    key: str
    roots: tuple[Path, ...]
    memory: ProjectMemory


def _directory(value: object) -> Path:
    """Return an existing canonical absolute directory; reject other input."""
    if (
        not isinstance(value, str)
        or not value.isprintable()
        or len(value.encode()) > 4096
    ):
        raise ValueError("Bounded project root required")
    path = Path(value)
    if (
        str(path) != value
        or not path.is_absolute()
        or path.resolve(strict=True) != path
        or not path.is_dir()
    ):
        raise ValueError("Canonical project root required")
    return path


def load_project_registry(
    path: Path,
    vault: Path,
    *,
    reserved: tuple[Path, ...] = (),
    revision: str | None = None,
) -> tuple[RegisteredProject, ...]:
    """Read protected assignments; unsafe input raises ValueError or OSError."""
    if path.is_relative_to(vault) or any(
        path.is_relative_to(item) for item in reserved
    ):
        raise ValueError("Independent private project registry required")
    raw = private_bytes(path, limit=65536)
    if revision is not None and sha256(raw).hexdigest() != revision:
        raise ValueError("Registry capture approval is no longer current")
    try:
        value = validate_json(json.loads(raw, object_pairs_hook=_pairs))
    except RecursionError as error:
        raise ValueError("Project registry nesting exceeded") from error
    if (
        not isinstance(value, dict)
        or set(value) != {"version", "purpose", "vault", "projects"}
        or type(value["version"]) is not int
        or value["version"] != 1
        or value["purpose"] != "work-memory-project-registry"
        or value["vault"] != str(vault)
        or not isinstance(value["projects"], dict)
        or len(value["projects"]) > 32
    ):
        raise ValueError("Closed project registry for the selected work vault required")
    seen: list[Path] = [vault, path, *reserved]
    profiles: list[RegisteredProject] = []
    root_count = 0
    for key, entry in value["projects"].items():
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", key)
            or not isinstance(entry, dict)
            or set(entry) != {"roots", "memory"}
            or not isinstance(entry["roots"], list)
            or not 1 <= len(entry["roots"]) <= 32
        ):
            raise ValueError(
                "Closed project entry with explicit checkout roots required"
            )
        roots = tuple(_directory(item) for item in entry["roots"])
        root_count += len(roots)
        if root_count > 128:
            raise ValueError("Project registry checkout limit exceeded")
        for root in roots:
            if any(
                root.is_relative_to(other) or other.is_relative_to(root)
                for other in seen
            ):
                raise ValueError(
                    "Checkout roots must be distinct and outside protected storage"
                )
            seen.append(root)
        memory = _project_memory(entry["memory"], key, allow_recall_only=True)
        if memory.article_directory is not None:
            articles = vault / memory.article_directory
            if articles.resolve() != articles or not articles.is_dir():
                raise ValueError("Canonical project article directory required")
        profiles.append(RegisteredProject(key, roots, memory))
    return tuple(profiles)


def _is_user_dir(path: Path) -> bool:
    """Return whether path is an existing non-symlink directory owned by this user."""
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()


def _read_small_user_file(path: Path, *, limit: int = 4096) -> str | None:
    """Read a bounded regular non-symlink file owned by this user, or return None."""
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_size > limit
        ):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            open_info = os.fstat(stream.fileno())
            if (
                open_info.st_dev != info.st_dev
                or open_info.st_ino != info.st_ino
                or open_info.st_uid != os.getuid()
            ):
                return None
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            return None
        return raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _overlaps_any(path: Path, roots: Sequence[Path]) -> bool:
    """Return whether path equals, is inside, or encloses any path in roots."""
    return any(path.is_relative_to(root) or root.is_relative_to(path) for root in roots)


def resolve_worktree_parent(
    directory: Path,
    allowed_roots: Sequence[Path],
    *,
    excluded: Sequence[Path] = (),
) -> tuple[Path, Path] | None:
    """Resolve a verified linked git worktree to (approved_root, worktree_root).

    Verification requires a bidirectional link owned by the current user between
    the worktree `.git` file and `<repo>/.git/worktrees/<entry>/gitdir`, with
    `commondir` pointing back to `<repo>/.git` and `<repo>` inside an approved
    root. Independent clones, spoofed `.git` files, symlinks, and overlaps with
    excluded paths return None.
    """
    if not directory.is_absolute() or _overlaps_any(directory, excluded):
        return None
    for depth, candidate in enumerate((directory, *directory.parents)):
        if depth >= 64 or candidate == candidate.parent:
            break
        if _overlaps_any(candidate, excluded):
            return None
        dotgit = candidate / ".git"
        try:
            info = dotgit.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode) or stat.S_ISDIR(info.st_mode):
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        text = _read_small_user_file(dotgit)
        if text is None or "\x00" in text or "\r" in text:
            return None
        lines = text.splitlines()
        if len(lines) != 1 or not lines[0].startswith("gitdir: "):
            return None
        raw_target = lines[0][8:].strip()
        if not raw_target or not raw_target.isprintable():
            return None
        target_path = Path(raw_target)
        if not target_path.is_absolute():
            target_path = candidate / target_path
        try:
            admin_dir = target_path.resolve(strict=True)
        except OSError:
            return None
        worktrees_dir = admin_dir.parent
        git_dir = worktrees_dir.parent
        if worktrees_dir.name != "worktrees" and "modules" in admin_dir.parts:
            # Submodule `.git` pointer inside an enclosing checkout or worktree.
            continue
        if (
            not _is_user_dir(admin_dir)
            or worktrees_dir.name != "worktrees"
            or git_dir.name != ".git"
            or not _is_user_dir(worktrees_dir)
            or not _is_user_dir(git_dir)
        ):
            return None
        repo_root = git_dir.parent
        if not _is_user_dir(repo_root):
            return None
        common_text = _read_small_user_file(admin_dir / "commondir")
        back_text = _read_small_user_file(admin_dir / "gitdir")
        if (
            common_text is None
            or back_text is None
            or "\x00" in common_text
            or "\x00" in back_text
            or "\r" in common_text
            or "\r" in back_text
        ):
            return None
        common_lines = common_text.splitlines()
        back_lines = back_text.splitlines()
        if len(common_lines) != 1 or len(back_lines) != 1:
            return None
        common_raw = common_lines[0].strip()
        back_raw = back_lines[0].strip()
        if not common_raw or not back_raw:
            return None
        common_path = Path(common_raw)
        if not common_path.is_absolute():
            common_path = admin_dir / common_path
        back_path = Path(back_raw)
        if not back_path.is_absolute():
            back_path = admin_dir / back_path
        try:
            if common_path.resolve(strict=True) != git_dir.resolve(
                strict=True
            ) or back_path.resolve(strict=True) != dotgit.resolve(strict=True):
                return None
            canonical_repo = repo_root.resolve(strict=True)
            canonical_worktree = candidate.resolve(strict=True)
        except OSError:
            return None
        if canonical_worktree != candidate or _overlaps_any(
            canonical_worktree, excluded
        ):
            return None
        matched = next(
            (root for root in allowed_roots if canonical_repo.is_relative_to(root)),
            None,
        )
        if matched is None:
            return None
        return matched, canonical_worktree
    return None


def resolve_project_checkout(
    projects: tuple[RegisteredProject, ...],
    directory: Path,
    *,
    allow_worktrees: bool = False,
    excluded: Sequence[Path] = (),
) -> tuple[RegisteredProject, Path, Path] | None:
    """Resolve directory to (project, registered_root, checkout_root) or None.

    Direct containment inside a registered root takes precedence. When
    allow_worktrees is True, a verified linked git worktree of an approved
    checkout resolves to that same project unless it overlaps excluded paths
    or another registered project's roots.
    """
    for project in projects:
        for root in project.roots:
            if directory.is_relative_to(root):
                return project, root, root
    if not allow_worktrees:
        return None
    all_roots = tuple(root for project in projects for root in project.roots)
    resolved = resolve_worktree_parent(directory, all_roots, excluded=excluded)
    if resolved is None:
        return None
    matched_root, worktree_root = resolved
    project = next(
        (item for item in projects if matched_root in item.roots),
        None,
    )
    if project is None:
        return None
    other_roots = tuple(
        root for item in projects if item != project for root in item.roots
    )
    if _overlaps_any(worktree_root, other_roots) or _overlaps_any(
        directory, other_roots
    ):
        return None
    return project, matched_root, worktree_root


def matching_project(
    projects: tuple[RegisteredProject, ...],
    directory: Path,
    *,
    allow_worktrees: bool = False,
    excluded: Sequence[Path] = (),
) -> RegisteredProject | None:
    """Resolve a canonical native directory against already validated roots."""
    resolved = resolve_project_checkout(
        projects,
        directory,
        allow_worktrees=allow_worktrees,
        excluded=excluded,
    )
    return None if resolved is None else resolved[0]


def selected_projects(
    path: Path,
    vault: Path,
    storage: tuple[Path, ...],
    catalog: Path | None,
    *,
    revision: str | None = None,
) -> tuple[RegisteredProject, ...]:
    """Load assignments outside launcher storage and the shared catalog."""
    projects = load_project_registry(path, vault, reserved=storage, revision=revision)
    if catalog is not None and any(
        catalog.is_relative_to(root) for p in projects for root in p.roots
    ):
        raise ValueError("Shared catalog must be outside every registered checkout")
    return projects


@dataclass(frozen=True)
class RegistrySelection:
    """Approved registry inputs shared by dedicated and ordinary OpenCode owners."""

    vault: Path
    project_registry: Path
    storage: tuple[Path, ...]
    actor_id: str
    environment: str
    shared_catalog: Path | None = None
    work_marker_root: Path | None = None
    allow_vault_search: bool = False
    personal_roots: tuple[Path, ...] = ()

    @classmethod
    def from_pilot(cls, selection: PilotSelection) -> RegistrySelection:
        """Project the existing protected selection; raise if it has no registry."""
        if selection.project_registry is None:
            raise ValueError("Explicit project registry required")
        return cls(
            selection.vault,
            selection.project_registry,
            (
                selection.release,
                selection.state,
                selection.runs,
                selection.native,
                selection.cache,
            ),
            selection.actor_id,
            selection.environment,
            selection.shared_catalog,
            selection.work_marker_root,
            selection.allow_vault_search,
        )

    def is_marked_location(self, directory: Path) -> bool:
        """Return whether directory belongs to the independently marked root."""
        return self.work_marker_root is not None and directory.is_relative_to(
            self.work_marker_root
        )


@dataclass(frozen=True)
class _Binding:
    birth: str
    directory: Path
    project: RegisteredProject | None


class ProjectRegistryAccess:
    """One observed binding per native birth for recall, search and scoped capture."""

    def __init__(
        self,
        selection: PilotSelection | RegistrySelection,
        current: Callable[[], None],
        capture: RegistryCaptureGrant | None = None,
        *,
        work_marker: bool = False,
        allow_worktrees: bool = False,
    ) -> None:
        """Bind protected selection and activation check; no registry I/O occurs."""
        if isinstance(selection, PilotSelection):
            selection = RegistrySelection.from_pilot(selection)
        self.selection = selection
        self.path = selection.project_registry
        self.capture = capture
        self._current = current
        self._work_marker = work_marker
        self._allow_worktrees = allow_worktrees and not work_marker
        self._bindings: dict[str, _Binding] = {}

    def _projects(self) -> tuple[RegisteredProject, ...]:
        selection = self.selection
        return selected_projects(
            self.path,
            selection.vault,
            selection.storage,
            selection.shared_catalog,
        )

    def _excluded_worktree_roots(self) -> tuple[Path, ...]:
        """Return protected roots that linked worktrees must never overlap."""
        excluded: list[Path] = [
            self.selection.vault,
            *self.selection.storage,
            *self.selection.personal_roots,
        ]
        if self.selection.work_marker_root is not None:
            excluded.append(self.selection.work_marker_root)
        return tuple(excluded)

    def _resolve_checkout(
        self, directory: Path
    ) -> tuple[RegisteredProject, Path, Path] | None:
        """Resolve directory to (project, registered_root, checkout_root)."""
        if self.selection.is_marked_location(directory) != self._work_marker:
            return None
        resolved = resolve_project_checkout(
            self._projects(),
            directory,
            allow_worktrees=self._allow_worktrees,
            excluded=self._excluded_worktree_roots(),
        )
        if resolved is None:
            return None
        project = resolved[0]
        if self._work_marker and self.selection.work_marker_root not in project.roots:
            return None
        return resolved

    def _project_for(self, directory: Path) -> RegisteredProject | None:
        """Select only the root kind allowed by this launch and current assignment."""
        resolved = self._resolve_checkout(directory)
        return None if resolved is None else resolved[0]

    def canonical_location(self, directory: Path) -> Path:
        """Return the registered parent root for a linked worktree, else directory."""
        if not self._allow_worktrees:
            return directory
        resolved = self._resolve_checkout(directory)
        if resolved is None:
            return directory
        _project, registered_root, checkout_root = resolved
        return registered_root if checkout_root != registered_root else directory

    def checkout_root(self, directory: Path) -> Path | None:
        """Return the active worktree or registered root for directory, if any."""
        resolved = self._resolve_checkout(directory)
        return None if resolved is None else resolved[2]

    def born(self, session: str, birth: str, data: dict[str, JSONValue]) -> None:
        """Pin an assignment before publishing an observed creation event.

        Forks/children or unreadable assignments do not acquire memory. This observer
        callback never contacts native APIs or takes the capture authority lock.
        """
        self._bindings.pop(session, None)
        location = data.get("location")
        if data.get("parentID") is not None or not isinstance(location, dict):
            return
        try:
            directory = _directory(location.get("directory"))
            project = self._project_for(directory)
        except (OSError, ValueError):
            return
        self._bindings[session] = _Binding(birth, directory, project)

    def resolve(
        self,
        native: NativeCapture,
        session: str,
        deadline: Deadline,
        *,
        location: str | None = None,
    ) -> RegisteredProject | None:
        """Verify an actual current root before resolving its original read profile.

        location is an optional additional check from the native recall hook, never
        a selector. Missing/moved/reassigned roots have no profile. Attestation or
        filesystem errors propagate before use of any note body.
        """
        self._current()
        if not 1 <= len(session.encode()) <= 256:
            raise CaptureDenied("Bounded native session selector required")
        native._available(deadline)
        birth, event = native._birth_event(session, deadline, require_birth=False)
        root = native._session(session, deadline)
        if root.get("parentID") is not None or root.get("agent") not in (
            "plan",
            "build",
        ):
            return None
        actual = root.get("location")
        if not isinstance(actual, dict) or set(actual) != {"directory"}:
            return None
        directory = _directory(actual["directory"])
        if location is not None and location != str(directory):
            return None
        profile = self._bound_project(session, birth, directory)
        if native._birth_event(session, deadline, require_birth=False) != (
            birth,
            event,
        ):
            return None
        return profile

    def _bound_project(
        self, session: str, birth: str, directory: Path
    ) -> RegisteredProject | None:
        """Recheck an observed birth against the current registry assignment."""
        binding = self._bindings.get(session)
        if (
            binding is None
            or binding.birth != birth
            or binding.project is None
            or (not self._allow_worktrees and binding.directory != directory)
        ):
            return None
        profile = self._project_for(directory)
        if profile is None or (profile.key, profile.memory) != (
            binding.project.key,
            binding.project.memory,
        ):
            return None
        return profile

    def can_capture(self, project: JSONValue) -> bool:
        """Return whether this project still matches the approved capture revision."""
        grant = self.capture
        return grant is not None and project == grant.project.key and grant.matches()

    def require_capture(self) -> RegistryCaptureGrant:
        """Return the current independent grant or raise CaptureDenied."""
        self._current()
        if self.capture is None:
            raise CaptureDenied("Explicit registry capture approval required")
        self.capture.require_current()
        return self.capture

    def capture_read(self, origin: NativeOrigin) -> ReadAccess:
        """Read scope for an already verified native origin in the capture project."""
        grant = self.require_capture()
        profile = self._bound_project(
            origin.root_id, origin.birth_id, _directory(origin.location)
        )
        if profile != grant.project or origin.actor_id != self.selection.actor_id:
            raise CaptureDenied("Current approved registry capture project required")
        return self._read_access(profile)

    def _read_access(self, profile: RegisteredProject) -> ReadAccess:
        """Build the exact read scope from the resolved profile, never caller input."""
        catalog = self.selection.shared_catalog
        return ReadAccess(
            self.selection.vault,
            "verified-work",
            PROFILE,
            routers=profile.memory.routers,
            lexical_roots=profile.memory.note_scope,
            note_scope=profile.memory.note_scope,
            article_directory=profile.memory.article_directory,
            shared_notes=load_shared_catalog(catalog, self.selection.vault)
            if catalog
            else (),
            allow_vault_search=self.selection.allow_vault_search,
        )

    def recall_scope(
        self,
        native: NativeCapture,
        command: dict[str, object],
        deadline: Deadline,
    ) -> dict[str, JSONValue]:
        """Return only current scope metadata to the authenticated recall bridge."""
        session, location = command.get("session_id"), command.get("location")
        if (
            set(command) != {"command", "session_id", "location"}
            or not isinstance(session, str)
            or not isinstance(location, str)
        ):
            raise CaptureDenied("Closed project recall selector required")
        profile = self.resolve(native, session, deadline, location=location)
        if profile is None:
            return {"status": "unassigned"}
        memory = profile.memory
        catalog = self.selection.shared_catalog
        return {
            "status": "selected",
            "routers": [
                {
                    "path": r.ref.path,
                    "selector": r.ref.selector,
                    "role": r.role,
                    "key": r.key,
                }
                for r in memory.routers
            ],
            "relevance": {
                "project": profile.key,
                "environment": self.selection.environment,
                "focus": list(memory.focus),
                "lexical_roots": list(memory.note_scope),
                "notes_only": True,
                **({"shared_catalog": str(catalog)} if catalog is not None else {}),
            },
        }

    def client_read(
        self,
        native: NativeCapture,
        session: str,
        command: str,
        query: object,
        deadline: Deadline,
    ) -> dict[str, JSONValue]:
        """Handle ordered registry status or search; no capture/review authority."""
        if command not in ("read-state", "vault-search"):
            return {"status": "capture-authority-unavailable"}
        profile = self.resolve(native, session, deadline)
        allow_search = self.selection.allow_vault_search and profile is not None
        if command == "read-state":
            return {
                "routing": "protected-read",
                "capture": False,
                "paused": True,
                "project": profile.key if profile else None,
                "vault_search": allow_search,
            }
        if not allow_search or profile is None:
            return {"status": "vault-search-disabled"}
        return search_work_vault(self._read_access(profile), query, deadline)
