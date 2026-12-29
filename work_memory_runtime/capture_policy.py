"""Protected capture inputs, separate from native session and worker identity."""

import json
import re
from dataclasses import dataclass
from datetime import date
from hashlib import sha256
from pathlib import Path
from typing import cast

from .background import _pairs
from .capture_authority import CaptureAuthority, CaptureDenied, RootMode
from .deployment_config import (
    PilotSelection,
    _memory_note,
    load_shared_catalog,
    private_bytes,
)
from .memory.recall import TaskFacts
from .project_registry import (
    RegisteredProject,
    RegistrySelection,
    resolve_worktree_parent,
    selected_projects,
)
from .support import JSONValue


@dataclass(frozen=True)
class AutomaticCapturePolicy:
    """Independently pinned host purpose, mode, and typed note targets."""

    config: Path
    revision: str

    def selection(self, vault: Path) -> tuple[RootMode, tuple[tuple[str, str], ...]]:
        """Read mode and targets; unsafe, changed, or malformed policy raises."""
        if self.config.is_relative_to(vault):
            raise CaptureDenied("Protected independent capture policy required")
        raw = private_bytes(self.config, limit=8192)
        if sha256(raw).hexdigest() != self.revision:
            raise CaptureDenied("Current capture purpose policy unverified")
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (
            not isinstance(value, dict)
            or set(value) != {"version", "purpose", "mode", "targets"}
            or type(value["version"]) is not int
            or value["version"] != 1
            or value["purpose"] != "evidenced-memory"
            or value["mode"] not in ("work-plan", "work-build")
            or not isinstance(value["targets"], list)
            or not 1 <= len(value["targets"]) <= 5
        ):
            raise CaptureDenied("Explicit current evidenced-memory policy required")
        targets: list[tuple[str, str]] = []
        for item in value["targets"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"kind", "destination"}
                or item["kind"]
                not in ("daily", "preference-v1", "observation-v1", "project-v1")
                or not isinstance(item["destination"], str)
            ):
                raise CaptureDenied("Closed host domain target required")
            targets.append((item["kind"], item["destination"]))
        if len({target for _kind, target in targets}) != len(targets):
            raise CaptureDenied("Distinct host targets required")
        return cast(RootMode, value["mode"]), tuple(targets)


@dataclass(frozen=True)
class RegistryCaptureGrant:
    """One independently approved registry project, without a session grant."""

    project: RegisteredProject
    registry: Path
    revision: str
    preference: str | None = None

    @property
    def destinations(self) -> tuple[str, ...]:
        """Return the approval's exact destinations, before resolving the host day."""
        return (
            *self.project.memory.require_capture_targets(),
            "dev/daily/YYYY-MM-DD.md",
            *((self.preference,) if self.preference is not None else ()),
        )

    def matches(self) -> bool:
        """Check current protected registry bytes against the approved revision."""
        return (
            sha256(private_bytes(self.registry, limit=65536)).hexdigest()
            == self.revision
        )

    def require_current(self) -> None:
        """Raise CaptureDenied if the registry approval or its roots changed."""
        try:
            current = self.matches() and all(
                root.resolve(strict=True) == root and root.is_dir()
                for root in self.project.roots
            )
        except (OSError, ValueError) as error:
            raise CaptureDenied("Registry capture approval is unavailable") from error
        if not current:
            raise CaptureDenied("Registry capture approval is no longer current")

    def require_preference(
        self, destination: str, scope: TaskFacts, environment: str
    ) -> None:
        """Reject preference writes outside this exact target and task scope."""
        if (
            destination != self.preference
            or scope.project != self.project.key
            or scope.environment not in ("", environment)
        ):
            raise CaptureDenied("Preference outside approved destination or scope")

    def require_scope(
        self,
        *,
        location: str,
        destinations: tuple[str, ...],
        mode: RootMode,
        day: date,
        allow_worktrees: bool = False,
        excluded: tuple[Path, ...] = (),
    ) -> None:
        """Validate checkout, mode and note paths; invalid scopes or paths raise."""
        checkout = Path(location)
        permitted = set(self.destinations)
        permitted.remove("dev/daily/YYYY-MM-DD.md")
        permitted.add(f"dev/daily/{day.isoformat()}.md")
        canonical = checkout.resolve(strict=True) == checkout and checkout.is_dir()
        in_scope = canonical and (
            any(checkout.is_relative_to(root) for root in self.project.roots)
            or (
                allow_worktrees
                and resolve_worktree_parent(
                    checkout, self.project.roots, excluded=excluded
                )
                is not None
            )
        )
        if (
            not in_scope
            or mode != "work-plan"
            or not destinations
            or not set(destinations) <= permitted
        ):
            raise CaptureDenied("Scope outside approved registry capture grant")


def registry_capture_grant(
    selection: PilotSelection | RegistrySelection, value: JSONValue
) -> RegistryCaptureGrant:
    """Decode one exact registry approval; absent, stale or invalid inputs deny."""
    if isinstance(selection, PilotSelection):
        selection = RegistrySelection.from_pilot(selection)
    registry = selection.project_registry
    if not isinstance(value, dict) or set(value) - {"preference"} != {
        "project",
        "registry_revision",
    }:
        raise ValueError("Explicit registry capture approval required")
    project, revision = value["project"], value["registry_revision"]
    if (
        not isinstance(project, str)
        or not isinstance(revision, str)
        or not re.fullmatch(r"[a-f0-9]{64}", revision)
    ):
        raise ValueError("Exact registry capture project and revision required")
    profiles = selected_projects(
        registry,
        selection.vault,
        selection.storage,
        selection.shared_catalog,
        revision=revision,
    )
    selected = next((item for item in profiles if item.key == project), None)
    if selected is None:
        raise ValueError("Capture project is not registered")
    selected.memory.require_capture_targets()
    preference = None
    if "preference" in value:
        preference = _memory_note(value["preference"])
        shared = (
            load_shared_catalog(selection.shared_catalog, selection.vault)
            if selection.shared_catalog is not None
            else ()
        )
        if (
            not preference.startswith("wiki/concepts/")
            or CaptureAuthority._protected(preference)
            or preference not in selected.memory.recall_notes
            or preference == selected.memory.findings
            or preference in shared
            or any(
                preference in item.memory.note_scope
                for item in profiles
                if item != selected
            )
        ):
            raise ValueError("Distinct project-only preference destination required")
    return RegistryCaptureGrant(selected, registry, revision, preference)
