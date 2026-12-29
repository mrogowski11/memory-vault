"""Shared bounded evidence and logical ownership, without capture stage policy."""

import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Literal

from ..capture_authority import CaptureAuthority, SealedProposal
from .recall import Citation, NoteRef, ReadAccess, _Index

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_SECRET = re.compile(
    r"(?i)(?:password|api[-_ ]?key|secret|credential|authorization|token)\s*[:=]"
    r"|bearer\s+\S+|\bAKIA[A-Z0-9]{16}\b|-----BEGIN .*PRIVATE KEY"
)


@dataclass(frozen=True)
class Evidence:
    """Concise durable text, optional exact citation and explicit evidence role.

    Citations require exact source revision/range/quote checks. Uncited text is
    a supplied observation or interpretation, never proof of a parent's action.
    """

    text: str
    citation: Citation | None = None
    role: Literal["observation", "source", "interpretation"] = "observation"


def _text(value: object, limit: int, *, multiline: bool = False) -> bool:
    """Check safe UTF-8 prose within limit bytes; multiline permits LF only."""
    if not isinstance(value, str):
        return False
    # A multiline quote is indented at each LF. Other line separators could
    # bypass that indentation when readers use splitlines().
    line_breaks = "\v\f\x1c\x1d\x1e\x85\u2028\u2029" if multiline else "\n"
    try:
        return bool(
            value.strip()
            and len(value.encode("utf-8")) <= limit
            and not any(c in value for c in line_breaks)
            and not any(c in value for c in ("\r", "\x00", "<!--", "-->"))
            and not _SECRET.search(value)
        )
    except UnicodeError:
        return False


def _reference(path: str) -> bool:
    """Return whether path is canonical qualified Markdown; no I/O or raises."""
    relative = PurePosixPath(path)
    return bool(
        not relative.is_absolute()
        and str(relative) == path
        and len(relative.parts) >= 2
        and relative.parts[0] in ("raw", "dev", "wiki")
        and relative.suffix == ".md"
        and ".." not in relative.parts
        and not any(c in path for c in ("\\", "[[", "]]", "#", "|"))
    )


def _valid_evidence(evidence: object, *, multiline: bool = False) -> bool:
    """Check bounded evidence shape, IDs and ranges; multiline permits LF in quotes."""
    if type(evidence) is not tuple or not 1 <= len(evidence) <= 5:
        return False
    for item in evidence:
        if not isinstance(item, Evidence) or not _text(
            item.text, 1024, multiline=multiline
        ):
            return False
        if item.role not in ("source", "observation", "interpretation"):
            return False
        citation = item.citation
        if citation is None:
            if item.role == "source":
                return False
        elif not (
            isinstance(citation, Citation)
            and isinstance(citation.ref, NoteRef)
            and _text(citation.ref.path, 4096)
            and _reference(citation.ref.path)
            and isinstance(citation.ref.selector, str)
            and len(citation.ref.selector) <= 1024
            and not any(c in citation.ref.selector for c in ("\n", "\r", "\x00", "]]"))
            and type(citation.start_line) is int
            and type(citation.end_line) is int
            and 1 <= citation.start_line <= citation.end_line
            and isinstance(citation.revision, str)
            and re.fullmatch(r"[a-f0-9]{64}", citation.revision)
        ):
            return False
    return True


def _materialize_evidence(
    access: ReadAccess, evidence: tuple[Evidence, ...]
) -> tuple[str, ...]:
    """Resolve evidence in access; return durable list items; ValueError if unsupported.

    Exact quote, revision and inclusive range are checked with the shared index.
    OSError propagates. Uncited observations/interpretations stay labelled.
    """
    paths = tuple(item.citation.ref.path for item in evidence if item.citation)
    index = _Index(access, exact_paths=paths) if paths else None
    lines: list[str] = []
    for item in evidence:
        citation = item.citation
        if citation is None:
            lines.append(_evidence_item(item, ""))
            continue
        assert index is not None
        ref = citation.ref
        if ref.path not in index.paths:
            raise ValueError("Missing or unsafe evidence")
        doc = index.load(ref.path)
        if doc is None or doc.revision != citation.revision:
            raise ValueError("Stale or malformed evidence")
        selected = index.range(doc, ref)
        if selected is None or not (
            selected[0] <= citation.start_line <= citation.end_line <= selected[1]
        ):
            raise ValueError("Evidence range outside source")
        quoted = "\n".join(
            doc.text.splitlines()[citation.start_line - 1 : citation.end_line]
        )
        if item.text not in quoted:
            raise ValueError("Evidence quote unsupported by source")
        selector = "#" + ref.selector if ref.selector else ""
        source = (
            f" [[{ref.path.removesuffix('.md')}{selector}]] "
            f"lines {citation.start_line}-{citation.end_line}, "
            f"sha256 {citation.revision}"
        )
        lines.append(_evidence_item(item, source))
    return tuple(lines)


def _evidence_item(item: Evidence, source: str) -> str:
    """Render validated evidence and its citation suffix as one Markdown list item."""
    text = item.text
    if "\n" in text:
        # Prefix each line so excerpts cannot become headings, tasks or links.
        longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
        fence = "`" * max(3, longest + 1)
        literal = "\n".join("  " + line for line in text.split("\n"))
        return f"- {item.role}:{source}\n\n  {fence}\n{literal}\n  {fence}"
    if "[[" in text or "]]" in text:
        delimiter = "`" * (
            max((len(m) for m in re.findall(r"`+", text)), default=0) + 1
        )
        text = f"{delimiter} {text} {delimiter}"
    return f"- {item.role}: {text}{source}"


def _safe_metadata(value: object) -> bool:
    """Check parsed metadata recursively for unsafe keys/scalars; return validity.

    Shared parser freezes nested mappings as tuple pairs. Bounds prevent recursive
    expansion; no private input is echoed. No schema or authority is inferred.
    """
    pending: list[tuple[object, int]] = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > 16 or count > 4096:
            return False
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str) or _SECRET.search(key + "="):
                    return False
                pending.append((child, depth + 1))
        elif isinstance(item, (tuple, list)):
            for child in item:
                if (
                    isinstance(child, tuple)
                    and len(child) == 2
                    and isinstance(child[0], str)
                ):
                    if _SECRET.search(child[0] + "="):
                        return False
                pending.append((child, depth + 1))
        elif isinstance(item, str) and (_SECRET.search(item) or "\x00" in item):
            return False
    return True


def _origin_owner(authority: CaptureAuthority, sealed: SealedProposal) -> str | None:
    """Return trusted actor/original-project digest, or None for unknown ownership.

    CaptureDenied rejects unknown sealed provenance. Native chat/worker lifetimes
    are excluded. The digest is ownership context, not a signature or grant.
    """
    origin = authority.origin_receipt(sealed).origin
    if not origin.actor_id:
        return None
    identity = json.dumps(
        ("work-memory-owner-v1", origin.actor_id, origin.location),
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return sha256(identity.encode()).hexdigest()
