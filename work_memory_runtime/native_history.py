"""Bounds and projects native history. The observer owns identity and authority."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from typing import TYPE_CHECKING
from urllib.parse import quote, urlencode

from .capture_authority import CaptureDenied
from .support import Deadline, JSONValue

if TYPE_CHECKING:
    from .native_capture import (
        NativeCapture,
        NativeMessage,
        NativeRoot,
        RootDelta,
        _Root,
    )

RESPONSE_LIMIT_ERROR = "Loopback response exceeds size limit"
MAX_PAGES = 24
MAX_BATCHES = 4
# The escaped evidence must leave room for the fixed 8 KiB analysis envelope.
BATCH_BYTES = 3500


class HistoryLimit(CaptureDenied):
    """Native history could not be safely read within its bounds."""


@dataclass(frozen=True)
class Coverage:
    """One bounded batch, with omitted evidence counted across this boundary."""

    batch: int
    total: int
    omitted: int


def registration_boundary(read: Callable[[str], JSONValue]) -> str | None:
    """Find a completed boundary through bounded native configuration-only rows.

    Never skip work, synthetic notifications, compaction, or unknown metadata.
    Replay only endpoint-issued cursors; read one row at a time to avoid loading
    large transcripts while registering a previously completed chat.
    """
    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(MAX_PAGES):
        page = read(
            urlencode(
                {"limit": 1, **({"cursor": cursor} if cursor else {"order": "desc"})}
            )
        )
        rows = page.get("data") if isinstance(page, dict) else None
        cursors = page.get("cursor") if isinstance(page, dict) else None
        if not isinstance(rows, list) or len(rows) > 1 or not isinstance(cursors, dict):
            raise CaptureDenied("Malformed native registration page")
        if not rows:
            if cursor is None and all(v is None for v in cursors.values()):
                return None
            raise CaptureDenied("Unverified empty native registration page")
        row = rows[0]
        if not isinstance(row, dict):
            raise CaptureDenied("Malformed native registration row")
        identity = row.get("id")
        if (
            not isinstance(identity, str)
            or not identity
            or len(identity.encode()) > 256
        ):
            raise CaptureDenied("Bounded native text required")
        if row.get("type") == "idle":
            return identity
        metadata = row.get("metadata")
        if row.get("type") not in (
            "agent-switched",
            "model-switched",
            "location-switched",
        ) and not (
            row.get("type") == "system"
            and isinstance(metadata, dict)
            and metadata.get("notice") == "instructions"
        ):
            raise CaptureDenied(
                "Register only at an empty or completed native boundary"
            )
        next_cursor = cursors.get("next")
        if next_cursor is None:
            return None
        if (
            not isinstance(next_cursor, str)
            or not next_cursor
            or len(next_cursor) > 1024
            or next_cursor in seen
        ):
            raise CaptureDenied("Unverified native registration cursor")
        seen.add(next_cursor)
        cursor = next_cursor
    raise HistoryLimit("Native registration metadata limit exceeded")


def completed_window(
    messages: list[dict[str, JSONValue]],
    after: str | None,
    continuity: bool = False,
    *,
    require_plan_or_build: bool = False,
) -> tuple[str, list[dict[str, JSONValue]]] | None:
    """Return completed input after the boundary; reject unverified implicit agents."""
    start = 0
    if after is not None:
        index = next(
            (
                i
                for i, row in enumerate(messages)
                if row.get("id") == after
                and (
                    row.get("type") == "idle"
                    or continuity
                    and row.get("type") == "compaction"
                    and row.get("status") == "completed"
                    and row.get("native") is None
                )
            ),
            None,
        )
        if index is None:
            raise CaptureDenied("Root delta gap: observed boundary missing")
        start = index + 1
    end = next(
        (
            i
            for i in range(len(messages) - 1, start - 1, -1)
            if messages[i].get("type") == "idle"
        ),
        None,
    )
    if end is None:
        return None
    boundary = messages[end].get("id")
    if not isinstance(boundary, str) or not boundary or len(boundary.encode()) > 256:
        raise CaptureDenied("Bounded native text required")
    complete = messages[start : end + 1]
    if any(row.get("type") == "compaction" for row in complete):
        raise CaptureDenied("Root delta gap: compaction boundary unsupported")
    selected: list[dict[str, JSONValue]] = []
    group: list[dict[str, JSONValue]] = []
    for row in complete:
        if row.get("type") != "idle":
            group.append(row)
            continue
        if row.get("outcome") != "succeeded":
            raise CaptureDenied("Root delta gap: unsuccessful native turn")
        if any(m.get("type") == "user" for m in group):
            if require_plan_or_build:
                replies = [m for m in group if m.get("type") == "assistant"]
                if not replies or any(
                    m.get("agent") not in ("plan", "build") for m in replies
                ):
                    raise CaptureDenied(
                        "Default-agent turn did not resolve to Plan or Build"
                    )
            for message in group:
                if message.get("type") == "user":
                    if message.get("files"):
                        raise CaptureDenied("Root delta attachments unsupported")
                    selected.append(message)
                elif message.get("type") == "assistant":
                    if message.get("error"):
                        raise CaptureDenied("Root delta failed assistant")
                    selected.append(message)
        group.clear()
    return boundary, selected


def paged_window(
    read: Callable[[str], JSONValue], after: str | None
) -> list[dict[str, JSONValue]]:
    """Read bounded newest-first pages through the known boundary or actual start.

    Only opaque cursors returned by the selected native endpoint are replayed.
    Missing continuity and unreadable single rows fail closed.
    """
    messages: list[dict[str, JSONValue]] = []
    ids: set[str] = set()
    cursors: set[str] = set()
    cursor: str | None = None
    limit = 6
    for _ in range(MAX_PAGES):
        try:
            page = read(
                urlencode(
                    {
                        "limit": limit,
                        **({"cursor": cursor} if cursor else {"order": "desc"}),
                    }
                )
            )
        except ValueError as error:
            if str(error) != RESPONSE_LIMIT_ERROR:
                raise
            if limit == 1:
                raise HistoryLimit(
                    "A native history row exceeds the read limit"
                ) from error
            limit = max(1, limit // 2)
            continue
        rows = page.get("data") if isinstance(page, dict) else None
        cursors_obj = page.get("cursor") if isinstance(page, dict) else None
        if (
            not isinstance(rows, list)
            or len(rows) > limit
            or not isinstance(cursors_obj, dict)
        ):
            raise CaptureDenied("Malformed native history page")
        if not rows:
            if after is None:
                return list(reversed(messages))
            break
        for row in rows:
            identity = row.get("id") if isinstance(row, dict) else None
            if (
                not isinstance(row, dict)
                or not isinstance(identity, str)
                or not identity
                or identity in ids
            ):
                raise CaptureDenied("Repeated or malformed native history row")
            ids.add(identity)
            messages.append(row)
            if identity == after:
                return list(reversed(messages))
        next_cursor = cursors_obj.get("next")
        if (
            not isinstance(next_cursor, str)
            or not next_cursor
            or len(next_cursor) > 1024
            or next_cursor in cursors
        ):
            raise CaptureDenied("Unverified native history continuation")
        cursors.add(next_cursor)
        cursor = next_cursor
    raise HistoryLimit("Native history window exceeds the page budget")


def _batch_cost(row: dict[str, JSONValue]) -> int:
    """Measure the double-escaped JSON row plus fixed worker envelope overhead."""
    return len(json.dumps(json.dumps(row, ensure_ascii=True)).encode()) + 192


def _visible_tail(row: dict[str, JSONValue]) -> dict[str, JSONValue] | None:
    """Retain complete, verbatim trailing paragraphs from an oversized reply."""
    content = row.get("content")
    if not isinstance(content, list):
        return None
    selected: list[JSONValue] = []
    for part in reversed(content[-4:]):
        if not isinstance(part, dict) or not isinstance(text := part.get("text"), str):
            continue
        for paragraph in reversed(text.rsplit("\n\n", 8)):
            if not paragraph.strip():
                continue
            candidate: list[JSONValue] = [
                {"type": "text", "text": paragraph},
                *selected,
            ]
            if _batch_cost({**row, "content": candidate}) <= BATCH_BYTES:
                selected = candidate
            else:
                return {**row, "content": selected} if selected else None
    return {**row, "content": selected} if selected else None


def bounded_batches(
    messages: list[dict[str, JSONValue]],
) -> tuple[tuple[tuple[dict[str, JSONValue], ...], ...], int]:
    """Keep exact visible text associated with native IDs, omitting tool bodies.

    Returned counts make omitted evidence explicit; no truncated text is treated
    as a verified whole statement. Empty batches can still record partial coverage.
    """
    batches: list[list[dict[str, JSONValue]]] = [[]]
    size = omitted = 0
    for message in messages:
        projected = {k: message[k] for k in ("id", "type", "time") if k in message}
        if message.get("type") == "user":
            projected["text"] = message.get("text")
        else:
            content = message.get("content")
            if not isinstance(content, list) or not all(
                isinstance(p, dict) for p in content
            ):
                raise CaptureDenied("Malformed native assistant evidence")
            parts: list[JSONValue] = [
                p for p in content if isinstance(p, dict) and p.get("type") == "text"
            ]
            omitted += sum(
                isinstance(p, dict) and p.get("type") == "tool" for p in content
            )
            if not parts:
                continue
            projected["content"] = parts
        cost = _batch_cost(projected)
        shortened = cost > BATCH_BYTES
        if shortened:
            omitted += 1
            tail = _visible_tail(projected)
            if tail is None:
                continue
            projected, cost = tail, _batch_cost(tail)
        if size + cost > BATCH_BYTES:
            if len(batches) == MAX_BATCHES:
                omitted += not shortened
                continue
            batches.append([])
            size = 0
        batches[-1].append(projected)
        size += cost
    return tuple(tuple(batch) for batch in batches), omitted


def paged_delta(
    observer: NativeCapture,
    root: NativeRoot,
    item: _Root,
    deadline: Deadline,
    after: str | None,
) -> RootDelta | None:
    """Read authenticated pages; compaction and incomplete boundaries deny."""
    path = f"/api/session/{quote(item.session_id, safe='')}/message?"
    messages = paged_window(
        lambda query: observer._api(path + query, deadline, envelope=True), after
    )
    if any(row.get("type") == "compaction" for row in messages):
        raise CaptureDenied("Paged delta across compaction unsupported")
    completed = completed_window(
        messages, after, require_plan_or_build=item.implicit_agent
    )
    if completed is None:
        return None
    through, evidence = completed
    return partial_delta(observer, root, item, deadline, after, through, evidence)


def partial_delta(
    observer: NativeCapture,
    root: NativeRoot,
    item: _Root,
    deadline: Deadline,
    after: str | None,
    through: str,
    evidence: list[dict[str, JSONValue]],
) -> RootDelta:
    """Issue the first short batch without claiming full evidence."""
    from .native_capture import _object, _timestamp

    if not evidence:
        # A complete paged read can end at an idle boundary with no user input.
        return issue_delta(observer, root, item, deadline, after, through, ())
    for value in evidence:
        if value.get("type") == "assistant":
            _timestamp(_object(value.get("time")).get("completed"))
    groups, omitted = bounded_batches(evidence)
    batches = tuple(
        tuple(observer._message(value) for value in group) for group in groups
    )
    observer._batches[root.token] = after, through, batches, omitted
    return issue_delta(
        observer,
        root,
        item,
        deadline,
        after,
        through,
        batches[0],
        Coverage(1, len(batches), omitted),
    )


def issue_delta(
    observer: NativeCapture,
    root: NativeRoot,
    item: _Root,
    deadline: Deadline,
    after: str | None,
    through: str,
    selected: tuple[NativeMessage, ...],
    coverage: Coverage | None = None,
) -> RootDelta:
    """Bind current evidence and coverage to the observer's opaque cursor."""
    from .native_capture import DeltaCursor, RootDelta, _canonical

    observer._root(root, deadline)
    cursor = DeltaCursor(secrets.token_urlsafe(32))
    observer._cursors[cursor.token] = root.token, through
    identity = sha256(
        _canonical(
            {
                "incarnation": item.incarnation,
                "after": after,
                "through": through,
                "messages": [m.canonical for m in selected],
                **(
                    {"coverage": [coverage.batch, coverage.total, coverage.omitted]}
                    if coverage
                    else {}
                ),
            }
        ).encode()
    ).hexdigest()
    delta = RootDelta(
        item.session_id,
        item.incarnation,
        item.location,
        item.scope,
        after,
        through,
        selected,
        cursor,
        identity,
        coverage,
    )
    observer._deltas[cursor.token] = delta
    return delta
