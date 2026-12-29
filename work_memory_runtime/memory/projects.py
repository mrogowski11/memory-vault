"""Single-note current project state, separate from immutable daily history."""

import json
import re
from dataclasses import asdict, dataclass
from datetime import date, datetime
from hashlib import sha256
from typing import Literal, TypedDict

from ..capture_authority import CaptureAuthority, CaptureDenied, ExecutionBinding
from .capture import _sections
from .common import _ID, Evidence, _origin_owner, _text, _valid_evidence
from .publication import (
    CaptureResult,
    FileReceipt,
    NoteUpdate,
    Publication,
    PublicationBinding,
    _managed,
    _result,
    bind_publication,
    publication_payload,
    publish,
)
from .recall import Citation, NoteRef, ReadAccess, _Index

ProjectKind = Literal["goal", "constraint", "decision", "blocker", "next-step"]


@dataclass(frozen=True)
class ProjectField:
    """One scoped field with supporting evidence, event time and actual check time.

    Supported fields require an exact cited source containing text. Proposed and
    disputed fields are not current supported state. verified_at is supplied only
    after a host-observed check, never inferred from editing or model confidence.
    replaces names the exact prior supported text, not permission to alter decisions.
    """

    field_id: str
    kind: ProjectKind
    text: str
    evidence: Evidence
    evidenced_at: datetime
    verified_at: datetime | None = None
    confirmation: Literal["supported", "proposed", "disputed"] = "supported"
    replaces: str | None = None


@dataclass(frozen=True)
class ProjectUpdate:
    """Bounded typed delta, not a complete replacement of existing project state.

    change_id is stable; title names the justified host-selected project record.
    fields describe supported or explicitly provisional changes. No task completion,
    user ownership, external status recheck or multi-note application is implied.
    """

    change_id: str
    title: str
    fields: tuple[ProjectField, ...]


@dataclass(frozen=True)
class ProjectVerification:
    """Host-issued actual check bound to exact field/evidence/time, not confidence.

    field names the exact checked update. checked_at is the independently observed
    check time; decision_accepted is true only for an observed accepted decision.
    evidenced_at optionally attests the independently established event time,
    not a copied worker date or the time the host checked an older source.
    Workers never supply these receipts. Normal host trust, not a sandbox/signature.
    """

    field: ProjectField
    checked_at: datetime
    decision_accepted: bool = False
    evidenced_at: datetime | None = None


@dataclass(frozen=True)
class ProjectBinding:
    """Host-only fixed publication context; workers cannot construct administration."""

    publication: PublicationBinding
    history: FileReceipt | None = None
    verifications: tuple[ProjectVerification, ...] = ()


class _History(TypedDict):
    """Persisted historical application reference, never a new saved receipt."""

    path: str
    revision: str
    ids: list[str]


class _ProjectState(TypedDict):
    """Internal validated state codec, not worker administration."""

    schema: str
    title: str
    created_at: str
    edited_at: str
    change_id: str
    payload: str
    fields: list[dict[str, object]]
    history: list[_History]


def _time(value: object) -> bool:
    """Return whether value is an aware datetime; no I/O or exceptions."""
    return isinstance(value, datetime) and value.utcoffset() is not None


def _verify(
    change: ProjectUpdate,
    verifications: tuple[ProjectVerification, ...],
    at: datetime,
) -> None:
    """Validate receipts against exact fields/time; ValueError rejects assertions."""
    if type(verifications) is not tuple or len(verifications) > 5:
        raise ValueError("Invalid host project verification")
    for receipt in verifications:
        if not (
            isinstance(receipt, ProjectVerification)
            and receipt.field in change.fields
            and _time(receipt.checked_at)
            and receipt.checked_at <= at
            and type(receipt.decision_accepted) is bool
            and receipt.field.confirmation == "supported"
            and receipt.checked_at >= receipt.field.evidenced_at
            and receipt.checked_at == receipt.field.verified_at
            and (
                receipt.evidenced_at is None
                or (
                    _time(receipt.evidenced_at)
                    and receipt.evidenced_at == receipt.field.evidenced_at
                )
            )
        ):
            raise ValueError("Invalid host project verification")
    for field in change.fields:
        matches = [r for r in verifications if r.field == field]
        if len(matches) > 1 or (field.verified_at is not None and len(matches) != 1):
            raise ValueError("Project verification requires an exact host receipt")
        if (
            field.kind == "decision"
            and field.confirmation == "supported"
            and not (len(matches) == 1 and matches[0].decision_accepted)
        ):
            raise ValueError("Supported decision requires host acceptance confirmation")
        if field.confirmation == "supported" and not (
            re.findall(r"(?<!\S)Evidence time: (\S+)\.(?=\s|$)", field.evidence.text)
            == [field.evidenced_at.isoformat()]
            or any(r.evidenced_at == field.evidenced_at for r in matches)
        ):
            raise ValueError(
                "Project event time requires dated source or exact host support"
            )


def _field_data(field: ProjectField) -> dict[str, object]:
    """Validate field; return JSON-compatible data; ValueError rejects bad meaning."""
    if not (
        isinstance(field, ProjectField)
        and isinstance(field.field_id, str)
        and _ID.fullmatch(field.field_id)
        and field.kind in ("goal", "constraint", "decision", "blocker", "next-step")
        and _text(field.text, 512)
        and _valid_evidence((field.evidence,))
        and _time(field.evidenced_at)
        and (field.verified_at is None or _time(field.verified_at))
        and field.confirmation in ("supported", "proposed", "disputed")
        and (field.replaces is None or _text(field.replaces, 512))
    ):
        raise ValueError("Invalid project field")
    if field.confirmation == "supported":
        if field.evidence.role != "source" or field.text not in field.evidence.text:
            raise ValueError("Supported project field requires exact source support")
    elif field.verified_at is not None:
        raise ValueError("Provisional project field cannot claim verification")
    if field.verified_at is not None and field.verified_at < field.evidenced_at:
        raise ValueError("Verification predates evidence")
    return {
        **asdict(field),
        "evidenced_at": field.evidenced_at.isoformat(),
        "verified_at": field.verified_at.isoformat() if field.verified_at else None,
    }


def project_publication(
    change: ProjectUpdate, *, history: FileReceipt | None = None
) -> Publication:
    """Return canonical evidenced envelope for the actual completed host proposal.

    change is an untrusted typed delta. ValueError rejects unsafe shape/meaning;
    no I/O, writes, confirmation issuance or capture authority is provided here.
    """
    if not (
        isinstance(change, ProjectUpdate)
        and isinstance(change.change_id, str)
        and _ID.fullmatch(change.change_id)
        and _text(change.title, 128)
        and type(change.fields) is tuple
        and 1 <= len(change.fields) <= 5
    ):
        raise ValueError("Invalid project update")
    fields = [_field_data(field) for field in change.fields]
    if len({f.field_id for f in change.fields}) != len(fields):
        raise ValueError("Duplicate project field")
    if history is not None and not (
        isinstance(history, FileReceipt)
        and isinstance(history.ref, NoteRef)
        and not history.ref.selector
        and _text(history.ref.path, 4096)
        and isinstance(history.new_revision, str)
        and re.fullmatch(r"[a-f0-9]{64}", history.new_revision)
        and type(history.activity_ids) is tuple
        and 1 <= len(history.activity_ids) <= 5
        and all(isinstance(i, str) and _ID.fullmatch(i) for i in history.activity_ids)
    ):
        raise ValueError("Invalid applied history receipt")
    return Publication(
        change.change_id,
        json.dumps(
            {
                "schema": "project-update-v1",
                "title": change.title,
                "fields": fields,
                "history": asdict(history) if history else None,
            },
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ),
        tuple(field.evidence for field in change.fields),
    )


def bind_project_update(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    change: ProjectUpdate,
    *,
    destination: NoteRef,
    recorded_at: datetime,
    execution_id: str,
    history: FileReceipt | None = None,
    verifications: tuple[ProjectVerification, ...] = (),
) -> ProjectBinding:
    """Seal change on one exact host-configured project destination without writes.

    authority/source/access/execution_id are verified host context. recorded_at is
    editing time, not evidence verification. Returns fixed in-memory binding.
    ValueError/CaptureDenied reject admission; OSError/UnicodeError propagate.
    """
    publication = project_publication(change, history=history)
    _admit_project(change, destination, recorded_at)
    context = bind_publication(
        authority,
        source,
        access,
        publication,
        destination=destination,
        recorded_at=recorded_at,
        execution_id=execution_id,
    )
    authority.read_publication_receipt(context.sealed)
    _verify(change, verifications, recorded_at)
    if history is not None:
        _check_history(context, history)
    return ProjectBinding(context, history, verifications)


def _admit_project(
    change: ProjectUpdate, destination: NoteRef, recorded_at: datetime
) -> None:
    """Check exact project placement/event dates; return None; ValueError rejects."""
    if not (
        isinstance(destination, NoteRef)
        and _text(destination.path, 4096)
        and destination.path.startswith("dev/projects/")
    ):
        raise ValueError("Project record must be a host-selected project destination")
    if not _time(recorded_at) or any(
        f.evidenced_at > recorded_at
        or (f.verified_at is not None and f.verified_at > recorded_at)
        for f in change.fields
    ):
        raise ValueError("Project evidence or verification is in the future")


def _check_history(context: PublicationBinding, history: FileReceipt) -> None:
    """Check applied daily bytes/entries/original project; ValueError rejects fiction.

    context must already have passed current publication authority. Reads are
    bounded and canonical through the existing index. OSError propagates.
    """
    path = history.ref.path
    day = date.fromisoformat(path.rsplit("/", 1)[-1].removesuffix(".md"))
    if context.authority.daily_destination(day) != path:
        raise ValueError("History receipt is not a configured daily record")
    doc = _Index(context.access).load(path)
    if doc is None or doc.revision != history.new_revision:
        raise ValueError("History receipt does not match applied bytes")
    if doc.fields.get("memory-kind") != "daily-history":
        raise ValueError("History is not a shared daily record")
    original = context.authority.origin_receipt(context.sealed).origin.location
    entries = _sections(doc.text)
    for activity_id in history.activity_ids:
        matched = [entry for entry in entries if entry[0] == activity_id]
        if (
            len(matched) != 1
            or matched[0][2].splitlines().count("- Original project: " + original) != 1
        ):
            raise ValueError("History entry lacks intact relevant original provenance")


def _decode_field(value: object) -> ProjectField:
    """Decode stored bounded field; return typed value; ValueError on unknown shape."""
    if not isinstance(value, dict) or set(value) != {
        "field_id",
        "kind",
        "text",
        "evidence",
        "evidenced_at",
        "verified_at",
        "confirmation",
        "replaces",
    }:
        raise ValueError("Invalid stored project field")
    evidence = value["evidence"]
    if not isinstance(evidence, dict) or set(evidence) != {"text", "citation", "role"}:
        raise ValueError("Invalid stored evidence")
    citation = evidence["citation"]
    if citation is not None:
        if not isinstance(citation, dict) or set(citation) != {
            "ref",
            "start_line",
            "end_line",
            "revision",
        }:
            raise ValueError("Invalid stored citation")
        ref = citation["ref"]
        if not isinstance(ref, dict) or set(ref) != {"path", "selector"}:
            raise ValueError("Invalid stored reference")
        citation = Citation(
            NoteRef(**ref),
            citation["start_line"],
            citation["end_line"],
            citation["revision"],
        )
    decoded = ProjectField(
        value["field_id"],
        value["kind"],
        value["text"],
        Evidence(evidence["text"], citation, evidence["role"]),
        datetime.fromisoformat(value["evidenced_at"]),
        datetime.fromisoformat(value["verified_at"]) if value["verified_at"] else None,
        value["confirmation"],
        value["replaces"],
    )
    if _field_data(decoded) != value:
        raise ValueError("Noncanonical stored field")
    return decoded


def _state(text: str) -> _ProjectState:
    """Return strict state capsule from intact owned text; ValueError rejects."""
    matches = re.findall(r"(?m)^```work-memory-project-state\n([^\n]+)\n```$", text)
    if len(matches) != 1 or len(matches[0].encode()) > 8192:
        raise ValueError("Invalid project state capsule")
    state = json.loads(matches[0])
    if (
        not isinstance(state, dict)
        or set(state)
        != {
            "schema",
            "title",
            "created_at",
            "edited_at",
            "change_id",
            "payload",
            "fields",
            "history",
        }
        or state["schema"] != "project-state-v1"
    ):
        raise ValueError("Invalid project state schema")
    if not (
        _text(state["title"], 128)
        and isinstance(state["change_id"], str)
        and _ID.fullmatch(state["change_id"])
        and isinstance(state["payload"], str)
        and re.fullmatch(r"[a-f0-9]{64}", state["payload"])
        and isinstance(state["fields"], list)
        and 1 <= len(state["fields"]) <= 12
    ):
        raise ValueError("Invalid stored project state")
    fields = [_field_data(_decode_field(field)) for field in state["fields"]]
    history = state["history"]
    if not isinstance(history, list) or len(history) > 5:
        raise ValueError("Invalid stored history")
    for entry in history:
        if not isinstance(entry, dict) or set(entry) != {"path", "revision", "ids"}:
            raise ValueError("Invalid stored history reference")
        if not (
            _text(entry["path"], 4096)
            and isinstance(entry["revision"], str)
            and re.fullmatch(r"[a-f0-9]{64}", entry["revision"])
            and isinstance(entry["ids"], list)
            and 1 <= len(entry["ids"]) <= 5
            and all(isinstance(i, str) and _ID.fullmatch(i) for i in entry["ids"])
        ):
            raise ValueError("Invalid stored history reference")
    for key in ("created_at", "edited_at"):
        if not _time(datetime.fromisoformat(state[key])):
            raise ValueError("Invalid stored project timestamp")
    return _ProjectState(
        schema="project-state-v1",
        title=state["title"],
        created_at=state["created_at"],
        edited_at=state["edited_at"],
        change_id=state["change_id"],
        payload=state["payload"],
        fields=fields,
        history=history,
    )


def decode_project_update(payload: str) -> ProjectUpdate:
    """Decode canonical bounded worker delta; return proposal without host receipts.

    payload has change_id/title/fields only. Check/decision/date labels cannot
    issue ProjectVerification. Unknown, duplicate and unsafe fields raise ValueError.
    """
    try:
        if not isinstance(payload, str) or len(payload.encode()) > 8192:
            raise ValueError("Invalid project payload")
        raw = json.loads(payload)
        if (
            json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
            != payload
        ):
            raise ValueError("Noncanonical project payload")
        if not isinstance(raw, dict) or set(raw) != {"change_id", "title", "fields"}:
            raise ValueError("Invalid project fields")
        fields = raw["fields"]
        if not isinstance(fields, list) or not 1 <= len(fields) <= 5:
            raise ValueError("Invalid project delta")
        result = ProjectUpdate(
            raw["change_id"], raw["title"], tuple(_decode_field(f) for f in fields)
        )
        project_publication(result)
        return result
    except (TypeError, KeyError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid project payload") from exc


def _render(state: _ProjectState) -> NoteUpdate:
    """Return note from validated capsule; ValueError rejects malformed state."""
    fields = tuple(_decode_field(f) for f in state["fields"])
    at = datetime.fromisoformat(state["edited_at"])
    created = datetime.fromisoformat(state["created_at"])
    title = str(state["title"])
    links = sorted(
        {
            f.evidence.citation.ref.path.removesuffix(".md")
            + (
                "#" + f.evidence.citation.ref.selector
                if f.evidence.citation.ref.selector
                else ""
            )
            for f in fields
            if f.evidence.citation is not None
        }
    )
    # For a wholly provisional record this is its governing relationship, not
    # evidence that the proposed state was accepted or actually verified.
    if not links:
        links = ["dev/projects/Work-Memory"]
    body = [
        "# " + title,
        "",
        "## Current state",
        "",
        "Edited: " + at.isoformat(),
        "Snapshot only; changing external status may require an authorized recheck.",
    ]
    for f in fields:
        if f.confirmation != "supported":
            continue
        body.extend(
            [
                "",
                f"### {f.kind}: {f.confirmation}",
                f.text,
                "Evidence time: " + f.evidenced_at.isoformat(),
                "Verified: "
                + (f.verified_at.isoformat() if f.verified_at else "not verified"),
            ]
        )
        if f.kind == "next-step":
            body.append("Planned follow-up only; not completed or a user commitment.")
    body.extend(["", "## Pending and disputed", ""])
    for f in fields:
        if f.confirmation != "supported":
            body.extend(
                [
                    f"- {f.kind} ({f.confirmation}): {f.text}",
                    "  Not accepted, completed, or a user commitment.",
                ]
            )
    body.extend(
        [
            "",
            "## State data",
            "",
            "```work-memory-project-state",
            json.dumps(state, sort_keys=True, ensure_ascii=False, allow_nan=False),
            "```",
            "",
            "## Source relationships",
            "",
        ]
    )
    body.extend("[[" + link + "]]" for link in links)
    body.extend(["", "## Historical outcomes", ""])
    for history in state["history"]:
        body.append(
            "- [["
            + str(history["path"]).removesuffix(".md")
            + "]] "
            + ", ".join("`" + str(i) + "`" for i in history["ids"])
            + "; applied revision "
            + str(history["revision"])
        )
    return NoteUpdate(
        "---\ntitle: " + json.dumps(title) + "\ntype: project\n"
        "memory-kind: current-project-state\ntags: [work-memory, project-state]\n"
        "sources: " + json.dumps(["[[" + link + "]]" for link in links]) + "\n"
        f"created: {created.date().isoformat()}\nupdated: {at.date().isoformat()}\n"
        "scope: work\n---\n" + "\n".join(body) + "\n"
    )


def _prepare_project(
    binding: ProjectBinding, change: ProjectUpdate
) -> NoteUpdate | CaptureResult:
    """Prepare sealed typed change without writes; return update or denied result.

    Invalid input fails without receipts; current authority or ownership/revision
    vetoes remain pending. OSError propagates. No history or article is rewritten.
    """
    if not isinstance(binding, ProjectBinding):
        return CaptureResult("failed")
    try:
        publication = project_publication(change, history=binding.history)
        context = binding.publication
        receipt = context.authority.origin_receipt(context.sealed)
        # CURRENT read also covers no-op retries before any domain interpretation.
        context.authority.read_publication_receipt(context.sealed)
        if receipt.proposal.content != publication_payload(publication):
            return _result("failed", "sealed-project-update-mismatch")
        _verify(change, binding.verifications, context.recorded_at)
        if binding.history is not None:
            _check_history(context, binding.history)
        digest = sha256(publication.canonical_payload.encode()).hexdigest()
        old = receipt.proposal.expected
        state: _ProjectState = {
            "schema": "project-state-v1",
            "title": change.title,
            "created_at": context.recorded_at.isoformat(),
            "edited_at": context.recorded_at.isoformat(),
            "change_id": change.change_id,
            "payload": digest,
            "fields": [_field_data(f) for f in change.fields],
            "history": [],
        }
        if old is not None:
            owner = _origin_owner(context.authority, context.sealed)
            section = _managed(old, owner) if owner else None
            if section is None:
                return _result("pending", "unmanaged-publication-target")
            prior = _state(old[section[0] : section[1]])
            if prior["title"] != change.title:
                return _result("pending", "project-identity-conflict")
            if prior["change_id"] == change.change_id:
                if prior["payload"] != digest:
                    return _result("failed", "duplicate-project-change")
                return _render(prior)
            fields = [_decode_field(f) for f in prior["fields"]]
            for incoming in change.fields:
                matching = [f for f in fields if f.field_id == incoming.field_id]
                if any(f.kind != incoming.kind for f in matching):
                    return _result("pending", "project-field-identity-conflict")
                supported = next(
                    (f for f in matching if f.confirmation == "supported"), None
                )
                if supported and incoming.confirmation == "supported":
                    if incoming.evidenced_at < supported.evidenced_at or (
                        supported.verified_at is not None
                        and (
                            incoming.verified_at is None
                            or incoming.verified_at < supported.verified_at
                        )
                    ):
                        return _result("pending", "stale-project-evidence")
                    if incoming.text != supported.text and (
                        incoming.kind == "decision"
                        or incoming.evidenced_at == supported.evidenced_at
                        or incoming.replaces != supported.text
                    ):
                        return _result("pending", "disputed-project-update")
                    fields.remove(supported)
                # Provisional records sharing an ID/status may carry distinct
                # claims or support. Only exact repeats can be deduplicated.
                if incoming not in fields:
                    fields.append(incoming)
            if len(fields) > 12:
                return _result("pending", "project-state-too-large")
            state["created_at"] = prior["created_at"]
            state["fields"] = [_field_data(f) for f in fields]
            state["history"] = prior["history"].copy()
        if binding.history is not None:
            history: _History = {
                "path": binding.history.ref.path,
                "revision": binding.history.new_revision,
                "ids": list(binding.history.activity_ids),
            }
            if history not in state["history"]:
                state["history"].append(history)
            if len(state["history"]) > 5:
                return _result("pending", "project-history-too-large")
        update = _render(state)
        if len(update.content.encode()) > 8192:
            return _result("pending", "project-state-too-large")
        return update
    except CaptureDenied:
        return _result("pending", "authority-or-revision-conflict")
    except (ValueError, TypeError, AttributeError):
        return _result("failed", "invalid-project-update-or-ownership")


def update_project(binding: ProjectBinding, change: ProjectUpdate) -> CaptureResult:
    """Apply exact change retaining history; return receipts; OSError propagates."""
    prepared = _prepare_project(binding, change)
    if isinstance(prepared, CaptureResult):
        return prepared
    return publish(
        binding.publication,
        project_publication(change, history=binding.history),
        prepared,
    )
