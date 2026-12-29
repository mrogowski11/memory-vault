"""Host-bound scoped preferences. Workers supply proposals, never proofs or updates.

Normal main-host trust applies. UserConfirmation is issued only after the host
verifies an actual explicit durable user statement and its exact scope/evidence.
Neither a proposal tool result nor repetition of an interpretation proves this.
"""

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Literal

from ..capture_authority import CaptureAuthority, CaptureDenied, ExecutionBinding
from .common import _ID, Evidence, _materialize_evidence, _text, _valid_evidence
from .publication import (
    CaptureResult,
    NoteUpdate,
    Publication,
    PublicationBinding,
    _result,
    bind_publication,
    publication_payload,
    publish,
)
from .recall import (
    Citation,
    Diagnostic,
    NoteRef,
    ReadAccess,
    RecallRequest,
    TaskFacts,
    _denial,
    _document,
    _Index,
    _preference_applicability,
    _preference_record,
    _preference_statement_key,
    _valid_task,
)


@dataclass(frozen=True)
class WritingExample:
    """Exact example text, evidence and draft/approved-draft/sent lifecycle stage."""

    text: str
    status: Literal["draft", "approved-draft", "sent"]
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class ExampleReceipt:
    """Host-only verified exact communication stage; never durable-user confirmation.

    The host checks actual approval/send source state before issuance. The receipt
    binds text, stage and evidence to its real verification time and source ID.
    """

    example: WritingExample
    verified_at: datetime
    receipt_id: str


@dataclass(frozen=True)
class PreferenceChange:
    """Narrow worker proposal; kind is an interpretation, never confirmation.

    topic is the stable activity-guidance identity. scope requires an explicit
    activity; empty project/environment means unrestricted on that dimension.
    Evidence and text are bounded. No destination, timestamp or authority fields.
    """

    change_id: str
    topic: str
    statement: str
    scope: TaskFacts
    evidence: tuple[Evidence, ...]
    kind: Literal["explicit-durable", "provisional", "disputed"] = "provisional"
    examples: tuple[WritingExample, ...] = ()


@dataclass(frozen=True)
class UserConfirmation:
    """Host-only exact durable user statement/scope/evidence and verified message time.

    The host checks actual user-role runtime/source evidence before constructing
    this proof. Third-party quotations, worker claims and approved writing examples
    do not qualify. receipt_id identifies that checked source, not a worker field.
    This is historical support, never a capture grant or Tier 0 amendment.
    """

    statement: str
    scope: TaskFacts
    evidence: tuple[Evidence, ...]
    confirmed_at: datetime
    receipt_id: str


@dataclass(frozen=True)
class PreferenceSearch:
    """Matching qualified notes and safe ambiguity diagnostics, without writes."""

    candidates: tuple[NoteRef, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True)
class PreferenceBinding:
    """Host-only publication handle and exact historical user proof, not worker data."""

    publication: PublicationBinding
    confirmation: UserConfirmation | None = None
    examples: tuple[ExampleReceipt, ...] = ()


@dataclass(frozen=True)
class _Event:
    change: PreferenceChange
    recorded_at: datetime
    confirmation: UserConfirmation | None
    examples: tuple[ExampleReceipt, ...]


def _valid(change: object) -> bool:
    """Return bounded proposal validity, without I/O or confirmation inference."""
    return (
        isinstance(change, PreferenceChange)
        and isinstance(change.change_id, str)
        and bool(_ID.fullmatch(change.change_id))
        and _text(change.topic, 128)
        and _text(change.statement, 1024)
        and _valid_task(change.scope)
        and all(not v or _text(v, 256) for v in asdict(change.scope).values())
        and _valid_evidence(change.evidence)
        and change.kind in ("explicit-durable", "provisional", "disputed")
        and type(change.examples) is tuple
        and len(change.examples) <= 3
        and all(
            isinstance(e, WritingExample)
            and _text(e.text, 512)
            and e.status in ("draft", "approved-draft", "sent")
            and _valid_evidence(e.evidence)
            for e in change.examples
        )
    )


def _publication(change: PreferenceChange) -> Publication:
    """Return validated canonical domain envelope; ValueError rejects bad proposals."""
    if not _valid(change):
        raise ValueError("Invalid preference proposal")
    return Publication(
        change.change_id,
        json.dumps(asdict(change), sort_keys=True, ensure_ascii=False, allow_nan=False),
        change.evidence,
    )


def preference_payload(change: PreferenceChange) -> str:
    """Return exact completed-proposal envelope for change; ValueError if invalid.

    The trusted observer compares these bytes to the actual completed proposal
    before admission. It writes nothing and proves no user confirmation.
    """
    return publication_payload(_publication(change))


def _confirmation(change: PreferenceChange, proof: UserConfirmation | None) -> None:
    """Validate exact host proof for change; return None; ValueError on mismatch."""
    if proof is not None and not (
        isinstance(proof, UserConfirmation)
        and change.kind == "explicit-durable"
        and proof.statement == change.statement
        and proof.scope == change.scope
        and proof.evidence == change.evidence
        and isinstance(proof.confirmed_at, datetime)
        and proof.confirmed_at.utcoffset() is not None
        and isinstance(proof.receipt_id, str)
        and _ID.fullmatch(proof.receipt_id)
    ):
        raise ValueError("Exact host user confirmation required")


def _identity(text: str) -> set[str]:
    """Return case/spacing-independent search tokens, preserving operators."""
    return set(_preference_statement_key(text))


def _examples(
    change: PreferenceChange,
    receipts: tuple[ExampleReceipt, ...],
    recorded_at: datetime,
) -> None:
    """Validate host stage receipts for change at time; return None or ValueError."""
    if (
        type(receipts) is not tuple
        or len(receipts) > 3
        or any(
            not isinstance(r, ExampleReceipt)
            or r.example not in change.examples
            or not isinstance(r.verified_at, datetime)
            or r.verified_at.utcoffset() is None
            or r.verified_at > recorded_at
            or not isinstance(r.receipt_id, str)
            or not _ID.fullmatch(r.receipt_id)
            for r in receipts
        )
        or any(
            e.status != "draft" and not any(r.example == e for r in receipts)
            for e in change.examples
        )
    ):
        raise ValueError("Exact host example stage receipt required")


def find_preferences(access: ReadAccess, change: PreferenceChange) -> PreferenceSearch:
    """Search access before creating change; return matching notes/ambiguity.

    Same topic or nearly identical statement in the SAME explicit scope matches.
    Malformed scoped records remain ambiguous evidence, never a global instruction.
    ValueError rejects malformed proposals; OSError propagates from bounded reads.
    Access denial returns before I/O. Results never select a capture destination.
    """
    if not _valid(change):
        raise ValueError("Invalid preference proposal")
    if denied := _denial(access):
        return PreferenceSearch(diagnostics=denied)
    index = _Index(access)
    matches: list[NoteRef] = []
    terms = _identity(change.statement)
    for doc in index.documents.values():
        if doc.fields.get("memory-kind") != "preference":
            # Legacy human activity guidance has no machine scope grammar. A near
            # exact statement is a candidate requiring host resolution, not a
            # scope inferred from its prose or permission to duplicate/replace it.
            if doc.path != "AGENTS.md" and any(
                len(terms & _identity(fragment.text))
                / max(1, len(terms | _identity(fragment.text)))
                >= 0.85
                for fragment in doc.fragments
                if not fragment.code
            ):
                matches.append(NoteRef(doc.path))
            continue
        record = _preference_record(doc)
        if record is None:
            if change.topic in doc.text or terms <= _identity(doc.text):
                matches.append(NoteRef(doc.path))
            continue
        if record.get("scope") != asdict(change.scope):
            continue
        if record.get("topic") == change.topic or any(
            len(terms & _identity(event.change.statement))
            / max(1, len(terms | _identity(event.change.statement)))
            >= 0.85
            for event in _events(record)
        ):
            matches.append(NoteRef(doc.path))
    diagnostics = (
        (
            Diagnostic(
                "ambiguous-preference",
                "warning",
                "Multiple matching guidance records require host resolution",
                candidates=tuple(matches),
            ),
        )
        if len(matches) > 1
        else ()
    )
    return PreferenceSearch(tuple(matches), diagnostics)


def bind_preference(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    change: PreferenceChange,
    *,
    destination: NoteRef,
    recorded_at: datetime,
    execution_id: str,
    confirmation: UserConfirmation | None = None,
    examples: tuple[ExampleReceipt, ...] = (),
) -> PreferenceBinding:
    """Search and bind one host-selected destination/change under current authority.

    source/execution_id must be verified actual runtime state matching
    preference_payload. confirmation is independently verified by the host, never
    decoded from worker arguments. Missing proof leaves explicit claims provisional.
    Returns an in-memory handle without note/job writes. ValueError/CaptureDenied
    reject invalid host admission, duplicates or mismatched proof; OSError propagates.
    """
    publication = _publication(change)
    _admit_preference(
        authority,
        source,
        access,
        change,
        destination,
        recorded_at,
        confirmation,
        examples,
    )
    bound = bind_publication(
        authority,
        source,
        access,
        publication,
        destination=destination,
        recorded_at=recorded_at,
        execution_id=execution_id,
    )
    return PreferenceBinding(bound, confirmation, examples)


def _admit_preference(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    change: PreferenceChange,
    destination: NoteRef,
    recorded_at: datetime,
    confirmation: UserConfirmation | None,
    examples: tuple[ExampleReceipt, ...],
) -> None:
    """Check exact host proof/search before sealing; ValueError/CaptureDenied deny."""
    _publication(change)
    _confirmation(change, confirmation)
    if not isinstance(recorded_at, datetime) or recorded_at.utcoffset() is None:
        raise ValueError("Host timestamp must be timezone-aware")
    if _denial(access) or access.vault != authority.vault:
        raise ValueError("Unverified work profile")
    # Source registration is not a current grant. snapshot checks both before its
    # bounded target read; perform this gate BEFORE domain search/index/evidence I/O.
    authority.snapshot(source, destination.path)
    _examples(change, examples, recorded_at)
    for example in change.examples:
        _materialize_evidence(access, example.evidence)
    if confirmation is not None and confirmation.confirmed_at > recorded_at:
        raise ValueError("Confirmation cannot postdate host admission")
    found = find_preferences(access, change)
    if len(found.candidates) > 1 or any(ref != destination for ref in found.candidates):
        raise ValueError(
            "Existing preference requires explicit host destination resolution"
        )


def _json(value: object) -> str:
    """Return canonical JSON for bounded typed value; serialization errors propagate."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _evidence(raw: object) -> tuple[Evidence, ...]:
    """Decode exact persisted evidence; return tuple; ValueError on malformed input."""
    if not isinstance(raw, list):
        raise ValueError("Invalid evidence")
    result: list[Evidence] = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"text", "citation", "role"}:
            raise ValueError("Invalid evidence")
        citation = item["citation"]
        if citation is not None:
            if not isinstance(citation, dict) or set(citation) != {
                "ref",
                "start_line",
                "end_line",
                "revision",
            }:
                raise ValueError("Invalid citation")
            ref = citation["ref"]
            if not isinstance(ref, dict) or set(ref) != {"path", "selector"}:
                raise ValueError("Invalid citation")
            citation = Citation(
                NoteRef(**ref),
                citation["start_line"],
                citation["end_line"],
                citation["revision"],
            )
        result.append(Evidence(item["text"], citation, item["role"]))
    frozen = tuple(result)
    if not _valid_evidence(frozen):
        raise ValueError("Invalid evidence")
    return frozen


def _decode(raw: object) -> PreferenceChange:
    """Decode strict bounded proposal fields; return change; ValueError if invalid."""
    if not isinstance(raw, dict) or set(raw) != {
        "change_id",
        "topic",
        "statement",
        "scope",
        "evidence",
        "kind",
        "examples",
    }:
        raise ValueError("Invalid preference fields")
    scope = raw["scope"]
    if not isinstance(scope, dict) or set(scope) != {
        "activity",
        "project",
        "environment",
    }:
        raise ValueError("Invalid preference scope")
    examples = raw["examples"]
    if not isinstance(examples, list):
        raise ValueError("Invalid examples")
    decoded = tuple(_example(e) for e in examples)
    change = PreferenceChange(
        raw["change_id"],
        raw["topic"],
        raw["statement"],
        TaskFacts(**scope),
        _evidence(raw["evidence"]),
        raw["kind"],
        decoded,
    )
    if not _valid(change):
        raise ValueError("Invalid preference proposal")
    return change


def _example(raw: object) -> WritingExample:
    """Decode exact example fields; return example; ValueError rejects bad shape."""
    if not isinstance(raw, dict) or set(raw) != {"text", "status", "evidence"}:
        raise ValueError("Invalid example fields")
    return WritingExample(raw["text"], raw["status"], _evidence(raw["evidence"]))


def decode_preference_change(payload: str) -> PreferenceChange:
    """Decode worker domain JSON payload; return proposal, never a proof or binding.

    Unknown/admin/confirmation fields, unsafe text and >8 KiB raise ValueError.
    No I/O or custom object hooks. Caller must still verify the completed envelope.
    """
    try:
        if not isinstance(payload, str) or len(payload.encode()) > 8192:
            raise ValueError("Invalid preference payload")
        raw = json.loads(payload)
        if _json(raw) != payload:
            raise ValueError("Noncanonical preference payload")
        change = _decode(raw)
        preference_payload(change)
        return change
    except (TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid preference payload") from exc


def _events(record: dict[str, object]) -> tuple[_Event, ...]:
    """Read bounded historical events; return typed events; ValueError on bad state."""
    raw = record.get("events")
    if not isinstance(raw, list) or not 1 <= len(raw) <= 16:
        raise ValueError("Invalid preference history")
    events: list[_Event] = []
    for event in raw:
        if not isinstance(event, dict) or set(event) != {
            "change",
            "recorded_at",
            "confirmation",
            "examples",
        }:
            raise ValueError("Invalid preference history")
        change = _decode(event["change"])
        recorded = datetime.fromisoformat(event["recorded_at"])
        if recorded.utcoffset() is None or asdict(change.scope) != record.get("scope"):
            raise ValueError("Invalid preference history scope/time")
        proof = event["confirmation"]
        if proof is not None:
            if not isinstance(proof, dict) or set(proof) != {
                "statement",
                "scope",
                "evidence",
                "confirmed_at",
                "receipt_id",
            }:
                raise ValueError("Invalid confirmation history")
            proof = UserConfirmation(
                proof["statement"],
                TaskFacts(**proof["scope"]),
                _evidence(proof["evidence"]),
                datetime.fromisoformat(proof["confirmed_at"]),
                proof["receipt_id"],
            )
            _confirmation(change, proof)
            if proof.confirmed_at > recorded:
                raise ValueError("Invalid confirmation history time")
        examples = event["examples"]
        if not isinstance(examples, list):
            raise ValueError("Invalid example receipts")
        receipts: list[ExampleReceipt] = []
        for receipt in examples:
            if not isinstance(receipt, dict) or set(receipt) != {
                "example",
                "verified_at",
                "receipt_id",
            }:
                raise ValueError("Invalid example receipt")
            receipts.append(
                ExampleReceipt(
                    _example(receipt["example"]),
                    datetime.fromisoformat(receipt["verified_at"]),
                    receipt["receipt_id"],
                )
            )
        _examples(change, tuple(receipts), recorded)
        events.append(_Event(change, recorded, proof, tuple(receipts)))
    if len({e.change.change_id for e in events}) != len(events):
        raise ValueError("Duplicate preference history identity")
    return tuple(events)


def _event_data(event: _Event) -> dict[str, object]:
    """Return JSON-safe event with historical proof dates; no I/O or inferred facts."""
    data = asdict(event)
    data["recorded_at"] = event.recorded_at.isoformat()
    if event.confirmation is not None:
        data["confirmation"]["confirmed_at"] = (
            event.confirmation.confirmed_at.isoformat()
        )
    for raw, receipt in zip(data["examples"], event.examples, strict=True):
        raw["verified_at"] = receipt.verified_at.isoformat()
    return data


def _render(change: PreferenceChange, events: tuple[_Event, ...]) -> NoteUpdate:
    """Render retained scope/history as complete note; ValueError on excessive size."""
    if not 1 <= len(events) <= 16:
        raise ValueError("Preference history exceeds bounded support events")
    record = {
        "schema": "preference-record-v1",
        "topic": events[0].change.topic,
        "scope": asdict(change.scope),
        "events": [_event_data(e) for e in events],
    }
    sources = sorted(
        {
            "[["
            + e.citation.ref.path.removesuffix(".md")
            + ("#" + e.citation.ref.selector if e.citation.ref.selector else "")
            + "]]"
            for event in events
            for e in event.change.evidence
            + tuple(
                evidence
                for example in event.change.examples
                for evidence in example.evidence
            )
            if e.citation
        }
    ) or ["[[AGENTS]]"]
    scope = change.scope
    header = (
        "---\ntitle: "
        + _json("Preference " + events[0].change.topic)
        + "\ntype: concept\n"
        "memory-kind: preference\ntags: [work-memory, preference]\nsources: "
        + _json(sources)
        + "\n"
        f"created: {events[0].recorded_at.date().isoformat()}\n"
        f"updated: {events[-1].recorded_at.date().isoformat()}\n"
        "owner: agent\nconfirmation: unknown\nscope:\n  schema: preference-v1\n"
        f"  activity: {_json(scope.activity)}\n"
        f"  project: {_json(scope.project)}\n"
        f"  environment: {_json(scope.environment)}\n---\n"
    )
    groups: dict[tuple[str, ...], list[_Event]] = {}
    for event in events:
        groups.setdefault(_preference_statement_key(event.change.statement), []).append(
            event
        )
    disputed = len(groups) > 1 or any(e.change.kind == "disputed" for e in events)
    lines = [
        "# Scoped preference",
        "",
        "Conflicting guidance retained for user resolution."
        if disputed
        else "Guidance retains its exact activity/project/environment scope.",
        "",
    ]
    for group in groups.values():
        status = (
            "disputed"
            if disputed
            else "confirmed"
            if any(e.confirmation for e in group)
            else "provisional"
        )
        lines.extend([f"## {status}", group[0].change.statement, ""])
        for event in group:
            lines.append(
                f"- Support {event.change.change_id}: {event.change.kind}; "
                f"recorded {event.recorded_at.isoformat()}"
            )
            if event.confirmation:
                lines.append(
                    f"- Durable user confirmation {event.confirmation.receipt_id}; "
                    f"checked {event.confirmation.confirmed_at.isoformat()}"
                )
            lines.extend("- " + e.role + ": " + e.text for e in event.change.evidence)
            for example in event.change.examples:
                lines.append(f"- Example ({example.status}): {example.text}")
                lines.extend("- " + e.role + ": " + e.text for e in example.evidence)
            for receipt in event.examples:
                lines.append(
                    f"- Example receipt {receipt.receipt_id}; "
                    f"stage {receipt.example.status}; "
                    f"checked {receipt.verified_at.isoformat()}"
                )
    lines.extend(
        [
            "",
            "Safeguards remain [[AGENTS]]. "
            "Promotion grants no outward-action permission.",
            "Sources: " + " ".join(sources),
            "",
            "```work-memory-preference",
            _json(record),
            "```",
            "",
        ]
    )
    return NoteUpdate(header + "\n".join(lines))


def _prepare_preference(
    binding: PreferenceBinding, change: PreferenceChange
) -> NoteUpdate | CaptureResult:
    """Prepare typed change without writes, preserving accepted guidance.

    binding is host-issued; workers cannot supply NoteUpdate or administrative
    fields. Existing intact managed history is retained. Distinct same-topic
    statements become disputed, never silently replacing accepted guidance.
    Returns a reviewed update or safe pending/failed result. OSError propagates;
    diagnostics omit source text and private exceptions. Current authority vetoes
    and unsafe ownership remain pending; malformed proposals/history fail safely.
    """
    if not isinstance(binding, PreferenceBinding):
        return _result("failed", "invalid-preference")
    try:
        publication = _publication(change)
        _confirmation(change, binding.confirmation)
        host = binding.publication
        _examples(change, binding.examples, host.recorded_at)
        receipt = host.authority.origin_receipt(host.sealed)
        if receipt.proposal.content != publication_payload(publication):
            return _result("failed", "sealed-preference-mismatch")
        host.authority.read_publication_receipt(host.sealed)
        for example in change.examples:
            _materialize_evidence(host.access, example.evidence)
        old = receipt.proposal.expected
        events: tuple[_Event, ...] = ()
        if old is not None:
            doc = _document(receipt.proposal.destination, old.encode())
            record = _preference_record(doc)
            if record is None:
                return _result("pending", "unmanaged-preference-target")
            if (
                _preference_applicability(
                    doc, RecallRequest(change.scope.activity, "", task=change.scope)
                )
                != "applicable"
            ):
                return _result("failed", "preference-scope-mismatch")
            events = _events(record)
            if record.get("scope") != asdict(change.scope):
                return _result("failed", "preference-scope-mismatch")
        previous = next(
            (e for e in events if e.change.change_id == change.change_id), None
        )
        if previous is not None:
            if (
                previous.change != change
                or previous.confirmation != binding.confirmation
                or previous.examples != binding.examples
            ):
                return _result("failed", "duplicate-preference-id")
        else:
            events += (
                _Event(
                    change, host.recorded_at, binding.confirmation, binding.examples
                ),
            )
        update = _render(change, events)
        # Recheck current authority before fresh search I/O. A binding's search
        # cannot reserve an absent destination against another applied binding.
        host.authority.read_publication_receipt(host.sealed)
        found = find_preferences(host.access, change)
        if len(found.candidates) > 1 or any(
            ref.path != receipt.proposal.destination for ref in found.candidates
        ):
            return _result("pending", "preference-destination-changed")
        return update
    except CaptureDenied:
        return _result("pending", "authority-or-revision-conflict")
    except (ValueError, TypeError, UnicodeError, AttributeError, KeyError):
        return _result("failed", "invalid-preference-evidence-or-history")


def capture_preference(
    binding: PreferenceBinding, change: PreferenceChange
) -> CaptureResult:
    """Apply binding's exact change; return direct status/receipts; OSError propagates.

    Shared preparation retains host proof, duplicate, scope and history checks.
    """
    prepared = _prepare_preference(binding, change)
    if isinstance(prepared, CaptureResult):
        return prepared
    return publish(binding.publication, _publication(change), prepared)
