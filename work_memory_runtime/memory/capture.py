"""Evidenced, append-only shared daily capture under the existing authority seam.

The host constructs CaptureBinding after verifying actual runtime source state.
Workers supply only DailyOutcome. Bindings, timestamps, source observations and
ClaimReceipts must never be deserialized from model arguments. Normal main-host
trust is accepted; this module is neither a sandbox nor a durable job queue.
"""

import json
import re
from dataclasses import asdict, dataclass, replace
from datetime import datetime, tzinfo
from hashlib import sha256
from typing import Literal

from ..capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    Proposal,
    SealedProposal,
)
from .common import (
    _ID,
    Evidence,
    _materialize_evidence,
    _origin_owner,
    _text,
    _valid_evidence,
)
from .publication import CaptureResult, FileReceipt, _result
from .recall import (
    NoteRef,
    ReadAccess,
    _denial,
    _metadata,
)

type ActionStage = Literal["planned", "attempted", "completed", "verified"]
type CommunicationStage = Literal["draft", "approved-draft", "sent"]
type SourceRole = Literal["worker-analysis", "root-action", "root-communication"]


@dataclass(frozen=True)
class FollowUp:
    """Agent-owned task state event; existing tasks and history are never rewritten.

    new requires a fresh task_id and text. completed/cancelled require the exact
    prior agent task text and task_id on this daily note. No human task is eligible.
    """

    task_id: str
    text: str
    state: Literal["new", "completed", "cancelled"] = "new"


@dataclass(frozen=True)
class DailyOutcome:
    """Narrow outcome with no destination, date, grant, root or control fields.

    activity_id is stable on retries. scope describes environment/version, not
    authority. Later corrections name correction_of and append rather than edit.
    completed/verified, parent attempted actions and approved/sent communications
    require an exact compatible host ClaimReceipt. Routine batches affect one note.
    """

    activity_id: str
    summary: str
    action_stage: ActionStage
    evidence: tuple[Evidence, ...]
    scope: str
    communication_stage: CommunicationStage | None = None
    source_role: SourceRole = "worker-analysis"
    correction_of: str | None = None
    follow_up: FollowUp | None = None


@dataclass(frozen=True)
class ClaimReceipt:
    """Host-verified exact claim/stages with durable minimal supporting observation.

    The host verifies actual action/tool/send/verification results before issuance.
    A completed memory_propose receipt proves proposal submission only, not these
    claims. No credential, transcript or control token belongs in observation.
    """

    summary: str
    action_stage: ActionStage
    communication_stage: CommunicationStage | None
    source_role: SourceRole
    observation: str
    receipt_id: str
    scope: str = ""
    follow_up: FollowUp | None = None
    correction_of: str | None = None


@dataclass(frozen=True)
class CaptureBinding:
    """Trusted host handle with sealed origin, fixed read scope/date and claim proofs.

    Obtain through bind_capture, never worker fields. Host profile was validated at
    admission. Current application scope/grant/pause remains owned by authority.
    """

    authority: CaptureAuthority
    sealed: SealedProposal
    access: ReadAccess
    recorded_at: datetime
    timezone: tzinfo | None
    claims: tuple[ClaimReceipt, ...] = ()
    issue_links: tuple[str, ...] = ()


_STAGES = ("planned", "attempted", "completed", "verified")
_COMMUNICATIONS = (None, "draft", "approved-draft", "sent")
_ROLES = ("worker-analysis", "root-action", "root-communication")
_ISSUE_KEY = r"[A-Z][A-Z0-9]{0,31}-[1-9][0-9]{0,11}"
_ISSUE_WORD = re.compile(rf"(?<![\w-]){_ISSUE_KEY}(?![\w-])", re.ASCII | re.IGNORECASE)
_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ISSUE_URL = re.compile(
    rf"https://(?:{_HOST_LABEL}\.)+[A-Za-z]{{2,63}}/browse/(?P<key>{_ISSUE_KEY})"
)
_HTTPS_TOKEN = re.compile(r"""(?<![^\s<(\["'`])https://[^\s<>()\[\]{}"'`]+""")


def _issue_links_in(text: str) -> tuple[str, ...]:
    """Return exact HTTPS issue links from supplied user text, without network I/O."""
    links = (token.rstrip(".,;:!") for token in _HTTPS_TOKEN.findall(text))
    return tuple(
        link for link in links if len(link) <= 256 and _ISSUE_URL.fullmatch(link)
    )


def _related_issue_lines(
    outcome: DailyOutcome, links: tuple[str, ...]
) -> tuple[str, ...]:
    """Render up to five unambiguous supplied links for issue keys in this activity."""
    if not links:
        return ()
    prose = (outcome.summary, outcome.scope, *(item.text for item in outcome.evidence))
    mentioned = {key.upper() for text in prose for key in _ISSUE_WORD.findall(text)}
    related: dict[str, str | None] = {}
    for link in links:
        match = _ISSUE_URL.fullmatch(link)
        if match is None or len(link) > 256:
            raise ValueError("Invalid host issue reference")
        key = match["key"]
        if key in mentioned and related.setdefault(key, link) != link:
            related[key] = None
    return tuple(
        f"- Referenced issue: [{key}]({link})"
        for key, link in related.items()
        if link is not None
    )[:5]


def _valid(outcome: object) -> bool:
    """Check narrow payload shape/stages without I/O; return validity, never raise."""
    if not isinstance(outcome, DailyOutcome):
        return False
    if not (
        isinstance(outcome.activity_id, str)
        and _ID.fullmatch(outcome.activity_id)
        and _text(outcome.summary, 1024)
        and _text(outcome.scope, 256)
        and outcome.action_stage in _STAGES
        and outcome.communication_stage in _COMMUNICATIONS
        and outcome.source_role in _ROLES
        and type(outcome.evidence) is tuple
        and 1 <= len(outcome.evidence) <= 5
    ):
        return False
    if outcome.communication_stage is not None and (
        outcome.source_role != "root-communication"
        or (
            outcome.communication_stage == "sent"
            and outcome.action_stage not in ("completed", "verified")
        )
        or (
            outcome.communication_stage in ("draft", "approved-draft")
            and outcome.action_stage not in ("planned", "attempted")
        )
    ):
        return False
    if outcome.correction_of is not None and not (
        isinstance(outcome.correction_of, str)
        and _ID.fullmatch(outcome.correction_of)
        and outcome.correction_of != outcome.activity_id
    ):
        return False
    task = outcome.follow_up
    if task is not None and not (
        isinstance(task, FollowUp)
        and isinstance(task.task_id, str)
        and _ID.fullmatch(task.task_id)
        and _text(task.text, 512)
        and task.state in ("new", "completed", "cancelled")
        and (
            task.state != "completed"
            or outcome.action_stage in ("completed", "verified")
        )
    ):
        return False
    return _valid_evidence(outcome.evidence, multiline=True)


def _payload(outcome: DailyOutcome) -> str:
    """Serialize validated outcome canonically; return text; no custom-object hooks."""
    return json.dumps(asdict(outcome), sort_keys=True, ensure_ascii=False)


def _proofs(outcome: DailyOutcome, claims: tuple[ClaimReceipt, ...]) -> tuple[str, ...]:
    """Check outcome/claims; return observations; ValueError if unsupported."""
    needed = (
        outcome.action_stage in ("completed", "verified")
        or (
            outcome.action_stage == "attempted"
            and outcome.source_role != "worker-analysis"
        )
        or outcome.communication_stage in ("approved-draft", "sent")
        or (outcome.follow_up is not None and outcome.follow_up.state == "completed")
    )
    matched = tuple(
        f"Receipt {c.receipt_id}: {c.observation}"
        for c in claims
        if isinstance(c, ClaimReceipt)
        and c.summary == outcome.summary
        and c.action_stage == outcome.action_stage
        and c.communication_stage == outcome.communication_stage
        and c.source_role == outcome.source_role
        and c.scope == outcome.scope
        and c.follow_up == outcome.follow_up
        and c.correction_of == outcome.correction_of
        and _text(c.observation, 1024)
        and isinstance(c.receipt_id, str)
        and _ID.fullmatch(c.receipt_id)
    )
    if needed and not matched:
        raise ValueError("Exact trusted claim receipt required")
    return matched


def bind_capture(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    outcome: DailyOutcome,
    *,
    recorded_at: datetime,
    execution_id: str,
    timezone: tzinfo | None = None,
    claims: tuple[ClaimReceipt, ...] = (),
) -> CaptureBinding:
    """Host-only seal of verified source/outcome at trusted recorded_at and timezone.

    authority/source come from actual controller verification, access fixes the
    trusted work vault/profile, execution_id identifies the completed proposal.
    claims are host-verified action evidence, never worker arguments. timezone=None
    uses host local timezone, not inferred geography. Returns an in-memory binding.
    ValueError/CaptureDenied reject invalid payload/configuration/current authority;
    OSError propagates. No note, queue job, folder or cursor is written.
    """
    if (
        not _valid(outcome)
        or _denial(access)
        or access.vault != authority.vault
        or type(claims) is not tuple
        or len(claims) > 5
        or not _text(execution_id, 256)
    ):
        raise ValueError("Invalid outcome or unverified work profile")
    if not isinstance(recorded_at, datetime) or recorded_at.utcoffset() is None:
        raise ValueError("Host timestamp must be timezone-aware")
    if timezone is not None and not isinstance(timezone, tzinfo):
        raise ValueError("Invalid host timezone")
    host_timezone = timezone or recorded_at.astimezone().tzinfo
    _proofs(outcome, claims)
    destination = authority._daily_path(recorded_at.astimezone(host_timezone).date())
    expected = authority.snapshot(source, destination)
    # access.vault is already the authority's fixed canonical vault. Its bounded
    # snapshot and seal's serialized byte check cover races without a second,
    # unbounded read of the same path here.
    sealed = authority.seal(
        source,
        Proposal(destination, _payload(outcome), expected),
        execution_id=execution_id,
    )
    return CaptureBinding(authority, sealed, access, recorded_at, host_timezone, claims)


def _evidence(access: ReadAccess, outcome: DailyOutcome) -> tuple[str, ...]:
    """Resolve cited outcome evidence through shared index; return lines or ValueError.

    access is trusted. OSError propagates. Unsourced observations remain labelled.
    Exact cited text/revision/range are durable in the new activity, not just IDs.
    """
    return _materialize_evidence(access, outcome.evidence)


def _entry(binding: CaptureBinding, outcome: DailyOutcome, old: str | None) -> str:
    """Render binding/outcome/old append; return text; ValueError if unsafe."""
    existing = old or ""
    if old is not None:
        _metadata(old)  # Validate without round-trip dumping human metadata.
    sections = _sections(existing)
    if outcome.correction_of is not None and outcome.correction_of not in (
        activity_id for activity_id, _, _ in sections
    ):
        raise ValueError("Correction target is not an identifiable agent activity")
    task = outcome.follow_up
    task_line = ""
    owner = _owner(binding)
    if task is not None:
        if owner is None:
            raise ValueError("Trusted logical actor ownership required for follow-ups")
        original = f"- [ ] Agent follow-up `{task.task_id}`: {task.text}"
        # Only within complete, identifiable activity sections, never human prose.
        owned = "\n".join(
            section for _, _, section in sections if _section_owner(section) == owner
        )
        if task.state == "new":
            if f"Agent follow-up `{task.task_id}`:" in existing:
                raise ValueError("Agent task ID already exists")
            task_line = original
        elif original not in owned.splitlines():
            raise ValueError("Task is not an exact agent-owned follow-up")
        else:
            task_line = (
                f"- Agent follow-up `{task.task_id}` state: {task.state}; {task.text}"
            )
    evidence = _evidence(binding.access, outcome)
    proofs = _proofs(outcome, binding.claims)
    payload_digest = sha256(_payload(outcome).encode()).hexdigest()
    marker = f"<!-- work-memory:activity {outcome.activity_id} {payload_digest} -->"
    lines = [
        marker,
        f"### Agent activity `{outcome.activity_id}`",
        "",
        f"Outcome: {outcome.summary}",
        f"Action: {outcome.action_stage}",
        f"Source role: {outcome.source_role}",
        f"Agent owner: {owner or 'unknown'}",
        f"Scope: {outcome.scope}",
        f"Recorded: {binding.recorded_at.isoformat()}",
    ]
    if outcome.communication_stage is not None:
        lines.append(f"Communication: {outcome.communication_stage}")
    if outcome.correction_of is not None:
        lines.append(f"Correction of: `{outcome.correction_of}`")
    receipt = binding.authority.origin_receipt(binding.sealed)
    lines.extend(
        [
            "",
            "Evidence:",
            *evidence,
            *_related_issue_lines(outcome, binding.issue_links),
            *("- " + p for p in proofs),
            f"- Verified proposal execution: {receipt.execution_id}",
            f"- Original project: {receipt.origin.location}",
        ]
    )
    if task_line:
        lines.extend(["", task_line])
    lines.append("")
    prefix = "\n".join(lines)
    checksum = sha256(prefix.encode()).hexdigest()
    entry = (
        prefix
        + f"<!-- work-memory:entry-sha256 {outcome.activity_id} {checksum} -->\n"
        + f"<!-- /work-memory:activity {outcome.activity_id} -->\n"
    )
    if old is None:
        day = binding.recorded_at.astimezone(binding.timezone).date().isoformat()
        return (
            f"---\ntitle: Shared daily {day}\ntype: project\n"
            "memory-kind: daily-history\ntags: [work-memory, daily-history]\n"
            'sources: ["[[dev/projects/Work-Memory]]"]\n'
            f"created: {day}\nupdated: {day}\nscope: work\n---\n"
            f"# Shared daily {day}\n\n" + entry
        )
    return "\n\n" + entry


def _owner(binding: CaptureBinding) -> str | None:
    """Return trusted logical-actor/original-project digest for binding, or unknown.

    CaptureDenied rejects an unknown seal. Host actor identity is bound into the
    frozen origin, never supplied by DailyOutcome. Native worker/chat lifetimes
    are excluded so the same logical owner can use a later legitimately granted
    source. The digest confers no application grant or controller authority.
    """
    return _origin_owner(binding.authority, binding.sealed)


def _section_owner(section: str) -> str | None:
    """Return exactly one persisted owner digest in section, else unknown; no raises."""
    matches = re.findall(r"(?m)^Agent owner: ([a-f0-9]{64})$", section)
    return matches[0] if len(matches) == 1 else None


def _sections(text: str) -> tuple[tuple[str, str, str], ...]:
    """Return intact text sections as ID/payload digest/prefix; no I/O or exceptions.

    The entry checksum detects human changes under an unchanged ID marker. It is
    an integrity check, not permission or a signature against trusted host edits.
    """
    matches = re.findall(
        r"(?m)^(<!-- work-memory:activity ([A-Za-z0-9_-]+) ([a-f0-9]{64}) -->\n"
        r"[\s\S]*?)^<!-- work-memory:entry-sha256 \2 ([a-f0-9]{64}) -->\n"
        r"<!-- /work-memory:activity \2 -->$",
        text,
    )
    return tuple(
        (activity_id, payload_digest, prefix)
        for prefix, activity_id, payload_digest, checksum in matches
        if sha256(prefix.encode()).hexdigest() == checksum
    )


def _freeze_daily(binding: CaptureBinding, outcome: DailyOutcome) -> str:
    """Render exact safe job bytes or an intact same-owner historical no-op.

    Returns original bytes on exact stable-ID retry. ValueError rejects edited,
    conflicting or foreign-owner activities; ordinary live evidence/proof checks
    remain mandatory before acceptance. CaptureDenied rejects unknown provenance.
    """
    receipt = binding.authority.origin_receipt(binding.sealed)
    if receipt.proposal.content != _payload(outcome):
        raise ValueError("Sealed daily payload mismatch")
    old = receipt.proposal.expected
    _evidence(binding.access, outcome)
    _proofs(outcome, binding.claims)
    marker = f"<!-- work-memory:activity {outcome.activity_id} "
    if old is not None and marker in old:
        owner = _owner(binding)
        matches = [
            section
            for section in _sections(old)
            if section[0] == outcome.activity_id
            and section[1] == sha256(_payload(outcome).encode()).hexdigest()
            and (
                (owner is not None and _section_owner(section[2]) == owner)
                or (
                    owner is None
                    and outcome.follow_up is None
                    and _section_owner(section[2]) is None
                    and section[2]
                    .splitlines()
                    .count("- Original project: " + receipt.origin.location)
                    == 1
                )
            )
        ]
        if len(matches) != 1 or old.count(marker) != 1:
            raise ValueError("Duplicate, edited or foreign activity")
        _metadata(old)
        return old
    appended = _entry(binding, outcome, old)
    if binding.issue_links and len(appended.encode()) > 8192:
        appended = _entry(replace(binding, issue_links=()), outcome, old)
    if len(appended.encode()) > 8192:
        raise ValueError("Daily generated append exceeds bound")
    return (old or "") + appended


def capture(binding: CaptureBinding, outcome: DailyOutcome) -> CaptureResult:
    """Apply one evidenced outcome through host binding; return actual file receipts.

    binding is host-provided, outcome is an untrusted narrow payload. Invalid
    shape/evidence/stage/ownership returns failed without effects. Conflicts or
    current authority vetoes return pending, never accepted. No durable job exists.
    OSError may propagate; file persistence is reported only after actual rename
    or an exact already-persisted entry read. No live producer is revalidated.
    """
    if not isinstance(binding, CaptureBinding) or not _valid(outcome):
        return _result("failed", "invalid-outcome")
    if (
        not isinstance(binding.access, ReadAccess)
        or not isinstance(binding.authority, CaptureAuthority)
        or _denial(binding.access)
        or binding.access.vault != binding.authority.vault
    ):
        return _result("failed", "unverified-work-profile")
    try:
        receipt = binding.authority.origin_receipt(binding.sealed)
        if receipt.proposal.content != _payload(outcome):
            return _result("failed", "sealed-outcome-mismatch")
        original_target = binding.access.vault / receipt.proposal.destination
        if original_target.resolve() != original_target or original_target.is_symlink():
            return _result("failed", "unsafe-path")
        expected_target = binding.authority.daily_destination(
            binding.recorded_at.astimezone(binding.timezone).date()
        )
        if receipt.proposal.destination != expected_target:
            return _result("failed", "sealed-daily-scope-mismatch")
        old = receipt.proposal.expected
        if old is not None:
            digest = sha256(_payload(outcome).encode()).hexdigest()
            marker = f"<!-- work-memory:activity {outcome.activity_id} "
            if marker in old:
                owner = _owner(binding)
                # Actor identity is optional for non-task outcomes. An intact
                # exact retry from the same original project creates no task
                # ownership; follow-up paths still require a known actor.
                matches = tuple(
                    section
                    for section in _sections(old)
                    if section[0] == outcome.activity_id
                    and section[1] == digest
                    and (
                        (owner is not None and _section_owner(section[2]) == owner)
                        or (
                            owner is None
                            and outcome.follow_up is None
                            and _section_owner(section[2]) is None
                            and section[2]
                            .splitlines()
                            .count("- Original project: " + receipt.origin.location)
                            == 1
                        )
                    )
                )
                if len(matches) != 1 or old.count(marker) != 1:
                    return _result("failed", "duplicate-or-edited-activity")
                _metadata(old)
                _proofs(outcome, binding.claims)
                if binding.authority.read_daily_receipt(binding.sealed) != old:
                    return _result("pending", "authority-or-revision-conflict")
                revision = sha256(old.encode()).hexdigest()
                return CaptureResult(
                    "applied",
                    (
                        FileReceipt(
                            NoteRef(expected_target),
                            revision,
                            revision,
                            (outcome.activity_id,),
                        ),
                    ),
                )
        appended = _entry(binding, outcome, old)
        if len(appended.encode()) > 8192:
            return _result("failed", "entry-too-large")
        target = binding.access.vault / expected_target
        if target.resolve() != target or target.is_symlink():
            return _result("failed", "unsafe-path")
        content = (old or "") + appended
        actual = binding.authority.read_daily_receipt(binding.sealed)
        # Retry after this exact application: verify bytes, do not create a job or
        # rewrite the note. This is local single-note idempotence, not #10 recovery.
        if actual != content:
            marker = f"<!-- work-memory:activity {outcome.activity_id} "
            if old is not None and marker in old:
                return _result("failed", "duplicate-activity-id")
            prepared = binding.authority.prepare_daily_receipt(binding.sealed, appended)
            binding.authority.commit(prepared)
        new_revision = sha256(content.encode()).hexdigest()
        old_revision = sha256(old.encode()).hexdigest() if old is not None else None
        return CaptureResult(
            "applied",
            (
                FileReceipt(
                    NoteRef(expected_target),
                    old_revision,
                    new_revision,
                    (outcome.activity_id,),
                ),
            ),
        )
    except CaptureDenied:
        return _result("pending", "authority-or-revision-conflict")
    except (ValueError, UnicodeError, TypeError, AttributeError):
        return _result("failed", "invalid-evidence-or-ownership")
