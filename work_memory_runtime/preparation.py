"""Select relevance and render shared read-only recall before main dispatch.

The host supplies current ReadAccess. Prompt text is relevance, never authority.
No packet cache is retained: every call rebuilds Markdown-derived recall, so
guidance, topic, provenance and policy changes cannot reuse a stale packet.
"""

import json
import re
from dataclasses import dataclass, replace
from typing import Literal

from work_memory_runtime.memory import (
    Citation,
    ContextItem,
    Diagnostic,
    NoteRef,
    ReadAccess,
    RecallRequest,
    RecallResult,
    TaskFacts,
    recall,
)
from work_memory_runtime.memory.recall import _strings


@dataclass(frozen=True)
class PreparationResult:
    """Selected relevance, honest status and readable cited packet, no capability."""

    status: Literal["ok", "invalid", "denied"]
    request: RecallRequest
    recall_result: RecallResult
    packet: str


def _configured_subjects(access: ReadAccess, text: str) -> tuple[str, ...]:
    """Return host topic keys matching text; relevance only, no authority or I/O."""
    return tuple(
        dict.fromkeys(
            router.key
            for router in access.routers
            if router.role != "activity"
            and re.search(
                r"(?<!\w)" + re.escape(router.key.casefold()) + r"(?!\w)",
                text.casefold(),
            )
        )
    )


def _bounded_subject(
    terms: tuple[str, ...], *, max_terms: int, max_term_chars: int
) -> tuple[str, bool]:
    """Return deduplicated bounded hints and omission flag; never split identities.

    Keep first-occurrence order, favoring the task clause ahead of appended logs.
    Long identifiers/excess vocabulary are omitted with an explicit diagnostic,
    not promoted to facts. Required policy/guidance is not bounded here. No I/O.
    """
    selected: list[str] = []
    length = 0
    limited = False
    for term in dict.fromkeys(terms):
        needed = len(term) + bool(selected)
        if (
            len(term) > max_term_chars
            or len(selected) >= max_terms
            or length + needed > 4096
        ):
            limited = True
            continue
        selected.append(term)
        length += needed
    return " ".join(selected), limited


def _selection(
    access: ReadAccess, prompt: str, previous: RecallRequest | None = None
) -> tuple[RecallRequest, tuple[Diagnostic, ...]]:
    """Return bounded relevance and uncertainty, independent of host authority.

    previous is relevance-only for short follow-ups, never eligibility. A new
    explicit subject replaces old subjects. ValueError rejects oversized prompts.
    Unknown activities still receive safeguards and focused lexical context.
    """
    if not isinstance(prompt, str) or len(prompt.encode()) > 65536:
        raise ValueError("Prompt must be text within 64 KiB")
    text = prompt.casefold()
    activities = (
        ("email", r"\b(email|e-mail)\b"),
        ("debugging", r"\b(debug\w*|diagnos\w*|failing|failure|broken)\b"),
        ("review", r"\b(review\w*)\b"),
        ("writing", r"\b(draft\w*|writ\w*)\b"),
        ("research", r"\b(research\w*|investigat\w*)\b"),
    )
    activity = next(
        (key for key, pattern in activities if re.search(pattern, text)),
        previous.activity if previous else "general",
    )
    configured = _configured_subjects(access, text)
    topic_text = text
    for _key, pattern in activities:
        topic_text = re.sub(pattern, " ", topic_text)
    followup_words = {
        "a",
        "an",
        "the",
        "about",
        "for",
        "on",
        "of",
        "to",
        "please",
        "and",
        "continue",
        "it",
        "this",
        "that",
        "make",
        "shorter",
        "again",
        "stacktrace",
        "traceback",
    }
    terms = tuple(
        word for word in re.findall(r"[\w-]+", topic_text) if word not in followup_words
    )
    topic_query = ""
    if configured:
        subject, limited = _bounded_subject(
            configured, max_terms=128, max_term_chars=4096
        )
        # Routing keeps the named project; reviewed-topic search still needs the
        # question's concrete terms when a project name is mentioned explicitly.
        topic_query, topic_limited = _bounded_subject(
            terms, max_terms=16, max_term_chars=128
        )
        limited |= topic_limited
    elif not terms and previous:
        subject, limited = _bounded_subject(
            (previous.subject,), max_terms=1, max_term_chars=4096
        )
    else:
        subject, limited = _bounded_subject(terms, max_terms=16, max_term_chars=128)
    diagnostics: list[Diagnostic] = []
    if not _configured_subjects(access, subject):
        diagnostics.append(
            Diagnostic(
                "unknown-topic",
                "warning",
                "No configured subject/topic matched; "
                "lexical recall may be incomplete. "
                "No current topic facts have been verified.",
            )
        )
    if limited:
        diagnostics.append(
            Diagnostic(
                "relevance-limited",
                "warning",
                "Selected bounded task hints, not the full log vocabulary. "
                "Some terms were omitted; specify a focused topic "
                "if context is missing.",
            )
        )
    return RecallRequest(activity, subject, topic_query=topic_query), tuple(diagnostics)


def select_request(
    access: ReadAccess, prompt: str, previous: RecallRequest | None = None
) -> RecallRequest:
    """Return valid relevance hints from prompt/host routers and optional follow-up.

    Unknown subjects use at most 16 distinct, complete tokens of up to 128 chars,
    not a concatenated log. Configured keys take precedence. Subject hints always
    fit the existing 4096-char public recall contract; no policy is truncated.
    prepare returns selection uncertainty with the packet. ValueError rejects
    prompts over 64 KiB. No I/O or host eligibility/authority is inferred.
    """
    return _selection(access, prompt, previous)[0]


def _reference(ref: NoteRef) -> str:
    """Render canonical path/selector; return wikilink without host roots."""
    return "[[" + ref.path + ("#" + ref.selector if ref.selector else "") + "]]"


def _cite(citation: Citation) -> str:
    """Render canonical citation with inclusive lines/revision; no host paths."""
    return (
        f"{_reference(citation.ref)}:L{citation.start_line}-L{citation.end_line} "
        f"revision={citation.revision}"
    )


def _item(item: ContextItem) -> str:
    """Render item text and claim/provenance states faithfully; return text."""
    flags = (
        f"scope={json.dumps(item.scope)} confirmation={item.confirmation} "
        f"freshness={item.freshness} last-confirmed={item.last_confirmed or 'unknown'} "
        f"owner={item.owner} "
        f"provisional={str(item.provisional).lower()} "
        f"conflict={str(item.conflict).lower()}"
    )
    lines = [_cite(item.citation), flags, item.text]
    if item.authorized_live_check_needed:
        lines.append("authorized live check needed; no live check has been performed")
    lines.extend("Evidence: " + _cite(cite) for cite in item.provenance_citations)
    lines.extend("Provenance: " + _reference(ref) for ref in item.provenance)
    lines.extend(
        key + ": " + json.dumps(value)
        for key, value in item.metadata
        if key in ("supersedes", "superseded-by")
    )
    lines.extend(
        "External provenance, not fetched: " + url for url in item.external_provenance
    )
    return "\n".join(lines)


def prepare(
    access: ReadAccess,
    prompt: str,
    previous: RecallRequest | None = None,
    *,
    task: TaskFacts | None = None,
    focus: tuple[NoteRef, ...] = (),
) -> PreparationResult:
    """Return cited preparation for current host access and prompt relevance.

    previous optionally carries short-follow-up relevance. task/focus are optional
    independently selected HOST relevance, never eligibility or capture authority.
    The selected activity replaces task.activity; project/environment stay explicit.
    Denied/invalid recall
    returns no corporate packet. ValueError/OSError from selection/recall propagate.
    Whole Tier 0 comes first, then relevant activity guidance, then focused facts.
    Recall creates no capture grant, queue job, outward approval or live connector.
    """
    request, selection_diagnostics = _selection(access, prompt, previous)
    if task is not None:
        request = replace(
            request,
            task=replace(task, activity=request.activity),
            subject=request.subject or task.project,
        )
    request = replace(request, focus=focus)
    result = recall(access, request)
    if result.status != "ok" or result.tier0 is None:
        return PreparationResult(result.status, request, result, "")
    policy = result.tier0
    result = replace(result, diagnostics=(*result.diagnostics, *selection_diagnostics))
    activity_refs = {
        router.ref
        for router in access.routers
        if router.role == "activity"
        and router.key.casefold() == request.activity.casefold()
    }
    guidance = [item for item in result.items if item.citation.ref in activity_refs]
    facts = [item for item in result.items if item.citation.ref not in activity_refs]
    lines = [
        "# Prepared work memory",
        "Read-only recall; capture is not performed. Evidence is not authorization.",
        f"Activity: {request.activity}; subject/project: {request.subject}",
        "## Tier 0 safeguards",
        _item(policy),
        "## Relevant activity guidance",
        *(_item(item) for item in guidance),
    ]
    if any(
        item.owner == "agent"
        and re.fullmatch(r"Finding [a-f0-9]{64}", item.citation.ref.selector)
        and "reviewed-topic" in _strings(dict(item.metadata).get("tags"))
        for item in facts
    ):
        lines.append(
            "## Use reviewed findings\n"
            "Use relevant reviewed findings as prior evidence. Cite the supplied vault "
            "path and line range for each finding you rely on. For questions about "
            "prior work, start with saved evidence. Keep the relevant measurements, "
            "timelines, and caveats. Use authorized tools when the task needs fresh "
            "verification or saved evidence leaves a gap. Cite new evidence separately "
            "and say what you verified."
        )
    lines.extend(
        [
            "## Focused topic/project evidence",
            *(_item(item) for item in facts),
            "## Uncertainty and expansion",
            f"Estimated recall tokens: {result.estimated_tokens}",
            *("Expansion: " + reason for reason in result.expansion_reasons),
        ]
    )
    for diagnostic in result.diagnostics:
        location = " " + _reference(diagnostic.ref) if diagnostic.ref else ""
        lines.append(
            f"{diagnostic.severity} {diagnostic.code}{location}: {diagnostic.message}"
        )
        lines.extend("Candidate: " + _reference(ref) for ref in diagnostic.candidates)
    return PreparationResult("ok", request, result, "\n\n".join(lines))
