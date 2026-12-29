"""Host-only, checked single-note publication. No durable job acceptance/recovery."""

import json
import re
import secrets
from dataclasses import asdict, dataclass
from datetime import date, datetime
from difflib import unified_diff
from hashlib import sha256
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Literal, cast
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

from ..capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    CheckpointAuthority,
    ExecutionBinding,
    MemoryCaptureGrant,
    Proposal,
    SealedProposal,
)
from ..support import Deadline, JSONValue
from .common import (
    _ID,
    _SECRET,
    Evidence,
    _materialize_evidence,
    _origin_owner,
    _reference,
    _safe_metadata,
    _text,
    _valid_evidence,
)
from .recall import (
    Diagnostic,
    NoteRef,
    ReadAccess,
    _claim_diagnostics,
    _denial,
    _document,
    _Index,
    _metadata,
    _strings,
)

if TYPE_CHECKING:
    from ..native_capture import NativeOrigin
    from .checkpoints import CheckpointStore


@dataclass(frozen=True)
class FileReceipt:
    """Canonical note, old/new byte revisions and applied activity/change IDs."""

    ref: NoteRef
    old_revision: str | None
    new_revision: str
    activity_ids: tuple[str, ...]


@dataclass(frozen=True)
class CaptureResult:
    """Honest direct application status, receipts and safe structured diagnostics.

    job_id is always None. Pending denotes an in-memory binding, not durably
    accepted/recoverable storage. Applied requires actual checked note persistence.
    """

    status: Literal["applied", "pending", "failed"]
    files: tuple[FileReceipt, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()
    job_id: None = None


def _result(status: Literal["pending", "failed"], code: str) -> CaptureResult:
    """Return safe diagnostic for status/code; never echo payloads or exceptions."""
    message = (
        "Current checks vetoed this invocation; "
        "prior applied receipts remain historical"
        if code == "authority-or-revision-conflict"
        else code
    )
    return CaptureResult(status, diagnostics=(Diagnostic(code, "error", message),))


@dataclass(frozen=True)
class Publication:
    """Stable change ID, canonical domain JSON object and exact evidence envelope.

    Domain codecs must reject unknown/malformed fields and validate meaning before
    host admission. This common envelope does not prove confirmation or root cause.
    canonical_payload uses json.dumps(sort_keys=True, ensure_ascii=False).
    """

    change_id: str
    canonical_payload: str
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class NoteUpdate:
    """Host-generated complete note with frontmatter and replacement managed body.

    Workers never submit this type. Creation preserves its exact frontmatter and
    wraps its body in an owned integrity-checked section. Updates preserve existing
    frontmatter and all bytes outside that section. No automatic unowned append.
    Domain logic must retain accepted claims/decisions and report semantic conflict.
    """

    content: str


@dataclass(frozen=True)
class PublicationBinding:
    """Host seal, fixed trusted access and timestamp, never deserialized worker data."""

    authority: CaptureAuthority
    sealed: SealedProposal
    access: ReadAccess
    recorded_at: datetime


def publication_payload(publication: Publication) -> str:
    """Return bounded canonical proposal including publication's evidence envelope.

    Used by the trusted observer to compare the actual completed proposal before
    binding. ValueError rejects unsafe/malformed/noncanonical JSON or >8 KiB.
    No I/O or custom object hooks. This is not domain validation or proof issuance.
    """
    try:
        if not (
            isinstance(publication, Publication)
            and isinstance(publication.change_id, str)
            and _ID.fullmatch(publication.change_id)
            and isinstance(publication.canonical_payload, str)
            and len(publication.canonical_payload.encode()) <= 8192
            and _valid_evidence(publication.evidence)
        ):
            raise ValueError("Invalid publication")
        decoded = json.loads(publication.canonical_payload)
        if not isinstance(decoded, dict) or not decoded:
            raise ValueError("Domain payload must be a JSON object")
        pending: list[tuple[object, int]] = [(decoded, 0)]
        count = 0
        while pending:
            value, depth = pending.pop()
            count += 1
            if depth > 16 or count > 2048:
                raise ValueError("Domain payload exceeds structural bounds")
            if isinstance(value, dict):
                if any(_SECRET.search(key + "=") for key in value):
                    raise ValueError("Unsafe domain field")
                pending.extend((k, depth + 1) for k in value)
                pending.extend((v, depth + 1) for v in value.values())
            elif isinstance(value, list):
                pending.extend((v, depth + 1) for v in value)
            elif isinstance(value, str) and (
                "\x00" in value
                or "<!--" in value
                or "-->" in value
                or _SECRET.search(value)
            ):
                raise ValueError("Unsafe domain text")
        if json.dumps(decoded, sort_keys=True, ensure_ascii=False, allow_nan=False) != (
            publication.canonical_payload
        ):
            raise ValueError("Noncanonical domain payload")
        payload = json.dumps(asdict(publication), sort_keys=True, ensure_ascii=False)
        if len(payload.encode()) > 8192:
            raise ValueError("Publication envelope exceeds 8 KiB")
        return payload
    except (TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid publication") from exc


def decode_article(payload: str) -> tuple[Publication, str]:
    """Decode a closed article proposal and return the publication and safe title."""
    value = json.loads(payload)
    if (
        not isinstance(value, dict)
        or set(value) != {"change_id", "canonical_payload", "evidence"}
        or not isinstance(value["canonical_payload"], str)
        or not isinstance(value["evidence"], list)
        or not 1 <= len(value["evidence"]) <= 3
    ):
        raise ValueError("Closed article evidence envelope required")
    evidence: list[Evidence] = []
    for item in value["evidence"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"text", "role", "citation"}
            or item["role"] != "interpretation"
            or item["citation"] is not None
            or not _text(item["text"], 600)
            or not all(
                _topic_link(link.rstrip(".,;:!"))
                for link in re.findall(r"https?://[^\s<>()\[\]`]+", item["text"])
            )
        ):
            raise ValueError("Article evidence requires bounded verbatim excerpts")
        evidence.append(Evidence(item["text"], role="interpretation"))
    publication = Publication(
        value["change_id"], value["canonical_payload"], tuple(evidence)
    )
    if publication_payload(publication) != payload:
        raise ValueError("Canonical article envelope required")
    return publication, _article_fields(publication)["title"]


def _article_fields(publication: Publication) -> dict[str, str]:
    """Return the checked article fields without interpreting or verifying claims."""
    fields = json.loads(publication.canonical_payload)
    if (
        not isinstance(fields, dict)
        or set(fields) != {"schema", "title", "summary", "scope", "limitations"}
        or fields["schema"] != "article-v1"
        or not _text(fields["title"], 120)
        or not re.fullmatch(r"\w[\w .()+,-]{0,95}", fields["title"])
        or fields["title"] != fields["title"].strip().rstrip(".")
        or not _text(fields["summary"], 512)
        or not _text(fields["scope"], 256)
        or not _text(fields["limitations"], 256)
        or not all(text.isprintable() for text in fields.values())
    ):
        raise ValueError(
            "Bounded article title, summary, scope and limitations required"
        )
    return fields


def bind_publication(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    publication: Publication,
    *,
    destination: NoteRef,
    recorded_at: datetime,
    execution_id: str,
) -> PublicationBinding:
    """Validate host publication/access/evidence/destination and seal one proposal.

    authority/source and execution_id must refer to verified completed runtime
    state matching publication_payload, not claimed worker provenance. destination
    is one exact host-selected note. recorded_at must be timezone-aware. Returns
    in-memory binding only; no note/folder/job writes. ValueError/CaptureDenied
    reject admission; OSError/UnicodeError propagate from bounded source reads.
    """
    payload = publication_payload(publication)
    if not (
        isinstance(authority, CaptureAuthority)
        and isinstance(access, ReadAccess)
        and not _denial(access)
        and access.vault == authority.vault
        and isinstance(destination, NoteRef)
        and _text(destination.path, 4096)
        and _reference(destination.path)
        and not destination.selector
        and _text(execution_id, 256)
        and isinstance(recorded_at, datetime)
        and recorded_at.utcoffset() is not None
    ):
        raise ValueError("Invalid publication admission or work profile")
    expected = authority.snapshot(source, destination.path)
    _materialize_evidence(access, publication.evidence)
    sealed = authority.seal(
        source, Proposal(destination.path, payload, expected), execution_id=execution_id
    )
    return PublicationBinding(authority, sealed, access, recorded_at)


def _note(
    access: ReadAccess, path: str, content: str, *, index: _Index | None = None
) -> tuple[str, str]:
    """Validate generated content/links using shared parser; return header/body.

    ValueError rejects unsafe metadata or unresolved links. OSError propagates.
    Existing unrelated vault diagnostics are not echoed or treated as permission.
    """
    if (
        not isinstance(content, str)
        or not content.strip()
        or len(content.encode()) > 8192
    ):
        raise ValueError("Generated note exceeds bounds")
    if any(c in content for c in ("\x00", "<!--", "-->")) or _SECRET.search(content):
        raise ValueError("Unsafe generated note")
    fields, offset = _metadata(content)
    if (
        not offset
        or not _safe_metadata(fields)
        or not _text(fields.get("title"), 256)
        or fields.get("type")
        not in ("concept", "entity", "synthesis", "project", "debrief", "reading")
        or not _strings(fields.get("tags"))
        or not _strings(fields.get("sources"))
        or set(_strings(fields.get("tags"))) & {"policy", "safeguard", "safeguards"}
        or not fields.get("created")
        or not fields.get("updated")
    ):
        raise ValueError("Required generated note metadata missing")
    for source in _strings(fields.get("sources")):
        match = re.fullmatch(r"\[\[([^\[\]]+)\]\]", source)
        if match is None:
            raise ValueError("Source must be a qualified vault wikilink")
        target = match[1].split("|", 1)[0].split("#", 1)[0]
        path_reference = target if target.endswith(".md") else target + ".md"
        root_source = access.vault / path_reference
        exact_root = path_reference in ("AGENTS.md", "CLAUDE.md", "GLOSSARY.md") and (
            root_source.is_file()
            and not root_source.is_symlink()
            and root_source.resolve() == root_source
        )
        if not _reference(path_reference) and not exact_root:
            raise ValueError("Source must be a qualified vault wikilink")
    if fields.get("type") == "debrief":
        incident = fields.get("incident-date")
        if not isinstance(incident, str) or not _text(fields.get("severity"), 64):
            raise ValueError("Debrief requires incident-date and severity")
        if date.fromisoformat(incident).isoformat() != incident:
            raise ValueError("Invalid debrief incident date")
    doc = _document(path, content.encode())
    if any(d.severity == "error" for d in _claim_diagnostics(doc)):
        raise ValueError("Unsafe generated metadata")
    _final_links(access, path, content, index=index)
    lines = content.splitlines(keepends=True)
    return "".join(lines[:offset]), "".join(lines[offset:])


def _final_links(
    access: ReadAccess, path: str, content: str, *, index: _Index | None = None
) -> None:
    """Validate actual candidate header/body links without changing its bytes.

    Returns None. ValueError rejects unresolved/ambiguous references and unsafe
    parsed metadata. Generated comments are allowed only by the reviewed renderer.
    The index-owned prospective-note API is deferred to its separate owner.
    """
    doc = _document(path, content.encode())
    if not _safe_metadata(doc.fields):
        raise ValueError("Unsafe final metadata")
    edges = doc.sources + tuple(
        link for fragment in doc.fragments for link in fragment.links
    )
    if not edges:
        raise ValueError("Generated note requires relevant wikilinks")
    if index is None:
        targets = tuple(link.target for link in edges if link.target)
        exact_paths = (
            tuple(target.removesuffix(".md") + ".md" for target in targets)
            if all("/" in target for target in targets)
            else None
        )
        index = _Index(access, exact_paths=exact_paths)
    index.paths.add(path)
    for candidates in index.names.values():
        candidates.discard(path)
    index.names.setdefault(PurePosixPath(path).stem, set()).add(path)
    for alias in _strings(doc.fields.get("aliases")):
        index.names.setdefault(alias, set()).add(path)
    index.documents[path] = doc
    linked = False
    for edge in edges:
        resolved = index.resolve(edge, path)
        if resolved is None:
            raise ValueError("Generated link cannot resolve safely")
        linked |= resolved.path != path
    if not linked:
        raise ValueError("Generated note requires another relevant note")


def _managed(text: str, owner: str) -> tuple[int, int, str, str, str] | None:
    """Return intact owned section offsets/ID/payload/render digests or None.

    ValueError refuses edited, duplicated or malformed markers. Checksums detect
    human changes, not malicious main-host tampering. Owner alone is insufficient.
    """
    start = f"<!-- work-memory:publication {owner} -->"
    end = f"<!-- /work-memory:publication {owner} -->"
    if start not in text and end not in text:
        return None
    pattern = (
        r"(?m)^" + re.escape(start) + r"\n"
        r"Change: ([A-Za-z0-9_-]+) ([a-f0-9]{64}) ([a-f0-9]{64})\n"
        r"[\s\S]*?^<!-- work-memory:publication-sha256 ([a-f0-9]{64}) -->\n"
        + re.escape(end)
        + r"\n"
    )
    matches = list(re.finditer(pattern, text))
    if len(matches) != 1 or text.count(start) != 1 or text.count(end) != 1:
        raise ValueError("Malformed managed section")
    match = matches[0]
    prefix = match.group(0).split("<!-- work-memory:publication-sha256 ", 1)[0]
    if sha256(prefix.encode()).hexdigest() != match[4]:
        raise ValueError("Human-edited managed section")
    return match.start(), match.end(), match[1], match[2], match[3]


class _PublicationPending(ValueError):
    """Frozen generation cannot safely replace this target."""


def _freeze_publication(
    binding: PublicationBinding, publication: Publication, update: NoteUpdate | None
) -> tuple[str, tuple[str, ...]]:
    """Generate exact safe bytes/support before acceptance, without committing.

    Inputs are reviewed host objects. Returns frozen bytes and validated evidence.
    ValueError rejects unsafe claims/ownership; _PublicationPending denotes a
    protected unowned or oversized replacement. Ordinary sources are checked live.
    """
    payload = publication_payload(publication)
    receipt = binding.authority.origin_receipt(binding.sealed)
    if receipt.proposal.content != payload:
        raise ValueError("Sealed publication mismatch")
    if not binding.authority._is_publication(receipt.proposal.destination):
        raise ValueError("Publication cannot replace daily history")
    owner = _origin_owner(binding.authority, binding.sealed)
    if owner is None:
        raise ValueError("Unknown publication owner")
    if update is None:
        current = binding.authority.origin_receipt(binding.sealed)
        return _freeze_article(binding, current.proposal, publication, owner)
    return _freeze_note(
        binding.access,
        receipt.proposal,
        owner,
        binding.recorded_at,
        publication,
        update,
    )


def _freeze_note(
    access: ReadAccess,
    proposal: Proposal,
    owner: str,
    recorded_at: datetime,
    publication: Publication,
    update: NoteUpdate,
    *,
    index: _Index | None = None,
    append: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Render exact owned bytes from a checked snapshot; reject unsafe updates."""
    header, body = _note(access, proposal.destination, update.content, index=index)
    evidence = _materialize_evidence(access, publication.evidence)
    digest = sha256(proposal.content.encode()).hexdigest()
    rendered = sha256(update.content.encode()).hexdigest()
    old = proposal.expected
    section = None
    if old is not None:
        fields, _ = _metadata(old)
        if fields.get("type") in ("adr", "policy", "safeguard", "safeguards") or (
            set(_strings(fields.get("tags"))) & {"policy", "safeguard", "safeguards"}
        ):
            raise ValueError("Protected publication record")
        section = _managed(old, owner)
        if section is None and not append:
            raise _PublicationPending("Unmanaged publication target")
        if section is not None and section[2] == publication.change_id:
            if section[3:] != (digest, rendered):
                raise ValueError("Duplicate publication identity")
            _final_links(access, proposal.destination, old, index=index)
            return old, evidence
    prefix = (
        f"<!-- work-memory:publication {owner} -->\n"
        f"Change: {publication.change_id} {digest} {rendered}\n"
        f"Recorded: {recorded_at.isoformat()}\n\n"
        + body.rstrip("\n")
        + "\n\nEvidence:\n"
        + "\n".join(evidence)
        + "\n"
    )
    managed = (
        prefix
        + "<!-- work-memory:publication-sha256 "
        + sha256(prefix.encode()).hexdigest()
        + " -->\n"
        + f"<!-- /work-memory:publication {owner} -->\n"
    )
    if old is None:
        content = header + managed
    elif section is None:
        content = old + "\n\n" + managed
    else:
        content = old[: section[0]] + managed + old[section[1] :]
    if len(content.encode()) > 8192:
        raise _PublicationPending("Publication rewrite too large")
    _final_links(access, proposal.destination, content, index=index)
    return content, evidence


def _freeze_article(
    binding: PublicationBinding,
    proposal: Proposal,
    publication: Publication,
    owner: str,
) -> tuple[str, tuple[str, ...]]:
    """Render a source-backed provisional article against the current snapshot."""
    fields = _article_fields(publication)
    title = fields["title"]
    directory = binding.access.article_directory
    if directory is None or proposal.destination != f"{directory}/{title}.md":
        raise ValueError("Article outside the selected project's directory")
    subject = next(
        (r.ref.path for r in binding.access.routers if r.role == "subject"), ""
    )
    if not _reference(subject) or subject == proposal.destination:
        raise ValueError("Article requires a different project source note")
    exact = binding.authority.vault / proposal.destination
    if any(
        p.name != exact.name and p.name.casefold() == exact.name.casefold()
        for p in exact.parent.glob("*.md")
    ):
        raise _PublicationPending("Article title has a case-insensitive collision")
    old = proposal.expected
    index = (
        _Index(binding.access, exact_paths=(subject,))
        if old is None
        else _Index(
            binding.access,
            note_scope=binding.access.note_scope,
            shared_notes=binding.access.shared_notes,
            headers_only=True,
        )
    )
    link = f"[[{subject.removesuffix('.md')}]]"
    header = (
        "---\n"
        f"title: {json.dumps(title, ensure_ascii=False)}\ntype: concept\n"
        f"tags: [work-article]\nsources: {json.dumps([link], ensure_ascii=False)}\n"
        f"created: {binding.recorded_at.date()}\n"
        f"updated: {binding.recorded_at.date()}\n"
        "owner: agent\nconfirmation: provisional\n---\n"
    )
    previous = f"Related project: {link}"
    if old is not None:
        existing, _ = _metadata(old)
        if existing.get("type") not in ("concept", "entity", "synthesis", "reading"):
            raise _PublicationPending("Existing destination is not an ordinary article")
        section = _managed(old, owner)
        if section is not None:
            previous = (
                old[section[0] : section[1]]
                .split("\n\n", 1)[1]
                .rsplit("\n\nEvidence:\n", 1)[0]
            )
    heading = (
        f"### Finding {sha256(publication.canonical_payload.encode()).hexdigest()}"
    )
    if old is not None and heading in old.splitlines():
        _final_links(binding.access, proposal.destination, old, index=index)
        return old, _materialize_evidence(binding.access, publication.evidence)
    parser = MarkdownIt("commonmark", {"html": False}).enable("table")
    sources = dict.fromkeys(
        link
        for item in publication.evidence
        for link in _visible_topic_material(item.text, parser)[1]
    )
    body = [
        previous,
        heading,
        "Verification: provisional. Based on retained work-session evidence.",
        f"Scope: {_inline_quote(fields['scope'])}",
        f"Limitations: {_inline_quote(fields['limitations'])}",
        f"Summary: {_inline_quote(fields['summary'])}",
        "Evidence from the saved turn:\n"
        + "\n".join(f"- {_inline_quote(item.text)}" for item in publication.evidence),
        f"Source: Work checkpoint {publication.change_id}.",
    ]
    if sources:
        body.append(
            "Original source links:\n"
            + "\n".join(f"- <{source}>" for source in sources)
        )
    return _freeze_note(
        binding.access,
        proposal,
        owner,
        binding.recorded_at,
        publication,
        NoteUpdate(header + "\n".join(body) + "\n"),
        index=index,
        append=True,
    )


@dataclass(frozen=True)
class _TopicRequest:
    topic: str
    quote: str
    scope: str
    limitations: str
    details: tuple[str, ...] = ()
    omitted: bool = False

    def validate(self) -> None:
        """Reject unsafe titles, excerpts, and caveats or oversized material."""
        if not (
            re.fullmatch(r"\w[\w .()+,-]{0,95}", self.topic)
            and self.topic == self.topic.strip().rstrip(".")
            and _text(self.topic, 192)
            and _topic_block(self.quote)
            and _text(self.scope, 256)
            and _text(self.limitations, 512)
            and all(text.isprintable() for text in (self.scope, self.limitations))
            and len(self.details) <= 5
            and all(_topic_block(block) for block in self.details)
            and sum(len(block.encode()) for block in (self.quote, *self.details))
            <= 2800
        ):
            raise ValueError("Bounded topic, evidence, scope and limitations required")


@dataclass(frozen=True)
class _TopicSource:
    checkpoint: str
    message: str
    revision: str
    recorded_at: str
    partial: bool


def _topic_sources(
    inputs: "CheckpointStore",
    origin: "NativeOrigin",
    quote: str,
    *,
    checkpoint: str | None = None,
    message_id: str | None = None,
    details: tuple[str, ...] = (),
) -> tuple[_TopicSource, ...]:
    """Find exact assistant-text excerpts in validated ordinary checkpoints.

    Requires the controller lock and fresh work read access. Refresh the input
    ledger and return up to two distinct matches for the verified origin. Exclude
    pre-loss, foreign and tool-only evidence. Owner/I/O errors propagate.
    """
    sources: dict[tuple[str, str], _TopicSource] = {}
    for key, record in _topic_records(inputs, origin).items():
        if checkpoint is not None and key != checkpoint:
            continue
        for source, parts in _assistant_text(key, record):
            if (message_id is not None and source.message != message_id) or not all(
                any(block in part for part in parts) for block in (quote, *details)
            ):
                continue
            sources.setdefault((source.message, source.revision), source)
            if len(sources) > 1:
                return tuple(sources.values())
    return tuple(sources.values())


def _topic_records(
    inputs: "CheckpointStore", origin: "NativeOrigin"
) -> dict[str, dict[str, object]]:
    """Refresh the checked ledger and select ordinary records of this verified birth."""
    inputs._refresh()
    identity = asdict(origin)
    del identity["incarnation"]
    identity["native_created_at"] = origin.native_created_at.isoformat()
    return {
        key: record
        for key, record in sorted(inputs._records.items())
        if record.get("kind") is None
        and all(
            cast(dict[str, object], record["origin"]).get(field) == value
            for field, value in identity.items()
        )
    }


def _assistant_text(
    key: str, record: dict[str, object]
) -> list[tuple[_TopicSource, tuple[str, ...]]]:
    """Extract only assistant text and its exact durable revision; no tool payloads."""
    messages: list[tuple[_TopicSource, tuple[str, ...]]] = []
    for message in cast(list[dict[str, str]], record["messages"]):
        message_id = message["message_id"]
        if message["role"] != "assistant" or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,256}", message_id
        ):
            continue
        canonical = message["canonical"]
        native = json.loads(canonical)
        content = native.get("content") if isinstance(native, dict) else None
        parts = (
            tuple(
                part["text"]
                for part in content
                if isinstance(part, dict)
                and part.get("type") == "text"
                and isinstance(part.get("text"), str)
            )
            if isinstance(content, list)
            else ()
        )
        source = _TopicSource(
            key,
            message_id,
            sha256(canonical.encode()).hexdigest(),
            message["recorded_at"],
            "coverage" in record,
        )
        messages.append((source, parts))
    return messages


def _suggest_topic(
    inputs: "CheckpointStore", origin: "NativeOrigin", title: JSONValue
) -> tuple[_TopicRequest, _TopicSource] | None:
    """Draft from the latest saved reply and an advisory native session title.

    No provider or tool is called. No truncated sentence becomes a title. All
    retained prose remains exact in the proposal and is checked again on approval.
    """
    records = _topic_records(inputs, origin)
    if not records:
        return None
    latest = max(
        records.values(),
        key=lambda row: datetime.fromisoformat(cast(str, row["recorded_at"])),
    )
    turn = [
        (key, row)
        for key, row in records.items()
        if row["through"] == latest["through"]
    ]
    replies = [reply for key, row in turn for reply in _assistant_text(key, row)]
    if not replies:
        return None
    source, parts = max(
        reversed(replies),
        key=lambda reply: datetime.fromisoformat(reply[0].recorded_at),
    )
    saved_at = datetime.fromisoformat(source.recorded_at)
    if any(
        message["role"] == "user"
        and datetime.fromisoformat(message["recorded_at"]) > saved_at
        for _, row in turn
        for message in cast(list[dict[str, str]], row["messages"])
    ):
        return None
    request = _draft_topic(parts, title)
    return (request, source) if request is not None else None


def _topic_block(value: str) -> bool:
    """Allow one bounded Markdown prose block, with no secrets or controls."""
    return (
        len(value.encode()) <= 1024
        and bool(value)
        and all(_text(line, 1024) and line.isprintable() for line in value.split("\n"))
    )


def _topic_title(label: str) -> str:
    """Return a complete specific title, or empty for a generic/unsafe label."""
    if not _text(label, 192) or not label.isprintable():
        return ""
    title = " ".join(re.sub(r"[^\w .()+,-]", " ", label.replace(":", " - ")).split())
    title = title.strip(" .,-")
    if (
        not re.fullmatch(r"\w[\w .()+,-]{0,95}", title)
        or not 2 <= len(title.split()) <= 12
        or title.casefold()
        in {"next steps", "test results", "what changed", "key findings"}
        or title.casefold().startswith(("new session", "new chat"))
        or label.endswith((".", "!", "?"))
    ):
        return ""
    return title


def _draft_topic(parts: tuple[str, ...], title_hint: JSONValue) -> _TopicRequest | None:
    """Keep complete prose blocks and a named topic title from the saved turn."""
    parser = MarkdownIt("commonmark", {"html": False}).enable("table")
    heading = ""
    blocks: list[str] = []
    omitted = False
    size = 0
    for part in parts:
        lines = part.splitlines(keepends=True)
        for token in parser.parse(part):
            if token.map is None:
                continue
            start, end = token.map
            if token.type == "heading_open":
                if not blocks and not heading:
                    heading = _topic_title(lines[start].strip("#*` \n"))
                continue
            if token.type in ("fence", "code_block", "html_block"):
                omitted = True
                continue
            if token.type not in ("paragraph_open", "table_open"):
                continue
            block = "".join(lines[start:end]).strip()
            if block in blocks:
                continue
            cost = len(block.encode())
            if not _topic_block(block) or size + cost > 2800 or len(blocks) >= 6:
                omitted = True
                continue
            blocks.append(block)
            size += cost
    if not blocks:
        return None
    title = _topic_title(title_hint) if isinstance(title_hint, str) else ""
    # A long-running chat's name is usable only if it refers to the latest reply.
    if not heading and title:
        words = set(re.findall(r"[\w-]+", title.casefold()))
        distinctive = {word for word in words if len(word) >= 3} - {
            "and",
            "for",
            "the",
            "with",
            "failure",
            "failures",
            "error",
            "errors",
            "test",
            "tests",
            "result",
            "results",
            "investigation",
            "comparison",
        }
        if not distinctive.intersection(
            re.findall(r"[\w-]+", " ".join(blocks).casefold())
        ):
            title = ""
    title = heading or title
    if not title:
        return None
    request = _TopicRequest(
        title,
        blocks[0],
        "Original work project; see the retained evidence for scope.",
        "Saved reply excerpts. Source claims were not independently checked.",
        tuple(blocks[1:]),
        omitted,
    )
    request.validate()
    return request


def _topic_proposal(
    authority: CaptureAuthority,
    access: ReadAccess,
    origin: "NativeOrigin",
    request: _TopicRequest,
    source: _TopicSource,
    recorded_at: datetime,
) -> Proposal | dict[str, JSONValue]:
    """Freeze one reviewed topic proposal; return safe conflicts without writes."""
    from .observations import _topics

    index = _Index(access)
    matches, _ = _topics(access, request.topic, index=index)
    if len(matches) > 1:
        candidates: list[JSONValue] = [path for path in sorted(matches)[:10]]
        return {"status": "ambiguous-topic", "candidates": candidates}
    path = next(iter(matches), f"wiki/concepts/{request.topic}.md")
    if PurePosixPath(path).parts[:-1] != ("wiki", "concepts"):
        return {"status": "outside-topic-zone", "target": path}
    raw = authority._read(authority._target(path))
    old = raw.decode("utf-8") if raw is not None else None
    if old is not None and not matches:
        return {"status": "unrelated-topic-target", "target": path}
    related = next(
        (router.ref.path for router in access.routers if router.role == "subject"), ""
    )
    if not _reference(related) or related == path:
        return {"status": "missing-project-link"}
    owner = sha256(
        json.dumps(("reviewed-topic-v1", origin.actor_id, origin.location)).encode()
    ).hexdigest()
    source_text = (
        f"Work checkpoint {source.checkpoint}, assistant message {source.message}, "
        f"sha256 {source.revision}, recorded {source.recorded_at}."
    )
    if source.partial:
        source_text += " Partial checkpoint: some turn evidence was not saved."
    fields: dict[str, object] = {
        "quote": request.quote,
        "scope": request.scope,
        "limitations": request.limitations,
        "related": f"[[{related.removesuffix('.md')}]]",
        "message": source.message,
        "revision": source.revision,
    }
    if request.details:
        fields["details"] = request.details
    if request.omitted:
        fields["omitted"] = True
    payload = json.dumps(fields, ensure_ascii=False, sort_keys=True)
    try:
        content = _reviewed_topic_bytes(
            access,
            Proposal(path, payload, old),
            owner,
            recorded_at,
            request.topic,
            (Evidence(source_text, role="interpretation"),),
            index,
        )
    except _PublicationPending as exc:
        return {
            "status": "unmanaged-topic"
            if str(exc) == "unmanaged-topic"
            else "topic-too-large",
            "target": path,
        }
    return Proposal(path, content, old)


@dataclass(frozen=True)
class _TopicPreview:
    context: str
    request: _TopicRequest
    source: _TopicSource
    recorded_at: datetime
    proposal: Proposal


def _prepare_topic_preview(
    inputs: "CheckpointStore",
    authority: CaptureAuthority,
    access: ReadAccess,
    origin: "NativeOrigin",
    context: str,
    previews: dict[str, _TopicPreview],
    now: datetime,
    deadline: Deadline,
    request: _TopicRequest | None,
    *,
    title: JSONValue = None,
) -> dict[str, JSONValue]:
    """Preview a selected quote or a local suggestion under verified read access."""
    automatic = request is None
    if request is None:
        suggested = _suggest_topic(inputs, origin, title)
        if suggested is None:
            return {"status": "no-topic-suggestion"}
        request, source = suggested
    else:
        request.validate()
        sources = _topic_sources(inputs, origin, request.quote)
        if len(sources) != 1:
            return {"status": "ambiguous-excerpt" if sources else "excerpt-not-found"}
        source = sources[0]
    proposal = _topic_proposal(authority, access, origin, request, source, now)
    deadline.remaining()
    if isinstance(proposal, dict):
        return proposal
    result = _register_topic_preview(
        previews, _TopicPreview(context, request, source, now, proposal)
    )
    if automatic and result["status"] == "preview":
        parser = MarkdownIt("commonmark", {"html": False}).enable("table")
        lines, _ = _visible_topic_material(request.quote, parser)
        result.update(
            {
                "excerpt": "\n".join(lines) or request.quote,
                "source_at": source.recorded_at,
            }
        )
    return result


def _register_topic_preview(
    previews: dict[str, _TopicPreview], preview: _TopicPreview
) -> dict[str, JSONValue]:
    """Record a bounded in-memory preview and return its exact diff and selector."""
    proposal = preview.proposal
    path = proposal.destination
    if proposal.expected == proposal.content:
        return {"status": "already-retained", "target": path}
    if len(previews) >= 32:
        del previews[next(iter(previews))]
    token = secrets.token_urlsafe(32)
    previews[token] = preview
    lines = unified_diff(
        (proposal.expected or "").splitlines(keepends=True),
        proposal.content.splitlines(keepends=True),
        fromfile=path if proposal.expected is not None else "/dev/null",
        tofile=path,
    )
    return {
        "status": "preview",
        "approval": token,
        "target": path,
        "diff": "".join(
            line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
            for line in lines
        ),
    }


def _apply_topic_preview(
    inputs: "CheckpointStore",
    authority: CaptureAuthority,
    access: ReadAccess,
    origin: "NativeOrigin",
    lease: CheckpointAuthority,
    preview: _TopicPreview,
    deadline: Deadline,
) -> dict[str, JSONValue]:
    """Re-render against live topic state and apply only the human-approved bytes.

    The caller holds the controller lock and has verified the approval, source and
    current lease. Recheck the saved message and exact excerpt before rendering.
    An exact retry checks and syncs the existing file. Errors propagate.
    """
    sources = _topic_sources(
        inputs,
        origin,
        preview.request.quote,
        checkpoint=preview.source.checkpoint,
        message_id=preview.source.message,
        details=preview.request.details,
    )
    if preview.source not in sources:
        return {"status": "topic-source-changed"}
    approved = preview.proposal
    proposal = _topic_proposal(
        authority, access, origin, preview.request, preview.source, preview.recorded_at
    )
    if isinstance(proposal, dict):
        return proposal
    target = approved.destination
    retry = Proposal(target, approved.content, approved.content)
    if proposal not in (approved, retry):
        return {"status": "topic-destination-changed"}
    deadline.remaining()
    grant = MemoryCaptureGrant(authority.check_checkpoint(lease), (target,))
    authority.commit_reviewed(lease, grant, proposal)
    return {
        "status": "already-retained" if proposal == retry else "applied",
        "target": target,
    }


def _reviewed_topic_bytes(
    access: ReadAccess,
    snapshot: Proposal,
    owner: str,
    recorded_at: datetime,
    topic: str,
    evidence: tuple[Evidence, ...],
    index: _Index,
) -> str:
    """Render provisional evidence and its checkpoint citation, retaining history.

    snapshot carries canonical JSON for the finding and exact old bytes. Evidence
    carries the host citation. Return final Markdown; invalid inputs or
    an unmanaged/oversized target raise. No write or authority is implied.
    """
    fields = json.loads(snapshot.content)
    change_id = sha256(snapshot.content.encode()).hexdigest()
    heading = f"### Finding {change_id}"
    old = snapshot.expected
    if old is None:
        today = recorded_at.date().isoformat()
        link = fields["related"]
        header = (
            "---\n"
            f"title: {json.dumps(topic, ensure_ascii=False)}\ntype: concept\n"
            "tags: [reviewed-topic, technical-observation]\n"
            f"sources: {json.dumps([link], ensure_ascii=False)}\n"
            f"created: {today}\nupdated: {today}\n"
            "owner: agent\nconfirmation: provisional\nfreshness: unknown\n---\n"
        )
        previous = f"# {topic}\n\nRelated project: {link}\n"
    else:
        section = _managed(old, owner)
        if section is None:
            raise _PublicationPending("unmanaged-topic")
        _, offset = _metadata(old)
        header = "".join(old.splitlines(keepends=True)[:offset])
        managed = old[section[0] : section[1]]
        previous = managed.split("\n\n", 1)[1].rsplit("\n\nEvidence:\n", 1)[0]
        if heading in previous.splitlines():
            _final_links(access, snapshot.destination, old, index=index)
            return old

    parser = MarkdownIt("commonmark", {"html": False}).enable("table")
    lead, links = _visible_topic_material(fields["quote"], parser)
    details: list[str] = []
    for block in fields.get("details", ()):
        lines, sources = _visible_topic_material(block, parser)
        details.extend(lines)
        links.extend(sources)
    body = [
        previous.rstrip(),
        heading,
        "Verification: provisional. Reported in a saved assistant turn; "
        "no independent verification.",
        f"Scope: {_inline_quote(fields['scope'])}",
        f"Limitations: {_inline_quote(fields['limitations'])}",
    ]
    if fields.get("omitted"):
        body.append("Some saved reply material could not be retained in this article.")
    visible_lead = " ".join(lead) or fields["quote"].replace("\n", " ")
    body.append(f"Excerpt: {_inline_quote(visible_lead)}")
    if details:
        body.append(
            "Evidence from the saved reply:\n"
            + "\n".join(f"- {_inline_quote(line)}" for line in details)
        )
    if links:
        body.append(
            "Original source links:\n"
            + "\n".join(f"- <{link}>" for link in dict.fromkeys(links))
        )
    body.append(f"Source: {evidence[0].text}")
    publication = Publication(change_id, snapshot.content, evidence)
    sealed = Proposal(snapshot.destination, publication_payload(publication), old)
    content, _ = _freeze_note(
        access,
        sealed,
        owner,
        recorded_at,
        publication,
        NoteUpdate(header + "\n\n".join(body) + "\n"),
        index=index,
    )
    return content


def _visible_topic_material(
    block: str, parser: MarkdownIt
) -> tuple[list[str], list[str]]:
    """Render source prose literally and retain only safe original HTTP(S) links."""
    lines: list[str] = []
    links: list[str] = []
    cells: list[str] | None = None
    for token in parser.parse(block):
        if token.type == "tr_open":
            cells = []
        if token.type == "tr_close" and cells is not None:
            lines.append(" | ".join(cells))
            cells = None
        if token.type != "inline":
            continue
        text: list[str] = []
        for part in token.children or ():
            if part.type in ("text", "code_inline"):
                text.append(part.content)
            elif part.type in ("hardbreak", "softbreak"):
                text.append(" ")
            elif part.type == "link_open":
                href = part.attrGet("href")
                if isinstance(href, str) and _topic_link(href):
                    links.append(href)
        line = "".join(text).strip()
        target = lines if cells is None else cells
        if line or cells is not None:
            target.append(line)
    return lines, links


def _topic_link(value: str) -> bool:
    """Allow clickable source pointers without credentials, markup or controls."""
    try:
        uri = urlsplit(value)
        decoded = unquote(value)
        return (
            uri.scheme in ("http", "https")
            and bool(uri.hostname)
            and uri.username is None
            and uri.password is None
            and value.isascii()
            and all(32 < ord(char) < 127 and char not in "<>\\" for char in value)
            and _text(decoded, 1024)
            and decoded.isprintable()
        )
    except ValueError:
        return False


def _inline_quote(text: str) -> str:
    """Render single-line evidence literally, including embedded Markdown."""
    fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    return f"{fence} {text} {fence}"


def publish(
    binding: PublicationBinding, publication: Publication, update: NoteUpdate
) -> CaptureResult:
    """Apply host-generated update to binding's single sealed exact target.

    publication must match the canonical sealed evidence envelope. update comes
    only from reviewed domain code. Invalid evidence/metadata/ownership fails;
    absent owned sections, authority/revision vetoes or bounded rewrite conflicts
    remain pending. Applied requires commit or exact intact bytes under a fresh
    current checked read. Returns CaptureResult with status, files containing
    FileReceipt values and job_id None. OSError propagates;
    diagnostics never include supplied payloads or private exception messages.
    """
    if not isinstance(binding, PublicationBinding) or not isinstance(
        update, NoteUpdate
    ):
        return _result("failed", "invalid-publication")
    try:
        payload = publication_payload(publication)
        if (
            not isinstance(binding.access, ReadAccess)
            or not isinstance(binding.authority, CaptureAuthority)
            or _denial(binding.access)
            or binding.access.vault != binding.authority.vault
            or not isinstance(binding.recorded_at, datetime)
            or binding.recorded_at.utcoffset() is None
        ):
            return _result("failed", "unverified-work-profile")
        receipt = binding.authority.origin_receipt(binding.sealed)
        if receipt.proposal.content != payload:
            return _result("failed", "sealed-publication-mismatch")
        # This fresh authority check also rejects daily targets and protects retry
        # certification. It never uses marker identity as current permission.
        actual = binding.authority.read_publication_receipt(binding.sealed)
        owner = _origin_owner(binding.authority, binding.sealed)
        if owner is None:
            return _result("failed", "unknown-publication-owner")
        path = receipt.proposal.destination
        _note(binding.access, path, update.content)
        _materialize_evidence(binding.access, publication.evidence)
        digest = sha256(payload.encode()).hexdigest()
        rendered = sha256(update.content.encode()).hexdigest()
        old = receipt.proposal.expected
        if old is not None:
            fields, _ = _metadata(old)
            if fields.get("type") in ("adr", "policy", "safeguard", "safeguards") or (
                set(_strings(fields.get("tags")))
                & {"policy", "safeguard", "safeguards"}
            ):
                return _result("failed", "protected-publication-record")
            section = _managed(old, owner)
            if section is None:
                return _result("pending", "unmanaged-publication-target")
            if section[2] == publication.change_id:
                if section[3:] != (digest, rendered):
                    return _result("failed", "duplicate-publication-id")
                if actual != old:
                    return _result("pending", "authority-or-revision-conflict")
                _final_links(binding.access, path, old)
                revision = sha256(old.encode()).hexdigest()
                return CaptureResult(
                    "applied",
                    (
                        FileReceipt(
                            NoteRef(path), revision, revision, (publication.change_id,)
                        ),
                    ),
                )
        content, _ = _freeze_publication(binding, publication, update)
        if actual != content:
            prepared = binding.authority.prepare_publication_receipt(
                binding.sealed, content
            )
            binding.authority.commit(prepared)
        return CaptureResult(
            "applied",
            (
                FileReceipt(
                    NoteRef(path),
                    sha256(old.encode()).hexdigest() if old is not None else None,
                    sha256(content.encode()).hexdigest(),
                    (publication.change_id,),
                ),
            ),
        )
    except CaptureDenied:
        return _result("pending", "authority-or-revision-conflict")
    except _PublicationPending:
        return _result("pending", "publication-rewrite-too-large")
    except (ValueError, UnicodeError, TypeError, AttributeError):
        return _result("failed", "invalid-publication-evidence-or-ownership")
