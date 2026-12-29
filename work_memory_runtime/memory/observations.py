"""Scoped technical facts and provisional explanations, not worker write tools."""

import json
import re
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime
from typing import Literal

from ..capture_authority import CaptureAuthority, CaptureDenied, ExecutionBinding
from .common import Evidence, _origin_owner, _reference, _text, _valid_evidence
from .preferences import _evidence
from .publication import (
    CaptureResult,
    NoteUpdate,
    Publication,
    PublicationBinding,
    _managed,
    _result,
    bind_publication,
    publication_payload,
    publish,
)
from .recall import (
    Diagnostic,
    NoteRef,
    ReadAccess,
    _denial,
    _Index,
    _metadata,
    _strings,
)


@dataclass(frozen=True)
class ObservationVerification:
    """Host-checked dated source support, never worker confidence or an edit date.

    confirmed_on requires cited evidence quoting the exact statement, scope and
    `Verified: YYYY-MM-DD`. This checks documentary support, not source truth.
    Trusted host review must establish that this source records an actual check.
    """

    confirmed_on: date
    evidence: Evidence


@dataclass(frozen=True)
class Observation:
    """One atomic result or interpretation and its exact applicability/support.

    observation_id identifies an immutable event, topic names one knowledge topic.
    A direct observation requires cited support quoting statement, environment,
    version and observed_on. Hypotheses/root causes are always provisional here.
    Evidence is concise, never a transcript or a caller's confirmation assertion.
    """

    observation_id: str
    topic: str
    statement: str
    environment: str
    version: str
    observed_on: date
    evidence: tuple[Evidence, ...]
    kind: Literal["observation", "hypothesis", "root-cause"] = "observation"
    limitations: str = "No applicability beyond the stated environment/version."
    related: tuple[NoteRef, ...] = ()
    verification: ObservationVerification | None = None


@dataclass(frozen=True)
class ObservationBinding:
    """Trusted in-memory publication admission; no accepted durable job."""

    publication: PublicationBinding


def observation_publication(observation: Observation) -> Publication:
    """Encode observation as a bounded canonical envelope; ValueError if unsafe.

    Returns the exact completed proposal for host observation/sealing. No I/O,
    custom object hooks or confirmation issuance. Worker dictionaries are refused.
    """
    if not (
        isinstance(observation, Observation)
        and all(
            _text(value, limit)
            for value, limit in (
                (observation.topic, 256),
                (observation.statement, 1024),
                (observation.environment, 256),
                (observation.version, 128),
                (observation.limitations, 1024),
            )
        )
        and type(observation.observed_on) is date
        and observation.kind in ("observation", "hypothesis", "root-cause")
        and _valid_evidence(observation.evidence)
        and type(observation.related) is tuple
        and len(observation.related) <= 5
        and all(
            isinstance(ref, NoteRef)
            and _text(ref.path, 4096)
            and _reference(ref.path)
            and isinstance(ref.selector, str)
            and not ref.selector
            for ref in observation.related
        )
    ):
        raise ValueError("Invalid observation")
    if observation.kind == "observation" and not any(
        item.citation is not None
        and item.role != "interpretation"
        and _scoped_support(item.text, observation)
        and all(
            value in item.text
            for value in (
                observation.statement,
                observation.environment,
                observation.version,
                observation.observed_on.isoformat(),
            )
        )
        for item in observation.evidence
    ):
        raise ValueError("Unsupported scoped observation")
    fields = asdict(observation)
    fields["observed_on"] = observation.observed_on.isoformat()
    evidence = observation.evidence
    verification = observation.verification
    if verification is not None:
        if not (
            isinstance(verification, ObservationVerification)
            and observation.kind == "observation"
            and type(verification.confirmed_on) is date
            and verification.confirmed_on >= observation.observed_on
            and _valid_evidence((verification.evidence,))
            and verification.evidence.citation is not None
            and verification.evidence.role != "interpretation"
            and _scoped_support(verification.evidence.text, observation)
            and all(
                value in verification.evidence.text
                for value in (
                    observation.statement,
                    observation.environment,
                    observation.version,
                    "Verified: " + verification.confirmed_on.isoformat(),
                )
            )
        ):
            raise ValueError("Unsupported observation verification")
        fields["verification"]["confirmed_on"] = verification.confirmed_on.isoformat()
        evidence = tuple(dict.fromkeys((*evidence, verification.evidence)))
    result = Publication(
        observation.observation_id,
        json.dumps(fields, sort_keys=True, ensure_ascii=False, allow_nan=False),
        evidence,
    )
    publication_payload(result)
    return result


def _scoped_support(text: str, observation: Observation) -> bool:
    """Match exact period-delimited environment/version fields, not prefixes."""
    return all(
        re.search(r"(?<!\S)" + re.escape(label + ": " + value) + r"\.(?=\s|$)", text)
        for label, value in (
            ("Environment", observation.environment),
            ("Version", observation.version),
        )
    )


def decode_observation(payload: str) -> Observation:
    """Decode canonical bounded worker JSON; return proposal, never host verification.

    payload contains all Observation fields except verification. Unknown, proof,
    duplicate or unsafe fields raise ValueError. No I/O or object hooks.
    """
    try:
        if not isinstance(payload, str) or len(payload.encode()) > 8192:
            raise ValueError("Invalid observation payload")
        raw = json.loads(payload)
        if (
            json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
            != payload
        ):
            raise ValueError("Noncanonical observation payload")
        if not isinstance(raw, dict) or set(raw) != {
            "observation_id",
            "topic",
            "statement",
            "environment",
            "version",
            "observed_on",
            "evidence",
            "kind",
            "limitations",
            "related",
        }:
            raise ValueError("Invalid observation fields")
        related = raw["related"]
        if (
            not isinstance(related, list)
            or len(related) > 5
            or any(
                not isinstance(ref, dict) or set(ref) != {"path", "selector"}
                for ref in related
            )
        ):
            raise ValueError("Invalid related references")
        result = Observation(
            raw["observation_id"],
            raw["topic"],
            raw["statement"],
            raw["environment"],
            raw["version"],
            date.fromisoformat(raw["observed_on"]),
            _evidence(raw["evidence"]),
            raw["kind"],
            raw["limitations"],
            tuple(NoteRef(**ref) for ref in related),
        )
        observation_publication(result)
        return result
    except (TypeError, KeyError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid observation payload") from exc


def bind_observation(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    observation: Observation,
    *,
    destination: NoteRef,
    recorded_at: datetime,
    execution_id: str,
    excluded_sources: tuple[NoteRef, ...] = (),
) -> ObservationBinding:
    """Seal observation at exact host destination; return proposal-only binding.

    authority/source/access/timestamp/execution_id are trusted host inputs, not
    worker fields. excluded_sources is the host's exact private-fixture denylist.
    ValueError/CaptureDenied reject admission; OSError propagates.
    """
    destination = _admit_observation(
        authority,
        source,
        access,
        observation,
        destination,
        recorded_at,
        excluded_sources,
    )
    return ObservationBinding(
        bind_publication(
            authority,
            source,
            access,
            observation_publication(observation),
            destination=destination,
            recorded_at=recorded_at,
            execution_id=execution_id,
        )
    )


def _admit_observation(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    observation: Observation,
    destination: NoteRef,
    recorded_at: datetime,
    excluded_sources: tuple[NoteRef, ...],
) -> NoteRef:
    """Check dated host support/exclusions/topic; return target; invalid inputs deny."""
    publication = observation_publication(observation)
    if not (
        type(excluded_sources) is tuple
        and len(excluded_sources) <= 32
        and all(
            isinstance(ref, NoteRef)
            and _text(ref.path, 4096)
            and _reference(ref.path)
            and isinstance(ref.selector, str)
            and not ref.selector
            for ref in excluded_sources
        )
    ):
        raise ValueError("Invalid excluded observation sources")
    if not (
        isinstance(authority, CaptureAuthority)
        and isinstance(access, ReadAccess)
        and not _denial(access)
        and isinstance(destination, NoteRef)
        and isinstance(destination.selector, str)
        and not destination.selector
        and isinstance(recorded_at, datetime)
        and recorded_at.utcoffset() is not None
    ):
        raise ValueError("Unverified observation access")
    excluded = {ref.path for ref in excluded_sources}
    if excluded.intersection(
        (
            *[item.citation.ref.path for item in publication.evidence if item.citation],
            *[ref.path for ref in observation.related],
            destination.path,
        )
    ):
        raise ValueError("Excluded observation source")
    if access.vault != authority.vault:
        raise ValueError("Invalid observation vault")
    authority.snapshot(source, destination.path)
    if observation.observed_on > recorded_at.date():
        raise ValueError("Observation date exceeds host recording date")
    if (
        observation.verification
        and observation.verification.confirmed_on > recorded_at.date()
    ):
        raise ValueError("Verification date exceeds host recording date")
    matches, paths = _topics(access, observation.topic)
    if matches.intersection(excluded):
        raise ValueError("Excluded observation source")
    if len(matches) > 1:
        raise ValueError("Ambiguous observation topic")
    if destination.path in paths and destination.path not in matches:
        raise ValueError("Destination is not a matching observation topic")
    if matches:
        destination = NoteRef(next(iter(matches)))
    return destination


def _topics(
    access: ReadAccess, topic: str, *, index: _Index | None = None
) -> tuple[set[str], set[str]]:
    """Return exact topic/title/alias matches and paths from the same read scope."""
    if index is None:
        index = _Index(access, headers_only=True)
    topic = " ".join(topic.casefold().split())
    matches = {
        path
        for name, paths in index.names.items()
        if " ".join(name.casefold().split()) == topic
        for path in paths
        if not path.startswith("raw/")
    }
    matches.update(
        path
        for path, doc in (index.headers | index.documents).items()
        if not path.startswith("raw/")
        and isinstance(doc.fields.get("title"), str)
        and " ".join(str(doc.fields["title"]).casefold().split()) == topic
    )
    matches = {
        path
        for path in matches
        if (doc := index.load(path)) is not None
        and (
            not isinstance(doc.fields.get("title"), str)
            or any(
                " ".join(name.casefold().split()) == topic
                for name in (
                    str(doc.fields["title"]),
                    *_strings(doc.fields.get("aliases")),
                )
            )
        )
    }
    return matches, index.paths


def _prepare_observation(
    binding: ObservationBinding,
    observation: Observation,
) -> tuple[NoteUpdate, bool] | CaptureResult:
    """Prepare typed event without writes; return update/conflict or denied result.

    Invalid input fails safely without echo; current vetoes remain pending.
    OSError propagates. This host function accepts no NoteUpdate or administration.
    """
    if not isinstance(binding, ObservationBinding):
        return _result("failed", "invalid-observation-binding")
    try:
        if not (
            isinstance(binding.publication, PublicationBinding)
            and isinstance(binding.publication.authority, CaptureAuthority)
            and isinstance(binding.publication.access, ReadAccess)
            and not _denial(binding.publication.access)
            and binding.publication.access.vault == binding.publication.authority.vault
            and isinstance(binding.publication.recorded_at, datetime)
            and binding.publication.recorded_at.utcoffset() is not None
        ):
            return _result("failed", "unverified-observation-profile")
        publication = observation_publication(observation)
        receipt = binding.publication.authority.origin_receipt(
            binding.publication.sealed
        )
        if receipt.proposal.content != publication_payload(publication):
            return _result("failed", "sealed-observation-mismatch")
        binding.publication.authority.read_publication_receipt(
            binding.publication.sealed
        )
        matches, _ = _topics(binding.publication.access, observation.topic)
        if matches and matches != {receipt.proposal.destination}:
            return _result("pending", "observation-topic-changed")
        old = receipt.proposal.expected
        previous = ""
        existing_header = ""
        sources: tuple[str, ...] = ()
        conflict = False
        if old is not None:
            owner = _origin_owner(
                binding.publication.authority, binding.publication.sealed
            )
            if owner is None:
                return _result("failed", "unknown-observation-owner")
            section = _managed(old, owner)
            if section is None:
                return _result("pending", "unmanaged-observation-target")
            managed = old[section[0] : section[1]]
            previous = (
                managed.split("\n\n", 1)[1]
                .split("<!-- work-memory:publication-sha256 ", 1)[0]
                .rstrip("\n")
            )
            sources = _strings(_metadata(old)[0].get("sources"))
            _, offset = _metadata(old)
            existing_header = "".join(old.splitlines(keepends=True)[:offset])
            records = re.findall(r"(?m)^```json\n([^\n]+)\n```$", previous)
            if not records:
                return _result("pending", "unrecognized-observation-history")
            for encoded in records:
                record = json.loads(encoded)
                if not isinstance(record, dict) or set(record) != set(
                    json.loads(publication.canonical_payload)
                ):
                    raise ValueError("Unknown observation record")
                conflict |= (
                    observation.kind == "observation"
                    and record["kind"] == "observation"
                    and record["environment"] == observation.environment
                    and record["version"] == observation.version
                    and record["statement"] != observation.statement
                )
                if record.get("observation_id") != observation.observation_id:
                    continue
                if encoded != publication.canonical_payload:
                    return _result("failed", "duplicate-observation-id")
                if section[2] != observation.observation_id:
                    return _result("pending", "observation-already-retained")
                original_body = previous.rsplit("\n\nEvidence:\n", 1)[0] + "\n"
                return NoteUpdate(existing_header + original_body), conflict
        update = _render(
            binding,
            observation,
            publication,
            previous,
            sources,
            conflict,
            existing_header,
        )
        if len(update.content.encode()) > 8192:
            return _result("pending", "observation-history-too-large")
        return update, conflict
    except CaptureDenied:
        return _result("pending", "authority-or-revision-conflict")
    except (ValueError, UnicodeError, TypeError, AttributeError):
        return _result("failed", "invalid-observation-support-or-ownership")


def promote_observation(
    binding: ObservationBinding, observation: Observation
) -> CaptureResult:
    """Apply exact typed event; return status/receipts/conflicts; OSError propagates."""
    prepared = _prepare_observation(binding, observation)
    if isinstance(prepared, CaptureResult):
        return prepared
    update, conflict = prepared
    result = publish(binding.publication, observation_publication(observation), update)
    path = binding.publication.authority.origin_receipt(
        binding.publication.sealed
    ).proposal.destination
    return _conflict_result(result, path, conflict)


def _conflict_result(result: CaptureResult, path: str, conflict: bool) -> CaptureResult:
    """Retain resolution warnings for applied new writes and checked no-op retries."""
    if conflict and result.status == "applied":
        return replace(
            result,
            diagnostics=(
                *result.diagnostics,
                Diagnostic(
                    "observation-conflict",
                    "warning",
                    "Resolution required for differing scoped results",
                    NoteRef(path),
                ),
            ),
        )
    return result


def _render(
    binding: ObservationBinding,
    observation: Observation,
    publication: Publication,
    previous: str,
    sources: tuple[str, ...],
    conflict: bool,
    existing_header: str,
) -> NoteUpdate:
    """Render event retaining previous owned claims; ValueError for unsafe output."""
    links = tuple(
        dict.fromkeys(
            (
                *sources,
                *(
                    f"[[{item.citation.ref.path.removesuffix('.md')}"
                    + (
                        "#" + item.citation.ref.selector
                        if item.citation.ref.selector
                        else ""
                    )
                    + "]]"
                    for item in publication.evidence
                    if item.citation
                ),
                *(f"[[{ref.path.removesuffix('.md')}]]" for ref in observation.related),
            )
        )
    )
    today = binding.publication.recorded_at.date().isoformat()
    status = "supported" if observation.kind == "observation" else "provisional"
    confirmed = ""
    if conflict:
        status = "disputed"
    elif observation.verification:
        status = "confirmed"
        confirmed = (
            f"last-confirmed: {observation.verification.confirmed_on.isoformat()}\n"
        )
    header = (
        "---\n"
        f"title: {json.dumps(observation.topic)}\ntype: concept\n"
        "tags: [technical-observation]\n"
        f"sources: {json.dumps(links)}\ncreated: {today}\nupdated: {today}\n"
        "scope: "
        + json.dumps(
            f"Environment: {observation.environment}; Version: {observation.version}"
        )
        + "\n"
        f"confirmation: {status}\nowner: agent\nfreshness: unknown\n---\n"
    )
    header = header.replace("freshness: unknown\n", "freshness: unknown\n" + confirmed)
    body = (
        f"# {observation.topic}\n\n### Observation {observation.observation_id}\n"
        f"Statement: {observation.statement}\nKind: {observation.kind}\n"
        f"Verification: {status}\nEnvironment: {observation.environment}\n"
        f"Version: {observation.version}\nObserved: {observation.observed_on}\n"
        f"Limitations: {observation.limitations}\n"
        + (
            "Related: "
            + " ".join(
                f"[[{ref.path.removesuffix('.md')}]]" for ref in observation.related
            )
            + "\n"
            if observation.related
            else ""
        )
        + (
            "Resolution required; accepted earlier claims remain unchanged.\n"
            if conflict
            else ""
        )
        + (
            f"Last-confirmed: {observation.verification.confirmed_on.isoformat()}\n"
            if observation.verification and not conflict
            else ""
        )
        + f"\n```json\n{publication.canonical_payload}\n```\n"
    )
    if previous:
        body = previous + "\n\n" + body
    return NoteUpdate((existing_header or header) + body)
