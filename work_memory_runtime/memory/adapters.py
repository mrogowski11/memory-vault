"""Closed host-only domain preparation. Worker codecs never issue proof or grants.

Receipts require independently observed actual user/check/approval/event support
before construction under normal host trust. A shaped dataclass is not an observer.
Historical proof decoding validates primitive frozen material, not fresh receipts.
"""

import json
import re
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime
from hashlib import sha256
from typing import cast

from ..capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    VerifiedOrigin,
)
from .capture import _sections
from .common import _ID, _reference, _text
from .observations import (
    Observation,
    ObservationBinding,
    ObservationVerification,
    _admit_observation,
    _prepare_observation,
    _topics,
    decode_observation,
    observation_publication,
)
from .preferences import (
    ExampleReceipt,
    PreferenceBinding,
    PreferenceChange,
    UserConfirmation,
    _admit_preference,
    _evidence,
    _prepare_preference,
    _publication,
    decode_preference_change,
    find_preferences,
)
from .projects import (
    ProjectBinding,
    ProjectUpdate,
    ProjectVerification,
    _admit_project,
    _prepare_project,
    decode_project_update,
    project_publication,
)
from .publication import (
    CaptureResult,
    FileReceipt,
    NoteUpdate,
    Publication,
    PublicationBinding,
    _managed,
    publication_payload,
)
from .recall import NoteRef, ReadAccess, _Index, _metadata


@dataclass(frozen=True)
class PreferenceOperation:
    """Host-selected proposal/target and independently issued user/example support."""

    destination: NoteRef
    change: PreferenceChange
    confirmation: UserConfirmation | None = None
    examples: tuple[ExampleReceipt, ...] = ()


@dataclass(frozen=True)
class ObservationOperation:
    """Worker proposal without verification; review/exclusions are host-only inputs."""

    destination: NoteRef
    observation: Observation
    verification: ObservationVerification | None = None
    excluded_sources: tuple[NoteRef, ...] = ()


@dataclass(frozen=True)
class ProjectOperation:
    """Exact configured project delta with independent check/decision/history proof."""

    destination: NoteRef
    change: ProjectUpdate
    history: FileReceipt | None = None
    verifications: tuple[ProjectVerification, ...] = ()


type DomainOperation = PreferenceOperation | ObservationOperation | ProjectOperation
DOMAIN_KINDS = ("preference-v1", "observation-v1", "project-v1")
MAX_DOMAIN_PROOF = 2 * 1024 * 1024


def _json(value: object) -> str:
    """Return canonical JSON primitive data; malformed values raise ValueError."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _hash(text: str) -> str:
    return sha256(text.encode()).hexdigest()


def _observation(operation: ObservationOperation) -> Observation:
    if operation.observation.verification is not None:
        raise ValueError("Worker observation cannot supply verification")
    return replace(operation.observation, verification=operation.verification)


def domain_publication(
    operation: DomainOperation, *, worker: bool = False
) -> Publication:
    """Return exact proposal envelope; worker projection excludes all host proof.

    operation is one closed typed host operation. ValueError rejects malformed or
    worker-supplied verification; no I/O, proof issuance or authority is provided.
    """
    if not isinstance(operation.destination, NoteRef) or operation.destination.selector:
        raise ValueError("Exact domain destination required")
    if isinstance(operation, PreferenceOperation):
        return _publication(operation.change)
    if isinstance(operation, ObservationOperation):
        observation = _observation(operation)
        return observation_publication(
            replace(observation, verification=None) if worker else observation
        )
    if isinstance(operation, ProjectOperation):
        return project_publication(
            operation.change, history=None if worker else operation.history
        )
    raise ValueError("Unknown domain operation")


def domain_kind(operation: DomainOperation) -> str:
    """Return closed versioned operation kind; ValueError rejects unknown types."""
    if type(operation) is PreferenceOperation:
        return "preference-v1"
    if type(operation) is ObservationOperation:
        return "observation-v1"
    if type(operation) is ProjectOperation:
        return "project-v1"
    raise ValueError("Unknown domain operation")


def admit_domain(
    authority: CaptureAuthority,
    source: ExecutionBinding,
    access: ReadAccess,
    operation: DomainOperation,
    recorded_at: datetime,
) -> None:
    """Run direct admission checks without consuming source; invalid inputs deny.

    Host context/proofs are independent of worker proposal labels. No note writes.
    Exact host target cannot be silently changed by topic resolution.
    """
    domain_publication(operation)
    if isinstance(operation, PreferenceOperation):
        _admit_preference(
            authority,
            source,
            access,
            operation.change,
            operation.destination,
            recorded_at,
            operation.confirmation,
            operation.examples,
        )
    elif isinstance(operation, ObservationOperation):
        target = _admit_observation(
            authority,
            source,
            access,
            _observation(operation),
            operation.destination,
            recorded_at,
            operation.excluded_sources,
        )
        if target != operation.destination:
            raise ValueError("Domain manifest target requires host resolution")
    else:
        _admit_project(operation.change, operation.destination, recorded_at)


def prepare_domain(
    operation: DomainOperation, context: PublicationBinding
) -> tuple[NoteUpdate, tuple[str, ...]]:
    """Reuse exact direct-path render/proof/history/conflict checks without writes.

    context is the whole-manifest projection, not a second source binding. Return
    reviewed update. CaptureDenied preserves pending semantic conflicts; ValueError
    rejects invalid evidence/proof/history. OSError propagates.
    """
    if isinstance(operation, PreferenceOperation):
        result = _prepare_preference(
            PreferenceBinding(context, operation.confirmation, operation.examples),
            operation.change,
        )
    elif isinstance(operation, ObservationOperation):
        result = _prepare_observation(
            ObservationBinding(context), _observation(operation)
        )
        if not isinstance(result, CaptureResult):
            return result[0], (("observation-conflict",) if result[1] else ())
    else:
        result = _prepare_project(
            ProjectBinding(context, operation.history, operation.verifications),
            operation.change,
        )
    if isinstance(result, CaptureResult):
        if result.status == "pending":
            raise CaptureDenied("Domain preparation pending")
        raise ValueError("Domain preparation failed")
    return result, ()


def _primitive(value: object) -> object:
    """Serialize already validated host material without any receipt constructors."""
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _primitive(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_primitive(item) for item in value]
    return value


def freeze_domain_proof(
    operation: DomainOperation,
    context: PublicationBinding,
    new: str,
    diagnostics: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """Freeze previously validated host proof bound to exact payload/target/bytes.

    Returns bounded versioned historical material; never a grant or fresh proof.
    ValueError rejects oversized material. Only call after prepare/freeze succeeds.
    """
    raw = asdict(operation)
    if isinstance(operation, PreferenceOperation):
        proof = {key: raw[key] for key in ("confirmation", "examples")}
    elif isinstance(operation, ObservationOperation):
        proof = {key: raw[key] for key in ("verification", "excluded_sources")}
    else:
        proof = {key: raw[key] for key in ("history", "verifications")}
        proof["history_snapshot"] = None
        if operation.history is not None:
            doc = _Index(context.access).load(operation.history.ref.path)
            if doc is None or doc.revision != operation.history.new_revision:
                raise ValueError("Historical daily bytes changed")
            proof["history_snapshot"] = doc.text
    receipt = context.authority.origin_receipt(context.sealed)
    frozen = _json(
        {
            "schema": "domain-proof-v1",
            "kind": domain_kind(operation),
            "payload_sha256": _hash(receipt.proposal.content),
            "destination": receipt.proposal.destination,
            "old_sha256": None
            if receipt.proposal.expected is None
            else _hash(receipt.proposal.expected),
            "new_sha256": _hash(new),
            "recorded_at": context.recorded_at.isoformat(),
            "diagnostics": diagnostics,
            "proof": _primitive(proof),
        }
    )
    if len(frozen.encode()) > MAX_DOMAIN_PROOF:
        raise ValueError("Historical domain proof exceeds bound")
    return (frozen,)


def _worker_publication(kind: str, payload: str) -> Publication:
    """Decode frozen proposal labels only; no host receipt is ever constructed."""
    envelope = json.loads(payload)
    if not isinstance(envelope, dict) or set(envelope) != {
        "change_id",
        "canonical_payload",
        "evidence",
    }:
        raise ValueError("Invalid domain envelope")
    raw = json.loads(envelope["canonical_payload"])
    if kind == "preference-v1":
        return _publication(decode_preference_change(_json(raw)))
    if kind == "observation-v1":
        if not isinstance(raw, dict) or "verification" not in raw:
            raise ValueError("Invalid historical observation")
        return observation_publication(
            decode_observation(
                _json(
                    {key: value for key, value in raw.items() if key != "verification"}
                )
            )
        )
    if kind == "project-v1":
        if (
            not isinstance(raw, dict)
            or set(raw) != {"schema", "title", "fields", "history"}
            or raw["schema"] != "project-update-v1"
        ):
            raise ValueError("Invalid historical project")
        return project_publication(
            decode_project_update(
                _json(
                    {
                        "change_id": envelope["change_id"],
                        "title": raw["title"],
                        "fields": raw["fields"],
                    }
                )
            )
        )
    raise ValueError("Unknown historical domain kind")


def worker_domain_payload(kind: str, payload: str) -> str:
    """Return proposal-only frozen projection; ValueError rejects malformed codecs."""
    return publication_payload(_worker_publication(kind, payload))


def validate_domain_proof(
    kind: str,
    payload: str,
    destination: str,
    old: str | None,
    new: str,
    proofs: tuple[str, ...],
    recorded_at: str,
    origin: VerifiedOrigin,
) -> None:
    """Validate closed historical material without issuing fresh receipts or authority.

    All inputs are frozen acceptance fields. Return None or ValueError on mismatch,
    unsupported codec, malformed proposal or excessive proof. No live evidence I/O.
    """
    worker = _worker_publication(kind, payload)
    encoded = json.loads(payload)
    full = Publication(
        encoded["change_id"],
        encoded["canonical_payload"],
        _evidence(encoded["evidence"]),
    )
    if publication_payload(full) != payload or full.change_id != worker.change_id:
        raise ValueError("Historical proposal envelope mismatch")
    owner = _hash(
        json.dumps(
            ("work-memory-owner-v1", origin.actor_id, origin.location),
            ensure_ascii=False,
            separators=(",", ":"),
        )
    )
    section = _managed(new, owner)
    if (
        not origin.actor_id
        or section is None
        or section[2] != full.change_id
        or section[3] != _hash(payload)
    ):
        raise ValueError("Historical domain ownership mismatch")
    if old is not None:
        prior = _managed(old, owner)
        if (
            prior is None
            or old[: prior[0]] != new[: section[0]]
            or old[prior[1] :] != new[section[1] :]
        ):
            raise ValueError("Historical domain changed unowned bytes")
    else:
        _, offset = _metadata(new)
        header = "".join(new.splitlines(keepends=True)[:offset])
        if not offset or new[: section[0]] != header or section[1] != len(new):
            raise ValueError("Historical domain creation has unowned body bytes")
    if len(proofs) != 1 or len(proofs[0].encode()) > MAX_DOMAIN_PROOF:
        raise ValueError("Invalid historical proof bounds")
    raw = json.loads(proofs[0])
    keys = {
        "schema",
        "kind",
        "payload_sha256",
        "destination",
        "old_sha256",
        "new_sha256",
        "recorded_at",
        "proof",
        "diagnostics",
    }
    if not isinstance(raw, dict) or set(raw) != keys or _json(raw) != proofs[0]:
        raise ValueError("Invalid historical proof schema")
    if {key: raw[key] for key in keys - {"proof", "diagnostics"}} != {
        "schema": "domain-proof-v1",
        "kind": kind,
        "payload_sha256": _hash(payload),
        "destination": destination,
        "old_sha256": None if old is None else _hash(old),
        "new_sha256": _hash(new),
        "recorded_at": recorded_at,
    }:
        raise ValueError("Historical proof binding mismatch")
    if raw["diagnostics"] not in ([], ["observation-conflict"]) or (
        raw["diagnostics"] and kind != "observation-v1"
    ):
        raise ValueError("Invalid historical domain diagnostics")
    proof = raw["proof"]
    fields = {
        "preference-v1": {"confirmation", "examples"},
        "observation-v1": {"verification", "excluded_sources"},
        "project-v1": {"history", "verifications", "history_snapshot"},
    }[kind]
    if not isinstance(proof, dict) or set(proof) != fields:
        raise ValueError("Invalid historical proof fields")
    envelope = json.loads(payload)
    proposal = json.loads(envelope["canonical_payload"])
    at = datetime.fromisoformat(recorded_at)
    if kind == "preference-v1":
        if full != worker:
            raise ValueError("Historical preference envelope mismatch")
        confirmation = proof["confirmation"]
        if confirmation is not None:
            c = _object(
                confirmation,
                {"statement", "scope", "evidence", "confirmed_at", "receipt_id"},
            )
            if proposal["kind"] != "explicit-durable" or any(
                c[key] != proposal[key] for key in ("statement", "scope", "evidence")
            ):
                raise ValueError("Historical confirmation mismatch")
            _receipt_time(c, "confirmed_at", at)
        examples = proof["examples"]
        if not isinstance(examples, list) or len(examples) > 3:
            raise ValueError("Invalid historical examples")
        for example in examples:
            e = _object(example, {"example", "verified_at", "receipt_id"})
            if e["example"] not in proposal["examples"]:
                raise ValueError("Historical example mismatch")
            _receipt_time(e, "verified_at", at)
        if any(
            e["status"] != "draft" and not any(r["example"] == e for r in examples)
            for e in proposal["examples"]
        ):
            raise ValueError("Missing historical example stage")
    elif kind == "observation-v1":
        if date.fromisoformat(proposal["observed_on"]) > at.date():
            raise ValueError("Historical observation is in the future")
        verification = proof["verification"]
        if verification != proposal["verification"]:
            raise ValueError("Historical observation verification mismatch")
        expected = list(json.loads(publication_payload(worker))["evidence"])
        if verification is not None and verification["evidence"] not in expected:
            expected.append(verification["evidence"])
        if envelope["evidence"] != expected:
            raise ValueError("Historical observation evidence mismatch")
        _validate_observation_record(proposal)
        excluded = proof["excluded_sources"]
        if not isinstance(excluded, list) or len(excluded) > 32:
            raise ValueError("Invalid historical exclusions")
        excluded_paths: set[str] = set()
        for ref in excluded:
            r = _object(ref, {"path", "selector"})
            if (
                not isinstance(r["path"], str)
                or not _text(r["path"], 4096)
                or not _reference(r["path"])
                or not isinstance(r["selector"], str)
                or r["selector"]
            ):
                raise ValueError("Invalid historical excluded reference")
            excluded_paths.add(r["path"])
        if excluded_paths.intersection(
            (
                *[item.citation.ref.path for item in full.evidence if item.citation],
                *[ref["path"] for ref in proposal["related"]],
                destination,
            )
        ):
            raise ValueError("Excluded historical observation source")
        if verification is not None:
            v = _object(verification, {"confirmed_on", "evidence"})
            day = _historical_date(v["confirmed_on"])
            if day > at.date():
                raise ValueError("Invalid historical observation support")
    else:
        if full.evidence != worker.evidence or not destination.startswith(
            "dev/projects/"
        ):
            raise ValueError("Historical project envelope or destination mismatch")
        if proof["history"] != proposal["history"]:
            raise ValueError("Historical project receipt mismatch")
        history = proof["history"]
        snapshot = proof["history_snapshot"]
        if history is None and snapshot is not None:
            raise ValueError("Unbound historical daily snapshot")
        if history is not None:
            h = _object(
                history, {"ref", "old_revision", "new_revision", "activity_ids"}
            )
            ref = _object(h["ref"], {"path", "selector"})
            if (
                not isinstance(ref["path"], str)
                or not _reference(ref["path"])
                or ref["selector"]
                or not _digest(h["new_revision"])
                or not isinstance(h["activity_ids"], list)
                or not 1 <= len(h["activity_ids"]) <= 5
                or any(
                    not isinstance(i, str) or not _ID.fullmatch(i)
                    for i in h["activity_ids"]
                )
            ):
                raise ValueError("Invalid historical daily receipt")
            if (
                not isinstance(snapshot, str)
                or len(snapshot.encode()) > 1048576
                or _hash(snapshot) != h["new_revision"]
                or _metadata(snapshot)[0].get("memory-kind") != "daily-history"
            ):
                raise ValueError("Historical daily snapshot mismatch")
            entries = _sections(snapshot)
            for activity_id in h["activity_ids"]:
                matched = [entry for entry in entries if entry[0] == activity_id]
                if (
                    len(matched) != 1
                    or matched[0][2]
                    .splitlines()
                    .count("- Original project: " + origin.location)
                    != 1
                ):
                    raise ValueError("Historical daily provenance mismatch")
        verifications = proof["verifications"]
        if not isinstance(verifications, list) or len(verifications) > 5:
            raise ValueError("Invalid historical project verifications")
        for verification in verifications:
            v = _object(
                verification,
                {"field", "checked_at", "decision_accepted", "evidenced_at"},
            )
            field = _object(
                v["field"],
                {
                    "field_id",
                    "kind",
                    "text",
                    "evidence",
                    "evidenced_at",
                    "verified_at",
                    "confirmation",
                    "replaces",
                },
            )
            if (
                field not in proposal["fields"]
                or field["confirmation"] != "supported"
                or v["checked_at"] != field["verified_at"]
                or type(v["decision_accepted"]) is not bool
            ):
                raise ValueError("Historical project verification mismatch")
            checked = _historical_time(v["checked_at"], at)
            if checked < _historical_time(field["evidenced_at"], at) or v[
                "evidenced_at"
            ] not in (None, field["evidenced_at"]):
                raise ValueError("Historical project time mismatch")
        for field in proposal["fields"]:
            _historical_time(field["evidenced_at"], at)
            if field["verified_at"] is not None:
                _historical_time(field["verified_at"], at)
            matches = [v for v in verifications if v["field"] == field]
            if len(matches) > 1 or (
                field["verified_at"] is not None and len(matches) != 1
            ):
                raise ValueError("Missing historical project check")
            if (
                field["kind"] == "decision"
                and field["confirmation"] == "supported"
                and not (len(matches) == 1 and matches[0]["decision_accepted"])
            ):
                raise ValueError("Missing historical decision acceptance")
            if field["confirmation"] == "supported" and not (
                re.findall(
                    r"(?<!\S)Evidence time: (\S+)\.(?=\s|$)", field["evidence"]["text"]
                )
                == [field["evidenced_at"]]
                or any(v["evidenced_at"] == field["evidenced_at"] for v in matches)
            ):
                raise ValueError("Missing historical event support")


def _validate_observation_record(value: object) -> None:
    """Check persisted proposal/support using closed codecs without issuing receipts.

    value is retained JSON, not live host proof. Return None for compatible history;
    ValueError/TypeError reject malformed support. No evidence I/O or authority.
    """
    if not isinstance(value, dict) or "verification" not in value:
        raise ValueError("Invalid historical observation")
    observation = decode_observation(
        _json({key: item for key, item in value.items() if key != "verification"})
    )
    verification = value["verification"]
    if verification is None:
        return
    v = _object(verification, {"confirmed_on", "evidence"})
    day = _historical_date(v["confirmed_on"])
    evidence = _evidence([v["evidence"]])[0]
    if not (
        observation.observed_on <= day
        and evidence.citation is not None
        and evidence.role != "interpretation"
        and observation.kind == "observation"
        and all(
            text in evidence.text
            for text in (
                observation.statement,
                "Environment: " + observation.environment + ".",
                "Version: " + observation.version + ".",
                "Verified: " + day.isoformat(),
            )
        )
    ):
        raise ValueError("Invalid historical observation support")


def _object(value: object, fields: set[str]) -> dict[str, object]:
    """Check exact primitive history shape; return fields; ValueError denies."""
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Invalid historical proof shape")
    return cast(dict[str, object], value)


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _historical_time(value: object, at: datetime) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Invalid historical proof time")
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None or result > at:
        raise ValueError("Invalid historical proof time")
    return result


def _historical_date(value: object) -> date:
    if not isinstance(value, str):
        raise ValueError("Invalid historical proof date")
    return date.fromisoformat(value)


def _receipt_time(receipt: dict[str, object], key: str, at: datetime) -> None:
    _historical_time(receipt[key], at)
    if not isinstance(receipt["receipt_id"], str) or not _ID.fullmatch(
        receipt["receipt_id"]
    ):
        raise ValueError("Invalid historical source identity")


def recheck_domain(
    access: ReadAccess, kind: str, payload: str, destination: str
) -> None:
    """Repeat current topic/duplicate searches before commit without live citations.

    Frozen target bytes must be checked separately under current authority. No
    semantic rebase or receipt issuance. Conflicts raise CaptureDenied; I/O propagates.
    """
    publication = _worker_publication(kind, payload)
    if kind == "preference-v1":
        change = decode_preference_change(publication.canonical_payload)
        found = find_preferences(access, change)
        if len(found.candidates) > 1 or any(
            ref.path != destination for ref in found.candidates
        ):
            raise CaptureDenied("Preference destination changed")
    elif kind == "observation-v1":
        raw = json.loads(publication.canonical_payload)
        matches, _ = _topics(access, raw["topic"])
        if matches and matches != {destination}:
            raise CaptureDenied("Observation topic changed")
