"""Fixed host semantic rules. No model callbacks, grants or JSON proof decoder.

Rules recognize whole ordinary user directives, not reviewed JSON labels. Tool
rules are independently selected operator semantics for a protected exact handler
and complete expected output, not an assertion made by that output. Normal host
trust applies; operator/main-process compromise is not sandboxed here.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Literal

from .capture_authority import CaptureDenied
from .memory.adapters import (
    DomainOperation,
    ObservationOperation,
    PreferenceOperation,
    ProjectOperation,
)
from .memory.capture import ClaimReceipt
from .memory.common import _text
from .memory.jobs import DailyChange
from .memory.observations import ObservationVerification
from .memory.preferences import UserConfirmation
from .memory.projects import ProjectVerification
from .memory.recall import TaskFacts


@dataclass(frozen=True)
class TrustedToolRule:
    """Operator-reviewed semantics for one protected executable and exact result.

    Never create rules from worker claims or tool-output JSON. The operator reviews
    the handler's substantive check and independently selects statement, scope and
    stage. verified describes ONLY that inspected check, never arbitrary all-tests
    or root causation. output_template permits only literal text and {date}, the
    actual native check date. No external event-time or communication attestation.
    """

    handler: Path
    revision: str
    output_template: str
    statement: str
    environment: str
    version: str
    action_stage: Literal["completed", "verified"]
    project_kind: Literal["goal", "constraint", "blocker", "next-step"] = "constraint"

    @property
    def command(self) -> str:
        """Return the single exact executable invocation, without extra arguments."""
        return shlex.quote(str(self.handler))

    def output_at(self, at: datetime) -> str:
        """Return fixed literal output for native check time at; no I/O or authority."""
        return self.output_template.replace("{date}", at.date().isoformat())

    def validate(self, work_roots: tuple[Path, ...]) -> None:
        """Recheck protected handler/meaning outside project roots; return None or deny.

        work_roots are fixed native project eligibility roots. Canonical current-user
        mode700 directory/executable and independently approved revision are required.
        OSError/ValueError/CaptureDenied reject unsafe, changed or malformed handlers.
        This is normal host attestation, not isolation from a malicious main process.
        """
        path = self.handler
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or any(path.is_relative_to(root) for root in work_roots)
            or any(parent.is_symlink() for parent in path.parents)
        ):
            raise CaptureDenied("Protected independent tool handler required")
        info, parent = path.stat(), path.parent.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or parent.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or stat.S_IMODE(parent.st_mode) != 0o700
        ):
            raise CaptureDenied("Protected tool handler revision changed")
        with path.open("rb") as stream:
            raw = stream.read(131073)
        if len(raw) > 131072 or sha256(raw).hexdigest() != self.revision:
            raise CaptureDenied("Protected tool handler revision changed")
        fields = (self.output_template, self.statement, self.environment, self.version)
        if (
            any(
                not isinstance(text, str)
                or not text
                or len(text.encode()) > 1024
                or any(c in text for c in ("\n", "\r", "\x00"))
                for text in fields
            )
            or any(c in self.output_template.replace("{date}", "") for c in "{}")
            or self.action_stage not in ("completed", "verified")
            or self.project_kind not in ("goal", "constraint", "blocker", "next-step")
        ):
            raise CaptureDenied("Bounded fixed operator tool semantics required")


@dataclass(frozen=True)
class UserDirective:
    """Fixed durable preference meaning extracted from a complete direct statement."""

    statement: str
    scope: TaskFacts


def user_directive(text: str) -> UserDirective | None:
    """Return fixed meaning of whole text, or None for unsupported/ambiguous intent.

    text is actual host-observed plain user input, never worker quotation or JSON.
    Match a whole bounded scoped instruction or a legacy literal form. No
    inference, repeated statement, substring or case folding is used. No errors.
    """
    if text == "For future code reviews, always use concise comments.":
        return UserDirective("Use concise comments.", TaskFacts(activity="code-review"))
    if text == "For future writing, always use plain language.":
        return UserDirective("Use plain language.", TaskFacts(activity="writing"))
    matched = re.fullmatch(
        r"Remember for future (email|writing|debugging|review|research) "
        r"in ([a-z0-9][a-z0-9_.-]{0,63})"
        r"(?: in environment ([a-z0-9][a-z0-9_.-]{0,63}))?: ([^\r\n]{1,512})",
        text,
    )
    if matched is not None:
        activity, project, environment, statement = matched.groups()
        if (
            statement.isprintable()
            and statement == statement.strip()
            and _text(statement, 512)
        ):
            return UserDirective(
                statement, TaskFacts(activity, project, environment or "")
            )
    return None


def project_decision(text: str) -> str | None:
    """Return one closed whole direct acceptance meaning; unsupported text returns None.

    text is actual plain user input. No third-party quote, hypothetical or structured
    JSON label is an acceptance act. This first bounded form intentionally does not
    attempt general natural-language decision extraction. No errors or authority.
    """
    if (
        text
        == "For this project, I accept the decision: Use the checked local workflow."
    ):
        return "Use the checked local workflow."
    return None


@dataclass(frozen=True)
class HostFact:
    """Actual complete source and independently extracted meaning, before analysis."""

    source_id: str
    source_role: Literal["user", "tool"]
    text: str
    observed_at: datetime
    canonical_source: str
    directive: UserDirective | None = None
    tool_rule: TrustedToolRule | None = None
    decision: str | None = None


@dataclass(frozen=True)
class CollectedHostEvidence:
    """Frozen native origin-bound collection. Only NativeCapture authenticates it."""

    root_id: str
    incarnation: str
    location: str
    actor_id: str
    facts: tuple[HostFact, ...]


@dataclass(frozen=True)
class ProofDecision:
    """Public safe proof result. No credentials, native IDs or evidence contents."""

    candidate_identity: str
    status: Literal["issued", "unsupported"]
    reason: str


@dataclass(frozen=True)
class HostAdmission:
    """Existing typed operations/receipts, not a grant, job acceptance or file write."""

    operations: tuple[DomainOperation | DailyChange, ...]
    claims: tuple[ClaimReceipt, ...]
    decisions: tuple[ProofDecision, ...]
    proofs: tuple[HostSemanticProof, ...] = ()


@dataclass(frozen=True)
class HostSemanticProof:
    """Exact original root/project/actor/check/source binding, never live authority.

    The source is the full independent actual native record, not a worker quote.
    Candidate identity includes target, scope, all quotes and lifecycle stages.
    Existing domain codecs freeze the derived receipts, not this native transcript.
    """

    root_id: str
    incarnation: str
    original_project: str
    actor_id: str
    candidate_identity: str
    sources: tuple[HostFact, ...]


def candidate_identity(operation: DomainOperation | DailyChange) -> str:
    """Return exact candidate/target/evidence digest; invalid JSON raises ValueError.

    operation is a decoded typed proposal without host proof. Binding includes all
    fields, stages and quotes; neither a label nor statement alone can reuse proof.
    """
    return sha256(
        json.dumps(
            asdict(operation),
            sort_keys=True,
            default=str,
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    ).hexdigest()


def issue_receipts(
    evidence: CollectedHostEvidence,
    operations: tuple[DomainOperation | DailyChange, ...],
) -> HostAdmission:
    """Apply fixed semantics to exact operations using authenticated HOST evidence.

    evidence must be authenticated by the native collection owner, never decoded
    from model JSON. Returns typed domain inputs and safe proof decisions. Missing
    meaning leaves original proposals unchanged; no stage downgrade or authority.
    Invalid proposal shapes remain subject to the existing admission validators.
    operations are exact typed candidates. Malformed candidate serialization raises
    ValueError; this is not an unsupported semantic-proof result.
    """
    admitted: list[DomainOperation | DailyChange] = []
    decisions: list[ProofDecision] = []
    claims: list[ClaimReceipt] = []
    proofs: list[HostSemanticProof] = []
    for operation in operations:
        identity = candidate_identity(operation)
        supported = None
        sources: list[HostFact] = []
        if isinstance(operation, PreferenceOperation):
            change = operation.change
            matches = [
                fact
                for fact in evidence.facts
                if fact.source_role == "user"
                and fact.directive is not None
                and fact.directive.statement == change.statement
                and fact.directive.scope == change.scope
                and change.topic == change.scope.activity
                and change.kind == "explicit-durable"
                and not change.examples
                and len(change.evidence) == 1
                and change.evidence[0].role != "interpretation"
                and change.evidence[0].text == fact.text
            ]
            if len(matches) == 1:
                fact = matches[0]
                sources.append(fact)
                supported = replace(
                    operation,
                    confirmation=UserConfirmation(
                        change.statement,
                        change.scope,
                        change.evidence,
                        fact.observed_at,
                        _receipt_id(evidence, identity, fact),
                    ),
                )
        elif isinstance(operation, ObservationOperation):
            observation = operation.observation
            matches = [
                fact
                for fact in evidence.facts
                if fact.source_role == "tool"
                and fact.tool_rule is not None
                and fact.tool_rule.action_stage == "verified"
                and observation.kind == "observation"
                and observation.verification is None
                and observation.statement == fact.tool_rule.statement
                and observation.environment == fact.tool_rule.environment
                and observation.version == fact.tool_rule.version
                and observation.observed_on == fact.observed_at.date()
                and len(observation.evidence) == 1
                and observation.evidence[0].text == fact.text
                and observation.evidence[0].role == "source"
                and observation.evidence[0].citation is not None
                and "Verified: " + fact.observed_at.date().isoformat() in fact.text
            ]
            if len(matches) == 1:
                fact = matches[0]
                sources.append(fact)
                supported = replace(
                    operation,
                    verification=ObservationVerification(
                        fact.observed_at.date(),
                        observation.evidence[0],
                    ),
                )
        elif isinstance(operation, ProjectOperation):
            checks: list[ProjectVerification] = []
            for project_field in operation.change.fields:
                matches = []
                for fact in evidence.facts:
                    direct_decision = (
                        fact.source_role == "user"
                        and fact.decision == project_field.text
                        and fact.decision is not None
                        and project_field.kind == "decision"
                    )
                    checked_result = (
                        fact.source_role == "tool"
                        and fact.tool_rule is not None
                        and fact.tool_rule.statement == project_field.text
                        and fact.tool_rule.project_kind == project_field.kind
                        and fact.tool_rule.action_stage == "verified"
                    )
                    if (
                        (direct_decision or checked_result)
                        and project_field.confirmation == "supported"
                        and project_field.evidenced_at == fact.observed_at
                        and project_field.verified_at == fact.observed_at
                        and project_field.evidence.role == "source"
                        and project_field.evidence.citation is not None
                        and project_field.evidence.text == fact.text
                    ):
                        matches.append(fact)
                if len(matches) == 1:
                    fact = matches[0]
                    sources.append(fact)
                    checks.append(
                        ProjectVerification(
                            project_field,
                            fact.observed_at,
                            fact.decision is not None,
                            fact.observed_at,
                        )
                    )
            if checks and len(checks) == len(operation.change.fields):
                supported = replace(operation, verifications=tuple(checks))
        elif isinstance(operation, DailyChange):
            outcome = operation.outcome
            matches = [
                fact
                for fact in evidence.facts
                if fact.source_role == "tool"
                and fact.tool_rule is not None
                and outcome.summary == fact.tool_rule.statement
                and outcome.scope
                == fact.tool_rule.environment + " / " + fact.tool_rule.version
                and outcome.action_stage == fact.tool_rule.action_stage
                and outcome.source_role == "root-action"
                and outcome.communication_stage is None
                and outcome.follow_up is None
                and outcome.correction_of is None
                and len(outcome.evidence) == 1
                and outcome.evidence[0].role != "interpretation"
                and outcome.evidence[0].text == fact.text
            ]
            if len(matches) == 1:
                fact = matches[0]
                sources.append(fact)
                claims.append(
                    ClaimReceipt(
                        outcome.summary,
                        outcome.action_stage,
                        None,
                        "root-action",
                        fact.text,
                        _receipt_id(evidence, identity, fact),
                        scope=outcome.scope,
                    )
                )
                supported = operation
        admitted.append(operation if supported is None else supported)
        if supported is not None:
            proofs.append(
                HostSemanticProof(
                    evidence.root_id,
                    evidence.incarnation,
                    evidence.location,
                    evidence.actor_id,
                    identity,
                    tuple(sources),
                )
            )
        decisions.append(
            ProofDecision(
                identity,
                "unsupported" if supported is None else "issued",
                "independent-semantic-basis-required"
                if supported is None
                else "fixed-independent-host-rule",
            )
        )
    return HostAdmission(
        tuple(admitted), tuple(claims), tuple(decisions), tuple(proofs)
    )


def _receipt_id(evidence: CollectedHostEvidence, identity: str, fact: HostFact) -> str:
    """Bind exact historical origin/candidate/source/time; return bounded receipt ID."""
    return sha256(
        json.dumps(
            (
                evidence.root_id,
                evidence.incarnation,
                evidence.location,
                evidence.actor_id,
                identity,
                fact.source_id,
                fact.canonical_source,
                fact.observed_at.isoformat(),
                fact.tool_rule.revision
                if fact.tool_rule is not None
                else "fixed-user-rule-v1",
            ),
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
