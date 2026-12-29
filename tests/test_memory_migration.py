"""Fictional migration equivalents, not an audit or migrator for authored notes."""

from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    ExecutionBinding,
    MemoryCaptureGrant,
    RootScope,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    NoteRef,
    Observation,
    PreferenceChange,
    ProjectField,
    ProjectUpdate,
    ReadAccess,
    RecallRequest,
    Router,
    TaskFacts,
    UserConfirmation,
    bind_observation,
    bind_preference,
    bind_project_update,
    capture_preference,
    find_preferences,
    promote_observation,
    recall,
    update_project,
    validate,
)

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)
OBSERVED = datetime(2026, 10, 1, 10, tzinfo=UTC)
KNOWLEDGE = "wiki/concepts/Retry Outcome.md"
STATE = "dev/projects/fictional-lantern.md"
GUIDANCE = "wiki/guidance/Lantern Email.md"
SOURCE = "raw/clippings/Fictional Run.md"
ARTICLE = "dev/Fieldbook.md"
RUN = "2026-10-01: Retry returns an error. Environment: simulator. Version: 1.2."
SUGGESTION = "Start Lantern simulator emails with the result rather than jargon."
EMAIL_SCOPE = TaskFacts("email", "lantern", "simulator")


def write_note(vault: Path, path: str, body: str, fields: str = "") -> None:
    """Write fixture path/body/fields into vault; return None; propagate OSError."""
    target = vault / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "---\ntitle: Fictional fixture\ntype: concept\ntags: [synthetic]\n"
        "sources: []\ncreated: 2026-10-01\nupdated: 2026-11-06\n"
        + fields
        + "---\n"
        + body,
        encoding="utf-8",
    )


def vault_bytes(vault: Path) -> dict[str, bytes]:
    """Read vault files; return relative paths/bytes; propagate OSError."""
    return {
        path.relative_to(vault).as_posix(): path.read_bytes()
        for path in vault.rglob("*")
        if path.is_file()
    }


@dataclass(frozen=True)
class FictionalVault:
    """Disposable host inputs and originals, never deployment proof."""

    access: ReadAccess
    authority: CaptureAuthority
    scope: RootScope
    originals: dict[str, bytes]


@pytest.fixture
def fictional(tmp_path: Path) -> FictionalVault:
    """Seed tmp_path; return host/originals; propagate I/O/authority errors."""
    write_note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\nNever send without approval.\n[[wiki/Topic Map]]\n",
        "owner: human\n",
    )
    write_note(
        tmp_path,
        ARTICLE,
        "# Fieldbook\n## Retry\n" + RUN + "\n[[raw/clippings/Fictional Run#Run]]\n"
        "## Working state\nWaiting for a replacement fixture.\n"
        "## Email\nTwo historical suggestions favor compact result summaries.\n"
        "Neither records durable user intent.\n"
        "[[raw/clippings/Fictional Run#Guidance]]\n",
        "owner: human\naliases: [Lantern Fieldbook]\n",
    )
    write_note(
        tmp_path,
        SOURCE,
        "# Run\n" + RUN + "\n\n# State\nWaiting for a replacement fixture. "
        "Evidence time: 2026-10-01T10:00:00+00:00.\n"
        "# Guidance\n"
        "Start Lantern simulator emails with the result rather than jargon.\n"
        "START LANTERN SIMULATOR EMAILS WITH THE RESULT RATHER THAN JARGON.\n",
        "owner: human\naliases: [Lantern Run]\n",
    )
    write_note(
        tmp_path,
        "raw/daily/2026-10-01.md",
        "# Human daily\nAttempted a retry; it failed, not a root-cause proof.\n"
        "- [ ] Human follow-up remains unfinished.\n[[Lantern Fieldbook#Retry]]\n",
        "owner: human\n",
    )
    write_note(
        tmp_path,
        "dev/adr/Fictional Decision.md",
        "# Accepted decision\nRetain the simulator interface.\n[[Lantern Fieldbook]]\n",
        "owner: human\nstatus: accepted\n",
    )
    write_note(
        tmp_path,
        "wiki/Unrelated Geometry.md",
        "# Geometry\nA triangle has three sides.\n[[Lantern Fieldbook]]\n",
    )
    write_note(
        tmp_path,
        "wiki/Topic Map.md",
        "# Email\n[[Lantern Fieldbook#Email]]\n"
        "# Debugging\n[[Lantern Fieldbook#Retry]]\n",
        "owner: agent:fixture\n",
    )
    daily = tmp_path / "raw/daily/2026-10-01.md"
    daily.write_bytes(daily.read_bytes().replace(b"\n", b"\r\n"))
    originals = vault_bytes(tmp_path)
    for directory in ("dev/projects", "wiki/concepts", "wiki/guidance"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    authority = CaptureAuthority(tmp_path, publication_destinations=(STATE,))
    scope = authority.register_scope("/synthetic/lantern", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, (KNOWLEDGE, STATE, GUIDANCE)))
    access = ReadAccess(
        tmp_path,
        "verified-work",
        "trusted-compatible-text-http-explicit-key",
        routers=(
            Router(NoteRef("wiki/Topic Map.md", "Email"), "activity", "email"),
            Router(NoteRef("wiki/Topic Map.md", "Debugging"), "activity", "debugging"),
        ),
    )
    return FictionalVault(access, authority, scope, originals)


def fixture_source(fixture: FictionalVault) -> ExecutionBinding:
    """Bind fixture scope; return fresh synthetic binding; denials propagate."""
    return fixture.authority.bind_worker(
        "fictional-child",
        fixture.scope,
        "/synthetic/lantern",
        origin=VerifiedOrigin(
            "fictional-child", "fictional-root", "/synthetic/lantern", "v1", "fixture"
        ),
    )


def cited(fixture: FictionalVault, selector: str, quote: str) -> Evidence:
    """Cite exact fixture quote/selector; return Evidence; raise on absent quote/I/O."""
    data = (fixture.access.vault / SOURCE).read_bytes()
    lines = data.decode().splitlines()
    line = lines.index(quote) + 1
    return Evidence(
        quote,
        Citation(NoteRef(SOURCE, selector), line, line, sha256(data).hexdigest()),
        "source",
    )


def test_mixed_article_gets_separate_knowledge_and_state_without_rewriting_history(
    fictional: FictionalVault,
) -> None:
    """Changing blockers and dated technical findings have distinct public retrieval."""
    split_fictional_article(fictional)
    knowledge = recall(
        fictional.access,
        RecallRequest("debugging", "retry", focus=(NoteRef(KNOWLEDGE),)),
    )
    item = next(i for i in knowledge.items if i.citation.ref.path == KNOWLEDGE)
    assert "Retry returns an error." in item.text
    assert "Environment: simulator" in item.text and "Version: 1.2" in item.text
    assert "Waiting for a replacement fixture." not in item.text
    assert item.last_confirmed is None
    assert NoteRef(SOURCE, "Run") in item.provenance
    current = recall(
        fictional.access,
        RecallRequest("inspect", "blocker", focus=(NoteRef(STATE, "Current state"),)),
    )
    state = next(i for i in current.items if i.citation.ref.path == STATE)
    assert "Waiting for a replacement fixture." in state.text
    assert "Evidence time: 2026-10-01" in state.text
    assert "Edited: 2026-11-06" in state.text
    assert "Verified: 2026" not in state.text
    assert "Retry returns an error." not in state.text
    after = vault_bytes(fictional.access.vault)
    for path, original in fictional.originals.items():
        assert after[path] == original


def split_fictional_article(fixture: FictionalVault) -> None:
    """Project fixture claims through public APIs; return None; errors propagate.

    This fixture recipe is not a general migration tool or native proof issuer.
    The host knows the authored fixture's truth; no verification receipt is invented.
    """
    observation = Observation(
        "fictional-run-1",
        "Retry Outcome",
        "Retry returns an error.",
        "simulator",
        "1.2",
        date(2026, 10, 1),
        (cited(fixture, "Run", RUN),),
        limitations="One fictional run; no root cause or broader applicability proved.",
        related=(NoteRef(ARTICLE),),
    )
    binding = bind_observation(
        fixture.authority,
        fixture_source(fixture),
        fixture.access,
        observation,
        destination=NoteRef(KNOWLEDGE),
        recorded_at=NOW,
        execution_id="fictional-observation",
    )
    assert promote_observation(binding, observation).status == "applied"
    blocker = ProjectField(
        "fixture-blocker",
        "blocker",
        "Waiting for a replacement fixture.",
        cited(
            fixture,
            "State",
            "Waiting for a replacement fixture. "
            "Evidence time: 2026-10-01T10:00:00+00:00.",
        ),
        OBSERVED,
    )
    change = ProjectUpdate("fictional-state-1", "fictional-lantern", (blocker,))
    project = bind_project_update(
        fixture.authority,
        fixture_source(fixture),
        fixture.access,
        change,
        destination=NoteRef(STATE),
        recorded_at=NOW,
        execution_id="fictional-project",
    )
    assert update_project(project, change).status == "applied"


def test_near_duplicate_guidance_is_consolidated_without_confirmation(
    fictional: FictionalVault,
) -> None:
    """Two suggestions share scoped guidance, not fabricated user approval."""
    proposal = consolidate_fictional_guidance(fictional)
    packet = recall(
        fictional.access, RecallRequest("email", "result", task=EMAIL_SCOPE)
    )
    item = next(i for i in packet.items if i.citation.ref.path == GUIDANCE)
    assert item.provisional and item.confirmation == "provisional"
    assert item.last_confirmed is None and item.applicability == "applicable"
    assert "fictional-guidance-1" in item.text and "fictional-guidance-2" in item.text
    assert NoteRef(SOURCE, "Guidance") in item.provenance
    assert find_preferences(fictional.access, proposal).candidates == (
        NoteRef(GUIDANCE),
    )
    assert not (fictional.access.vault / "wiki/guidance/Duplicate Email.md").exists()
    assert (fictional.access.vault / SOURCE).read_bytes() == fictional.originals[SOURCE]


def consolidate_fictional_guidance(fixture: FictionalVault) -> PreferenceChange:
    """Capture fixture suggestions; return first proposal; I/O/denials propagate."""
    first = PreferenceChange(
        "fictional-guidance-1",
        "lantern-email",
        SUGGESTION,
        EMAIL_SCOPE,
        (cited(fixture, "Guidance", SUGGESTION),),
        kind="explicit-durable",
    )
    second = replace(
        first,
        change_id="fictional-guidance-2",
        statement=SUGGESTION.upper(),
        evidence=(cited(fixture, "Guidance", SUGGESTION.upper()),),
    )
    for proposal in (first, second):
        if proposal is second:
            assert find_preferences(fixture.access, proposal).candidates == (
                NoteRef(GUIDANCE),
            )
        binding = bind_preference(
            fixture.authority,
            fixture_source(fixture),
            fixture.access,
            proposal,
            destination=NoteRef(GUIDANCE),
            recorded_at=NOW,
            execution_id=proposal.change_id,
        )
        assert capture_preference(binding, proposal).status == "applied"
    return first


def test_unmarked_human_guidance_requires_resolution_not_automatic_consolidation(
    fictional: FictionalVault,
) -> None:
    """Near-identical human articles are evidence, not editable or cloneable targets."""
    vault = fictional.access.vault
    for path, statement in (
        ("dev/Legacy Email.md", SUGGESTION),
        ("wiki/Legacy Email Summary.md", SUGGESTION.upper()),
    ):
        write_note(vault, path, "# Email\n" + statement + "\n", "owner: human\n")
    proposal = PreferenceChange(
        "fictional-legacy-proposal",
        "lantern-email",
        SUGGESTION,
        EMAIL_SCOPE,
        (cited(fictional, "Guidance", SUGGESTION),),
        kind="explicit-durable",
    )
    saved = vault_bytes(vault)
    found = find_preferences(fictional.access, proposal)
    assert set(found.candidates) == {
        NoteRef("dev/Legacy Email.md"),
        NoteRef("wiki/Legacy Email Summary.md"),
    }
    assert any(d.code == "ambiguous-preference" for d in found.diagnostics)
    with pytest.raises(ValueError, match="Existing preference"):
        bind_preference(
            fictional.authority,
            fixture_source(fictional),
            fictional.access,
            proposal,
            destination=NoteRef(GUIDANCE),
            recorded_at=NOW,
            execution_id="fictional-legacy",
        )
    assert saved == vault_bytes(vault)
    assert not (vault / GUIDANCE).exists()


def test_cross_topic_email_debugging_and_scoped_correction_keep_prior_support(
    fictional: FictionalVault,
) -> None:
    """Routers connect knowledge/state; a later exact user correction stays scoped."""
    split_fictional_article(fictional)
    first = consolidate_fictional_guidance(fictional)
    connect_fictional_topics(fictional)
    email = recall(
        fictional.access,
        RecallRequest(
            "email",
            "monthly greeting",
            focus=(NoteRef(STATE, "Current state"),),
            task=EMAIL_SCOPE,
            target_tokens=10000,
        ),
    )
    assert {KNOWLEDGE, STATE, GUIDANCE} <= {
        item.citation.ref.path for item in email.items
    }
    prior = next(i for i in email.items if i.citation.ref.path == GUIDANCE)
    assert prior.provisional and prior.last_confirmed is None
    debugging = recall(
        fictional.access,
        RecallRequest(
            "debugging",
            "packet loss",
            task=TaskFacts("debugging", "lantern", "simulator"),
            target_tokens=10000,
        ),
    )
    assert KNOWLEDGE in {item.citation.ref.path for item in debugging.items}
    assert GUIDANCE not in {item.citation.ref.path for item in debugging.items}
    correction = replace(
        first,
        change_id="fictional-user-correction",
        evidence=(
            Evidence("Fictional user explicitly requested this future email rule."),
        ),
    )
    confirmation = UserConfirmation(
        correction.statement,
        EMAIL_SCOPE,
        correction.evidence,
        NOW,
        "fictional-user-message",
    )
    bound = bind_preference(
        fictional.authority,
        fixture_source(fictional),
        fictional.access,
        correction,
        destination=NoteRef(GUIDANCE),
        recorded_at=NOW,
        execution_id="fictional-correction",
        confirmation=confirmation,
    )
    assert capture_preference(bound, correction).status == "applied"
    matched = recall(
        fictional.access, RecallRequest("email", "monthly greeting", task=EMAIL_SCOPE)
    )
    item = next(i for i in matched.items if i.citation.ref.path == GUIDANCE)
    assert item.confirmation == "confirmed" and item.last_confirmed == NOW.isoformat()
    assert "fictional-guidance-1" in item.text and "fictional-guidance-2" in item.text
    assert "fictional-user-correction" in item.text
    assert "fictional-user-message" in item.text
    for facts in (
        TaskFacts("email", "other-project", "simulator"),
        TaskFacts("email", "lantern", "production"),
        TaskFacts("email"),
        TaskFacts("debugging", "lantern", "simulator"),
    ):
        packet = recall(
            fictional.access, RecallRequest(facts.activity, "Retry Outcome", task=facts)
        )
        assert GUIDANCE not in {i.citation.ref.path for i in packet.items}
        assert packet.tier0 is not None
        assert packet.tier0.text == fictional.originals["AGENTS.md"].decode()
    for path, original in fictional.originals.items():
        if path != "wiki/Topic Map.md":
            assert (fictional.access.vault / path).read_bytes() == original


def connect_fictional_topics(fixture: FictionalVault) -> None:
    """Connect fixed new fixture destinations; return None; propagate OSError.

    Only this fictional agent-owned router changes. Existing human/source link
    strings remain available; no real wiki/index or additional index store exists.
    """
    write_note(
        fixture.access.vault,
        "wiki/Topic Map.md",
        "# Email\n[[wiki/concepts/Retry Outcome]]\n"
        "[[dev/projects/fictional-lantern#Current state]]\n"
        "[[wiki/guidance/Lantern Email]]\n"
        "[[Lantern Fieldbook#Email]]\n"
        "# Debugging\n"
        "[[wiki/concepts/Retry Outcome]]\n"
        "[[Lantern Fieldbook#Retry]]\n"
        "[[Lantern Run#Run|original scoped run]]\n",
        "owner: agent:fixture\n",
    )


def test_rebuilt_validation_reports_retained_legacy_metadata_without_writing_index(
    fictional: FictionalVault,
) -> None:
    """The same read handle sees new Markdown; unknown metadata remains a warning."""
    before = validate(fictional.access)
    assert before.status == "ok"
    split_fictional_article(fictional)
    consolidate_fictional_guidance(fictional)
    connect_fictional_topics(fictional)
    saved = vault_bytes(fictional.access.vault)
    after = validate(fictional.access)
    assert after.status == "ok" and after.indexed_notes > before.indexed_notes
    assert not any(d.severity == "error" for d in after.diagnostics)
    for code in (
        "unknown-ownership",
        "unknown-applicability",
        "unknown-confirmation",
        "unknown-freshness",
        "missing-provenance",
    ):
        assert any(
            d.code == code
            and d.ref == NoteRef("wiki/Unrelated Geometry.md")
            and d.severity == "warning"
            for d in after.diagnostics
        )
    assert not any(
        d.code == "missing-provenance" and d.ref == NoteRef(KNOWLEDGE)
        for d in after.diagnostics
    )
    assert saved == vault_bytes(fictional.access.vault)
    assert (fictional.access.vault / "wiki/Unrelated Geometry.md").read_bytes() == (
        fictional.originals["wiki/Unrelated Geometry.md"]
    )


@pytest.mark.parametrize(
    "reference,expected,selector",
    [
        ("Lantern Fieldbook", ARTICLE, "Retry"),
        (ARTICLE, ARTICLE, "Retry"),
        ("Lantern Run", SOURCE, "Run"),
        (SOURCE, SOURCE, "Run"),
    ],
)
def test_alias_qualified_and_section_links_keep_canonical_original_citations(
    fictional: FictionalVault,
    reference: str,
    expected: str,
    selector: str,
) -> None:
    """Additive projection retains old aliases/sections and exact cited source bytes."""
    split_fictional_article(fictional)
    result = recall(
        fictional.access,
        RecallRequest("inspect", "retry", focus=(NoteRef(reference, selector),)),
    )
    item = next(i for i in result.items if i.citation.ref.path == expected)
    assert item.citation.ref == NoteRef(expected, selector)
    assert item.citation.revision == sha256(fictional.originals[expected]).hexdigest()
    lines = fictional.originals[expected].decode().splitlines()
    quoted = "\n".join(lines[item.citation.start_line - 1 : item.citation.end_line])
    assert RUN in quoted and RUN in item.text
    assert not any(
        d.code in ("missing-target", "missing-selector") for d in result.diagnostics
    )


def test_qualified_links_resolve_collision_without_erasing_bare_name_ambiguity(
    fictional: FictionalVault,
) -> None:
    """Qualifying a referring link does not make bare-name ambiguity disappear."""
    vault = fictional.access.vault
    write_note(vault, "wiki/Runbook.md", "# Steps\nInspect simulated retries.\n")
    write_note(vault, "dev/Runbook.md", "# Steps\nPlan email review.\n")
    write_note(vault, "wiki/Probe.md", "# Probe\n[[Runbook#Steps]]\n")
    broken = validate(fictional.access)
    ambiguity = next(d for d in broken.diagnostics if d.code == "ambiguous-target")
    assert set(ambiguity.candidates) == {
        NoteRef("wiki/Runbook.md"),
        NoteRef("dev/Runbook.md"),
    }
    write_note(
        vault,
        "wiki/Probe.md",
        "# Probe\n[[wiki/Runbook#Steps|retry instructions]]\n"
        "[[dev/Runbook#Steps|email instructions]]\n",
    )
    saved = vault_bytes(vault)
    repaired = validate(fictional.access)
    assert repaired.status == "ok"
    assert not any(d.code == "ambiguous-target" for d in repaired.diagnostics)
    assert any(
        d.code == "ambiguous-name"
        and set(d.candidates) == {NoteRef("wiki/Runbook.md"), NoteRef("dev/Runbook.md")}
        for d in repaired.diagnostics
    )
    packet = recall(
        fictional.access,
        RecallRequest(
            "inspect", "steps", focus=(NoteRef("wiki/Probe.md"),), target_tokens=10000
        ),
    )
    assert {"wiki/Runbook.md", "dev/Runbook.md"} <= {
        i.citation.ref.path for i in packet.items
    }
    assert saved == vault_bytes(vault)


@pytest.mark.parametrize(
    "fault,code",
    [
        ("lines", "tier0-lines"),
        ("bytes", "tier0-bytes"),
        ("policy-owner", "tier0-owner"),
        ("raw-owner", "canonical-ownership"),
        ("canonical-owner", "canonical-ownership"),
        ("unreachable", "unreachable-router"),
        ("target", "missing-target"),
        ("section", "missing-selector"),
        ("duplicate-section", "ambiguous-selector"),
    ],
)
def test_validator_rejects_corrupted_synthetic_structure_without_repairing_it(
    fictional: FictionalVault,
    fault: str,
    code: str,
) -> None:
    """Disposable faults test checks, never permission to edit protected sources."""
    vault = fictional.access.vault
    access = fictional.access
    policy = vault / "AGENTS.md"
    if fault == "lines":
        policy.write_text("---\nowner: human\n---\n" + "fixture\n" * 58)
    elif fault == "bytes":
        policy.write_text("---\nowner: human\n---\n" + "x" * 8192)
    elif fault == "policy-owner":
        policy.write_text(policy.read_text().replace("owner: human", "owner: agent"))
    elif fault == "raw-owner":
        raw = vault / SOURCE
        raw.write_text(raw.read_text().replace("owner: human", "owner: agent:fixture"))
    elif fault == "canonical-owner":
        write_note(vault, "dev/Vault-Conventions.md", "# Rules\n", "owner: agent\n")
    elif fault == "unreachable":
        write_note(vault, "wiki/Orphan.md", "# Orphan\nDetached topic router.\n")
        access = replace(
            access, routers=(Router(NoteRef("wiki/Orphan.md"), "topic", "retry"),)
        )
    elif fault == "target":
        write_note(vault, "wiki/Probe.md", "[[wiki/Absent]]\n")
    elif fault == "section":
        write_note(vault, "wiki/Probe.md", "[[Lantern Fieldbook#Absent]]\n")
    else:
        write_note(vault, "wiki/Repeated.md", "# Steps\nFirst.\n# Steps\nSecond.\n")
        write_note(vault, "wiki/Probe.md", "[[wiki/Repeated#Steps]]\n")
    saved = vault_bytes(vault)
    report = validate(access)
    assert report.status == "invalid"
    assert any(d.code == code and d.severity == "error" for d in report.diagnostics)
    if fault in ("lines", "bytes", "policy-owner"):
        packet = recall(access, RecallRequest("email", "retry"))
        assert packet.status == "invalid" and packet.tier0 is None and not packet.items
    assert saved == vault_bytes(vault)


def test_edit_date_does_not_refresh_checked_or_unsupported_legacy_claims(
    fictional: FictionalVault,
) -> None:
    """An older fixture check stays old; edits never confirm neighboring hypotheses."""
    vault = fictional.access.vault
    write_note(
        vault,
        "raw/clippings/Capacity Check.md",
        "# Check\nCapacity limit is two slots. Verified: 2026-10-01.\n",
        "owner: human\n",
    )
    # The fixture explicitly supplies historical checked evidence. This does not
    # infer a new check from the November edit or certify any real legacy note.
    capacity = vault / "wiki/Capacity.md"
    write_note(
        vault,
        "wiki/Capacity.md",
        "# Capacity\nCapacity limit is two slots.\n",
        "owner: agent:fixture\nconfirmation: confirmed\n"
        "last-confirmed: 2026-10-01\nfreshness: changing\n",
    )
    capacity.write_text(
        capacity.read_text().replace(
            "sources: []", 'sources: ["[[raw/clippings/Capacity Check#Check]]"]'
        )
    )
    write_note(
        vault,
        "wiki/Capacity Hypothesis.md",
        "# Hypothesis\nA queue defect may explain capacity failures.\n"
        "[[wiki/Capacity]]\n",
        "confirmation: provisional\n",
    )
    originals = vault_bytes(vault)
    result = recall(
        fictional.access,
        RecallRequest("debugging", "capacity", focus=(NoteRef("wiki/Capacity.md"),)),
    )
    checked = next(i for i in result.items if i.citation.ref.path == "wiki/Capacity.md")
    assert (
        checked.last_confirmed == "2026-10-01" and checked.authorized_live_check_needed
    )
    assert dict(checked.metadata)["updated"] == "2026-11-06"
    hypothetical = recall(
        fictional.access,
        RecallRequest(
            "debugging", "capacity", focus=(NoteRef("wiki/Capacity Hypothesis.md"),)
        ),
    )
    unknown = next(
        i
        for i in hypothetical.items
        if i.citation.ref.path == "wiki/Capacity Hypothesis.md"
    )
    assert unknown.provisional and unknown.last_confirmed is None
    assert originals == vault_bytes(vault)
