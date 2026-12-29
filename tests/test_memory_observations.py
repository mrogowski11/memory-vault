"""Observation publication and later reading through public host interfaces."""

from dataclasses import replace
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path
from typing import Never

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    RootScope,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    NoteRef,
    NoteUpdate,
    Observation,
    ObservationBinding,
    ObservationVerification,
    Publication,
    ReadAccess,
    RecallRequest,
    bind_observation,
    bind_publication,
    observation_publication,
    promote_observation,
    publish,
    recall,
    validate,
)

TARGET = "wiki/concepts/Retry Result.md"
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
STATEMENT = "Retry returns an error."
QUOTE = "2026-11-04: Retry returns an error. Environment: simulator. Version: 1.2."


@pytest.fixture
def host(tmp_path: Path) -> tuple[CaptureAuthority, RootScope, ReadAccess]:
    """Return a synthetic work host with immutable source and exact note grant."""
    (tmp_path / "wiki/concepts").mkdir(parents=True)
    (tmp_path / "raw").mkdir()
    (tmp_path / "AGENTS.md").write_text("---\nowner: human\n---\n# Safeguards\n")
    (tmp_path / "raw/Check.md").write_text("# Check\n" + QUOTE + "\n")
    authority = CaptureAuthority(tmp_path)
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
    return (
        authority,
        scope,
        ReadAccess(
            tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
        ),
    )


def observation(access: ReadAccess) -> Observation:
    """Return a narrowly scoped observation backed by an exact durable quote."""
    revision = sha256((access.vault / "raw/Check.md").read_bytes()).hexdigest()
    return Observation(
        "retry-1",
        "Retry Result",
        STATEMENT,
        "simulator",
        "1.2",
        date(2026, 11, 4),
        (Evidence(QUOTE, Citation(NoteRef("raw/Check.md"), 2, 2, revision), "source"),),
        limitations="One simulated run; no root cause established.",
    )


def bound(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    change: Observation,
    *,
    target: str = TARGET,
) -> ObservationBinding:
    """Bind a completed synthetic proposal; admission errors propagate."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    return bind_observation(
        authority,
        source,
        access,
        change,
        destination=NoteRef(target),
        recorded_at=NOW,
        execution_id="tool-1",
    )


def test_supported_observation_has_durable_support_and_later_scoped_recall(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A sealed proposal alone writes nothing; promotion produces cited knowledge."""
    change = observation(host[2])
    original = (host[2].vault / "raw/Check.md").read_bytes()
    binding = bound(host, change)
    assert observation_publication(change).change_id == "retry-1"
    assert not (host[2].vault / TARGET).exists()
    result = promote_observation(binding, change)
    assert result.status == "applied" and result.job_id is None
    assert result.files[0].ref == NoteRef(TARGET)
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(result.files[0].ref,))
    )
    item = next(item for item in packet.items if item.citation.ref.path == TARGET)
    assert STATEMENT in item.text and "Verification: supported" in item.text
    assert "Version: 1.2" in item.text and "Environment: simulator" in item.text
    assert "One simulated run" in item.text
    assert any(ref.path == "raw/Check.md" for ref in item.provenance)
    assert item.last_confirmed is None
    assert validate(host[2]).status == "ok"
    assert (host[2].vault / "raw/Check.md").read_bytes() == original


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "binding"])
def test_domain_admission_rechecks_source_and_grant_before_any_vault_read(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runtime metadata alone cannot authorize index or evidence access."""
    change = observation(host[2])
    authority, scope, access = host
    source = authority.bind_worker("child", scope, "/synthetic/project")
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/concepts/Other.md",)))
    elif control == "policy":
        authority.reload_policy()
    else:
        source = ExecutionBinding("unregistered")

    def no_read(path: Path, *args: object, **kwargs: object) -> Never:
        """Fail unexpected filesystem reads at the public I/O boundary."""
        raise AssertionError("Denied admission accessed vault bytes")

    monkeypatch.setattr(Path, "open", no_read)
    with pytest.raises(CaptureDenied):
        bind_observation(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
        )


@pytest.mark.parametrize("kind", ["hypothesis", "root-cause"])
def test_standalone_interpretation_is_recalled_as_provisional(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    kind: str,
) -> None:
    """A source recording the failure cannot prove the explanation."""
    change = replace(
        observation(host[2]), kind=kind, statement="A queue defect is suspected."
    )
    result = promote_observation(bound(host, change), change)
    assert result.status == "applied"
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    item = next(item for item in packet.items if item.citation.ref.path == TARGET)
    assert item.provisional and item.confirmation == "provisional"
    assert item.last_confirmed is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("statement", "An unsupported generalization."),
        ("environment", "different simulator"),
        ("environment", "sim"),
        ("version", "2.0"),
        ("version", "1"),
        ("observed_on", date(2026, 11, 3)),
    ],
)
def test_direct_observation_requires_source_support_for_each_scoped_field(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    field: str,
    value: object,
) -> None:
    """Support for one run cannot manufacture a broader or different scoped result."""
    change = replace(observation(host[2]), **{field: value})
    with pytest.raises(ValueError, match="Unsupported"):
        observation_publication(change)
    assert not (host[2].vault / TARGET).exists()


def test_ambiguous_topic_is_not_silently_selected(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Multiple matching titles require resolution, not guessed note ownership."""
    for name in ("One", "Two"):
        (host[2].vault / f"wiki/concepts/{name}.md").write_text(
            '---\ntitle: "Retry Result"\n---\n# Human evidence\n'
        )
    with pytest.raises(ValueError, match="Ambiguous observation topic"):
        bound(host, observation(host[2]))
    assert not (host[2].vault / TARGET).exists()


def test_unrelated_target_cannot_merge_two_atomic_topics(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A granted filename alone does not make an unrelated article a topic match."""
    (host[2].vault / TARGET).write_text("---\ntitle: Other topic\n---\n# Human claim\n")
    with pytest.raises(ValueError, match="matching observation topic"):
        bound(host, observation(host[2]))


def test_existing_topic_is_found_before_creating_another_note(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A matching human title/alias is evidence, never a replacement target."""
    existing = "wiki/concepts/Established.md"
    original = (
        b'---\ntitle: Established\naliases: ["Retry Result"]\nowner: human\n---\n'
        b"# Established\nAccepted human claim and [[raw/Check]].\n"
    )
    (host[2].vault / existing).write_bytes(original)
    host[0].register_grant(MemoryCaptureGrant(host[1], (TARGET, existing)))
    change = observation(host[2])
    result = promote_observation(bound(host, change), change)
    assert result.status == "pending"
    assert not (host[2].vault / TARGET).exists()
    assert (host[2].vault / existing).read_bytes() == original


def test_new_hypothesis_retains_supported_result_and_preserves_human_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A reproduced failure does not prove its proposed explanation."""
    change = observation(host[2])
    assert promote_observation(bound(host, change), change).status == "applied"
    note = host[2].vault / TARGET
    saved = note.read_bytes()
    header, section = saved.split(b"---\n", 2)[1:]
    prefix = b"---\n" + header + b"---\nHuman introduction.\r\n"
    suffix = b"\r\n- [ ] Human task\r\n"
    note.write_bytes(prefix + section + suffix)
    guess = replace(
        change,
        observation_id="guess-1",
        statement="A queue defect causes the error.",
        kind="root-cause",
        evidence=(Evidence("A queue defect is suspected.", role="interpretation"),),
    )
    result = promote_observation(bound(host, guess), guess)
    assert result.status == "applied"
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    text = "\n".join(item.text for item in packet.items)
    assert STATEMENT in text and guess.statement in text
    assert "Verification: provisional" in text and "Kind: root-cause" in text
    assert QUOTE in text
    assert note.read_bytes().startswith(prefix) and note.read_bytes().endswith(suffix)


@pytest.mark.parametrize("fresh", [False, True])
def test_duplicate_observation_is_a_checked_noop(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    fresh: bool,
) -> None:
    """The same immutable observation does not create another claim or note."""
    change = observation(host[2])
    binding = bound(host, change)
    assert promote_observation(binding, change).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    if fresh:
        binding = bound(host, change)
    result = promote_observation(binding, change)
    assert result.status == "applied"
    assert (host[2].vault / TARGET).read_bytes() == saved
    assert len(tuple((host[2].vault / "wiki/concepts").glob("*.md"))) == 1


def test_confirmation_requires_dated_durable_verification_not_edit_time(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Freshness is supported by exact verification evidence, not the host timestamp."""
    proof_text = "Verified: 2026-11-04. " + QUOTE
    proof_path = host[2].vault / "raw/Verification.md"
    proof_path.write_text("# Verification\n" + proof_text + "\n")
    proof = Evidence(
        proof_text,
        Citation(
            NoteRef("raw/Verification.md"),
            2,
            2,
            sha256(proof_path.read_bytes()).hexdigest(),
        ),
        "source",
    )
    change = replace(
        observation(host[2]),
        verification=ObservationVerification(date(2026, 11, 4), proof),
    )
    result = promote_observation(bound(host, change), change)
    assert result.status == "applied"
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    item = next(item for item in packet.items if item.citation.ref.path == TARGET)
    assert item.last_confirmed == "2026-11-04"
    assert "Verification: confirmed" in item.text
    assert "raw/Verification" in item.text
    assert "Last-confirmed: 2026-11-05" not in item.text


@pytest.mark.parametrize(
    "scenario", ["root-cause", "conflict", "new-version", "new-environment"]
)
def test_selected_later_observation_uses_its_own_scope_status_and_check_time(
    host: tuple[CaptureAuthority, RootScope, ReadAccess], scenario: str
) -> None:
    proof_text = "Verified: 2026-11-04. " + QUOTE
    proof_path = host[2].vault / "raw/Verification.md"
    proof_path.write_text(proof_text + "\n")
    proof = Evidence(
        proof_text,
        Citation(
            NoteRef("raw/Verification.md"),
            1,
            1,
            sha256(proof_path.read_bytes()).hexdigest(),
        ),
        "source",
    )
    first = replace(
        observation(host[2]),
        verification=ObservationVerification(date(2026, 11, 4), proof),
    )
    assert promote_observation(bound(host, first), first).status == "applied"
    note = host[2].vault / TARGET
    header = note.read_bytes().split(b"---\n", 2)[:2]
    environment = (
        "other simulator"
        if scenario in ("root-cause", "new-environment")
        else "simulator"
    )
    version = "2.0" if scenario in ("root-cause", "new-version") else "1.2"
    statement = (
        "A queue defect causes the error."
        if scenario == "root-cause"
        else "Retry succeeds."
    )
    quote = f"2026-11-05: {statement} Environment: {environment}. Version: {version}."
    source = host[2].vault / "raw/Later.md"
    source.write_text(quote + "\n")
    later = replace(
        first,
        observation_id="later-1",
        statement=statement,
        environment=environment,
        version=version,
        observed_on=date(2026, 11, 5),
        kind="root-cause" if scenario == "root-cause" else "observation",
        verification=None,
        evidence=(
            Evidence(
                quote,
                Citation(
                    NoteRef("raw/Later.md"),
                    1,
                    1,
                    sha256(source.read_bytes()).hexdigest(),
                ),
                "source",
            ),
        ),
    )
    assert promote_observation(bound(host, later), later).status == "applied"
    assert note.read_bytes().split(b"---\n", 2)[:2] == header
    packet = recall(
        host[2],
        RecallRequest(
            "inspect", "retry", focus=(NoteRef(TARGET, "Observation later-1"),)
        ),
    )
    item = next(i for i in packet.items if i.citation.ref.path == TARGET)
    assert item.confirmation == (
        "provisional"
        if scenario == "root-cause"
        else "disputed"
        if scenario == "conflict"
        else "supported"
    )
    assert item.provisional == (scenario == "root-cause")
    assert item.conflict == (scenario == "conflict")
    assert item.last_confirmed is None
    assert item.scope == f"Environment: {environment}; Version: {version}"
    if scenario == "conflict":
        assert any(d.code == "conflicting-evidence" for d in packet.diagnostics)
    else:
        original = recall(
            host[2],
            RecallRequest(
                "inspect", "retry", focus=(NoteRef(TARGET, "Observation retry-1"),)
            ),
        )
        original_item = next(i for i in original.items if i.citation.ref.path == TARGET)
        assert original_item.confirmation == "confirmed"
        assert (
            not original_item.provisional
            and original_item.last_confirmed == "2026-11-04"
        )
        assert original_item.scope == "Environment: simulator; Version: 1.2"
        if scenario == "root-cause":
            whole = recall(
                host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
            )
            mixed = next(i for i in whole.items if i.citation.ref.path == TARGET)
            assert mixed.provisional and mixed.confirmation == "provisional"
            assert mixed.last_confirmed is None
            assert isinstance(mixed.scope, tuple)
            assert set(mixed.scope) == {
                "Environment: simulator; Version: 1.2",
                "Environment: other simulator; Version: 2.0",
            }


def test_contradictory_scoped_evidence_remains_visible_and_requests_resolution(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Conflicting sources cannot overwrite the previously supported result."""
    first = observation(host[2])
    assert promote_observation(bound(host, first), first).status == "applied"
    quote = "2026-11-05: Retry succeeds. Environment: simulator. Version: 1.2."
    source = host[2].vault / "raw/Other.md"
    source.write_text("# Other\n" + quote + "\n")
    second = replace(
        first,
        observation_id="retry-2",
        statement="Retry succeeds.",
        observed_on=date(2026, 11, 5),
        evidence=(
            Evidence(
                quote,
                Citation(
                    NoteRef("raw/Other.md"),
                    2,
                    2,
                    sha256(source.read_bytes()).hexdigest(),
                ),
                "source",
            ),
        ),
    )
    result = promote_observation(bound(host, second), second)
    assert result.status == "applied"
    assert any(d.code == "observation-conflict" for d in result.diagnostics)
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    text = "\n".join(item.text for item in packet.items)
    assert STATEMENT in text and second.statement in text
    assert "Verification: disputed" in text and "Resolution required" in text
    assert "raw/Check" in text and "raw/Other" in text


def test_topic_appearing_after_admission_does_not_create_a_duplicate(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Search is repeated under current authority before applying a new note."""
    change = observation(host[2])
    binding = bound(host, change)
    (host[2].vault / "wiki/concepts/Other.md").write_text(
        '---\ntitle: "Retry Result"\n---\n# Human evidence\n'
    )
    result = promote_observation(binding, change)
    assert result.status == "pending"
    assert result.diagnostics[0].code == "observation-topic-changed"
    assert not (host[2].vault / TARGET).exists()


def test_host_excluded_secret_fixture_is_not_evidence_even_if_quote_is_safe(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A known private fixture is excluded by host policy, not payload assertions."""
    change = observation(host[2])
    authority, scope, access = host
    source = authority.bind_worker("child", scope, "/synthetic/project")
    with pytest.raises(ValueError, match="Excluded observation source"):
        bind_observation(
            authority,
            source,
            access,
            change,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
            excluded_sources=(NoteRef("raw/Check.md"),),
        )
    assert not (access.vault / TARGET).exists()


def test_version_specific_results_are_retained_without_claiming_a_global_conflict(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Two releases can differ; recall must expose each release's applicability."""
    first = observation(host[2])
    assert promote_observation(bound(host, first), first).status == "applied"
    quote = "2026-11-05: Retry succeeds. Environment: simulator. Version: 2.0."
    source = host[2].vault / "raw/Release.md"
    source.write_text("# Release\n" + quote + "\n")
    second = replace(
        first,
        observation_id="release-2",
        statement="Retry succeeds.",
        version="2.0",
        observed_on=date(2026, 11, 5),
        evidence=(
            Evidence(
                quote,
                Citation(
                    NoteRef("raw/Release.md"),
                    2,
                    2,
                    sha256(source.read_bytes()).hexdigest(),
                ),
                "source",
            ),
        ),
    )
    result = promote_observation(bound(host, second), second)
    assert result.status == "applied" and not result.diagnostics
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    text = "\n".join(item.text for item in packet.items)
    assert "Version: 1.2" in text and "Version: 2.0" in text
    assert "Verification: disputed" not in text
    assert STATEMENT in text and "Retry succeeds." in text


@pytest.mark.parametrize("mutation", ["revision", "range", "quote"])
def test_cited_support_is_checked_against_exact_source_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    mutation: str,
) -> None:
    """A plausible quote cannot replace the cited revision or actual source range."""
    change = observation(host[2])
    item = change.evidence[0]
    assert item.citation is not None
    if mutation == "revision":
        item = replace(item, citation=replace(item.citation, revision="0" * 64))
    elif mutation == "range":
        item = replace(item, citation=replace(item.citation, start_line=1, end_line=1))
    else:
        item = replace(item, text=QUOTE + " An invented extension.")
    with pytest.raises(ValueError):
        bound(host, replace(change, evidence=(item,)))
    assert not (host[2].vault / TARGET).exists()


def test_source_changed_after_binding_does_not_publish_unsupported_claim(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Ordinary direct capture retains shared current-evidence revision checks."""
    change = observation(host[2])
    binding = bound(host, change)
    source = host[2].vault / "raw/Check.md"
    source.write_bytes(source.read_bytes() + b"Human correction.\n")
    assert promote_observation(binding, change).status == "failed"
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
@pytest.mark.parametrize("retry", [False, True])
def test_current_authority_vetoes_capture_and_duplicate_certification(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    control: str,
    retry: bool,
) -> None:
    """Historical receipts cannot authorize another write or retry certification."""
    change = observation(host[2])
    binding = bound(host, change)
    if retry:
        assert promote_observation(binding, change).status == "applied"
        binding = bound(host, change)
    note = host[2].vault / TARGET
    before = note.read_bytes() if note.exists() else None
    authority, scope, _ = host
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(MemoryCaptureGrant(scope, ("wiki/concepts/Other.md",)))
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)
    result = promote_observation(binding, change)
    assert result.status == "pending" and not result.files
    assert (note.read_bytes() if note.exists() else None) == before


@pytest.mark.parametrize("payload", [None, {}, (), [], "worker-string"])
def test_worker_shapes_are_not_host_bindings_or_observations(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    payload: object,
) -> None:
    """The typed host operation does not accept arbitrary NoteUpdate/admin payloads."""
    change = observation(host[2])
    binding = bound(host, change)
    assert promote_observation(binding, payload).status == "failed"  # ty: ignore[invalid-argument-type] - hostile boundary
    assert promote_observation(payload, change).status == "failed"  # ty: ignore[invalid-argument-type] - hostile boundary
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize(
    "field", ["topic", "statement", "environment", "version", "limitations"]
)
def test_sensitive_payload_is_never_published_or_echoed(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    field: str,
) -> None:
    """Recognizable fake secret fixtures cannot appear in notes or status output."""
    change = observation(host[2])
    binding = bound(host, change)
    unsafe = replace(change, **{field: "password=fakeSecretNeverPersist"})
    result = promote_observation(binding, unsafe)
    assert result.status == "failed" and "fakeSecretNeverPersist" not in repr(result)
    with pytest.raises(ValueError) as exc:
        observation_publication(unsafe)
    assert "fakeSecretNeverPersist" not in str(exc.value)
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("kind", ["hypothesis", "root-cause"])
def test_interpretations_cannot_gain_confirmation_from_self_reported_verification(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    kind: str,
) -> None:
    """Repeated failures or supplied confidence never verify an explanation."""
    change = observation(host[2])
    verification = ObservationVerification(change.observed_on, change.evidence[0])
    with pytest.raises(ValueError, match="verification"):
        observation_publication(replace(change, kind=kind, verification=verification))


@pytest.mark.parametrize(
    "target",
    [
        "raw/Check.md",
        "dev/adr/Decision.md",
        "AGENTS.md",
        "dev/projects/Work-Memory.md",
        "dev/projects/work-memory/V1-Contract.md",
    ],
)
def test_protected_destinations_remain_unchanged(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    target: str,
) -> None:
    """Observation promotion never gains project, raw, ADR or policy write scope."""
    note = host[2].vault / target
    if not note.exists():
        note.parent.mkdir(parents=True, exist_ok=True)
        note.write_bytes(b"Human protected original.\r\n")
    before = note.read_bytes()
    with pytest.raises(CaptureDenied):
        bound(host, observation(host[2]), target=target)
    assert note.read_bytes() == before


def test_unverified_profile_is_rejected_before_domain_read(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid seal never permits personal-context access to domain search/history."""
    change = observation(host[2])
    binding = bound(host, change)
    unsafe = replace(
        binding,
        publication=replace(
            binding.publication, access=replace(host[2], context="personal")
        ),
    )

    def no_read(path: Path, *args: object, **kwargs: object) -> Never:
        """Fail an unexpected vault read at the filesystem boundary."""
        raise AssertionError("Unverified profile read vault content")

    monkeypatch.setattr(Path, "open", no_read)
    assert promote_observation(unsafe, change).status == "failed"


def test_other_managed_publication_is_not_an_observation_history(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Ownership checksum alone cannot resolve semantic conflicts in other formats."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    publication = Publication(
        "other-1", '{"claim": "accepted"}', (Evidence("Accepted claim."),)
    )
    binding = bind_publication(
        authority,
        source,
        access,
        publication,
        destination=NoteRef(TARGET),
        recorded_at=NOW,
        execution_id="other-1",
    )
    update = NoteUpdate(
        '---\ntitle: "Retry Result"\ntype: concept\ntags: [test]\n'
        'sources: ["[[raw/Check]]"]\ncreated: 2026-11-05\nupdated: 2026-11-05\n---\n'
        "# Result\nAccepted claim that requires semantic review.\n"
    )
    assert publish(binding, publication, update).status == "applied"
    before = (access.vault / TARGET).read_bytes()
    change = observation(access)
    result = promote_observation(bound(host, change), change)
    assert result.status == "pending"
    assert result.diagnostics[0].code == "unrecognized-observation-history"
    assert (access.vault / TARGET).read_bytes() == before


def test_bounded_history_refuses_an_oversized_update_without_truncating_claims(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Retained records are not silently dropped to fit the routine note bound."""
    first = observation(host[2])
    assert promote_observation(bound(host, first), first).status == "applied"
    for number in range(1, 8):
        change = replace(
            first,
            observation_id=f"guess-{number}",
            kind="hypothesis",
            statement="A queue defect is suspected.",
            limitations="L" * 900,
        )
        before = (host[2].vault / TARGET).read_bytes()
        result = promote_observation(bound(host, change), change)
        if result.status != "applied":
            assert result.status == "pending"
            assert (host[2].vault / TARGET).read_bytes() == before
            break
    else:
        pytest.fail("Cumulative history should exceed the bounded update limit")


def test_latest_conflict_duplicate_still_reports_the_unresolved_conflict(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """No-op certification cannot hide the resolution request on a disputed record."""
    first = observation(host[2])
    assert promote_observation(bound(host, first), first).status == "applied"
    quote = "2026-11-05: Retry succeeds. Environment: simulator. Version: 1.2."
    source = host[2].vault / "raw/Other.md"
    source.write_text("# Other\n" + quote + "\n")
    second = replace(
        first,
        observation_id="retry-2",
        statement="Retry succeeds.",
        observed_on=date(2026, 11, 5),
        evidence=(
            Evidence(
                quote,
                Citation(
                    NoteRef("raw/Other.md"),
                    2,
                    2,
                    sha256(source.read_bytes()).hexdigest(),
                ),
                "source",
            ),
        ),
    )
    assert promote_observation(bound(host, second), second).status == "applied"
    before = (host[2].vault / TARGET).read_bytes()
    result = promote_observation(bound(host, second), second)
    assert result.status == "applied"
    assert any(d.code == "observation-conflict" for d in result.diagnostics)
    assert (host[2].vault / TARGET).read_bytes() == before


def test_later_record_keeps_new_project_and_concept_relationships(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """New useful links are kept in the managed body without rewriting frontmatter."""
    first = observation(host[2])
    assert promote_observation(bound(host, first), first).status == "applied"
    (host[2].vault / "dev/projects").mkdir(parents=True)
    (host[2].vault / "dev/projects/Example.md").write_text(
        "# Example\nSynthetic project.\n"
    )
    second = replace(
        first, observation_id="related-2", related=(NoteRef("dev/projects/Example.md"),)
    )
    assert promote_observation(bound(host, second), second).status == "applied"
    packet = recall(
        host[2], RecallRequest("inspect", "retry", focus=(NoteRef(TARGET),))
    )
    assert any("[[dev/projects/Example]]" in item.text for item in packet.items)
    assert any(
        item.citation.ref.path == "dev/projects/Example.md" for item in packet.items
    )
