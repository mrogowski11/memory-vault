"""Checked single-note publication through public host functions and recall."""

from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    ExecutionBinding,
    MemoryCaptureGrant,
    PreparedCapture,
    RootScope,
    SealedProposal,
    VerifiedOrigin,
)
from work_memory_runtime.memory import (
    Citation,
    Evidence,
    NoteRef,
    NoteUpdate,
    Publication,
    PublicationBinding,
    ReadAccess,
    RecallRequest,
    bind_publication,
    publication_payload,
    publish,
    recall,
    validate,
)

TARGET = "wiki/concepts/Result.md"
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)
UPDATE = NoteUpdate(
    "---\ntitle: Result\ntype: concept\ntags: [test]\n"
    'sources: ["[[wiki/concepts/Source]]"]\ncreated: 2026-11-05\n'
    "updated: 2026-11-05\n---\n# Result\nSynthetic supported result.\n"
    "[[wiki/concepts/Source]]\n"
)
CHANGE = Publication(
    "change-1",
    '{"result": "synthetic"}',
    (Evidence("Synthetic verification supports the result."),),
)


@pytest.mark.parametrize("veto", ["unregistered", "off", "no-grant"])
def test_denied_admission_does_not_read_or_traverse_evidence(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
    veto: str,
) -> None:
    """Current source/grant validation precedes any evidence index access."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    if veto == "unregistered":
        source = ExecutionBinding("not-registered")
    elif veto == "off":
        authority.set_capture(scope, False)
    else:
        authority.reload_policy()
    publication = replace(
        CHANGE,
        evidence=(
            Evidence(
                "Synthetic verification supports the result.",
                Citation(NoteRef("wiki/concepts/Source.md"), 8, 8, "a" * 64),
                "source",
            ),
        ),
    )

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Denied source accessed vault evidence")

    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(Path, "rglob", forbidden)
    monkeypatch.setattr(Path, "iterdir", forbidden)
    with pytest.raises(CaptureDenied):
        bind_publication(
            authority,
            source,
            access,
            publication,
            destination=NoteRef(TARGET),
            recorded_at=NOW,
            execution_id="tool-1",
        )


@pytest.mark.parametrize("sources", ["arbitrary", "[[Source]]", "[[concepts/Source]]"])
def test_generated_sources_require_qualified_vault_wikilinks(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    sources: str,
) -> None:
    """A valid body link does not excuse an unsafe frontmatter source reference."""
    update = NoteUpdate(UPDATE.content.replace("[[wiki/concepts/Source]]", sources, 1))
    assert publish(bound(host), CHANGE, update).status == "failed"
    assert not (host[2].vault / TARGET).exists()


def test_designated_root_policy_source_is_an_exact_vault_root_reference(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Root AGENTS has no folder qualifier; arbitrary bare names remain invalid."""
    update = NoteUpdate(
        UPDATE.content.replace("[[wiki/concepts/Source]]", "[[AGENTS]]", 1)
    )
    assert publish(bound(host), CHANGE, update).status == "applied"


@pytest.mark.parametrize(
    "extra", ["", "incident-date: 2026-11-05\n", "severity: low\n"]
)
def test_generated_debrief_requires_incident_date_and_severity(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    extra: str,
) -> None:
    """Both debrief-specific convention fields are mandatory."""
    update = NoteUpdate(
        UPDATE.content.replace("type: concept\n", "type: debrief\n" + extra)
    )
    assert publish(bound(host), CHANGE, update).status == "failed"
    assert not (host[2].vault / TARGET).exists()


def test_nested_quoted_metadata_credentials_never_persist_or_echo(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    update = NoteUpdate(
        UPDATE.content.replace(
            "tags: [test]\n",
            'tags: [test]\nextra: [{"password": "fakeSyntheticSecret"}]\n',
        )
    )
    result = publish(bound(host), CHANGE, update)
    assert result.status == "failed"
    assert "fakeSyntheticSecret" not in repr(result)
    assert not (host[2].vault / TARGET).exists()


def test_plural_safeguards_type_preserves_exact_existing_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    target = host[2].vault / TARGET
    protected = target.read_bytes().replace(b"type: concept", b"type: safeguards")
    target.write_bytes(protected)
    later = replace(
        CHANGE, change_id="change-2", canonical_payload='{"result": "later"}'
    )
    assert publish(bound(host, later), later, UPDATE).status == "failed"
    assert target.read_bytes() == protected


def test_materialized_evidence_wiki_syntax_is_literal_not_an_unresolved_link(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    change = replace(
        CHANGE, evidence=(Evidence("Observed [[wiki/concepts/Missing]]."),)
    )
    result = publish(bound(host, change), change, UPDATE)
    assert result.status == "applied"
    packet = validate(host[2])
    assert not any(d.severity == "error" for d in packet.diagnostics)


def test_new_supplied_alias_cannot_validate_links_against_discarded_header(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    target = host[2].vault / TARGET
    original = target.read_bytes()
    later = replace(
        CHANGE, change_id="change-2", canonical_payload='{"result": "later"}'
    )
    update = NoteUpdate(
        UPDATE.content.replace("tags: [test]", "tags: [test]\naliases: [NewAlias]")
        + "[[NewAlias]]\n"
    )
    assert publish(bound(host, later), later, update).status == "failed"
    assert target.read_bytes() == original


@pytest.fixture
def host(tmp_path: Path) -> tuple[CaptureAuthority, RootScope, ReadAccess]:
    """Return synthetic granted host with readable evidence and protected originals."""
    (tmp_path / "wiki/concepts").mkdir(parents=True)
    (tmp_path / "dev/projects").mkdir(parents=True)
    (tmp_path / "AGENTS.md").write_text("---\nowner: human\n---\n# Safeguards\n")
    (tmp_path / "wiki/concepts/Source.md").write_text(
        "---\ntitle: Source\ntype: concept\ntags: [test]\nsources: []\n---\n"
        "# Source\nSynthetic verification supports the result.\n"
    )
    authority = CaptureAuthority(
        tmp_path, publication_destinations=("dev/projects/Project.md",)
    )
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(
        MemoryCaptureGrant(scope, (TARGET, "dev/projects/Project.md"))
    )
    return (
        authority,
        scope,
        ReadAccess(
            tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
        ),
    )


def bound(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    publication: Publication = CHANGE,
    *,
    target: str = TARGET,
    actor: str = "actor",
) -> PublicationBinding:
    """Return verified synthetic publication binding; admission errors propagate."""
    authority, scope, access = host
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", actor),
    )
    return bind_publication(
        authority,
        source,
        access,
        publication,
        destination=NoteRef(target),
        recorded_at=NOW,
        execution_id="tool-1",
    )


def test_unsafe_generated_dates_fail_without_writes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """The generated note must meet existing public validation metadata rules."""
    update = NoteUpdate(
        UPDATE.content.replace("created: 2026-11-05", "created: nonsense")
    )
    result = publish(bound(host), CHANGE, update)
    assert result.status == "failed"
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("target", [TARGET, "dev/projects/Project.md"])
def test_managed_update_preserves_collaborative_header_and_all_outside_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    target: str,
) -> None:
    """A later owned update preserves CRLF human prose and tasks around the section."""
    assert publish(bound(host, target=target), CHANGE, UPDATE).status == "applied"
    note = host[2].vault / target
    saved = note.read_bytes()
    header, body = saved.split(b"---\n", 2)[1:]
    prefix = b"---\n" + header + b"---\nHuman introduction.\r\n- [ ] Human task\r\n"
    suffix = b"\r\nHuman postscript.\r\n"
    note.write_bytes(prefix + body + suffix)
    later = replace(
        CHANGE, change_id="change-2", canonical_payload='{"result": "later"}'
    )
    update = NoteUpdate(
        UPDATE.content.replace("Synthetic supported result.", "Later supported result.")
    )
    result = publish(bound(host, later, target=target), later, update)
    assert result.status == "applied"
    assert note.read_bytes().startswith(prefix) and note.read_bytes().endswith(suffix)
    packet = recall(
        host[2], RecallRequest("inspect", "later", focus=(NoteRef(target),))
    )
    assert any("Later supported result." in item.text for item in packet.items)
    assert result.files[0].old_revision != result.files[0].new_revision


@pytest.mark.parametrize("owner", ["human", "agent"])
def test_unmarked_existing_note_is_evidence_not_a_replacement_target(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    owner: str,
) -> None:
    """Even owner: agent does not authorize replacing existing unmarked guidance."""
    note = host[2].vault / TARGET
    original = UPDATE.content.replace(
        "type: concept", f"type: concept\nowner: {owner}"
    ).encode()
    note.write_bytes(original)
    result = publish(bound(host), CHANGE, UPDATE)
    assert result.status == "pending"
    assert result.diagnostics[0].code == "unmanaged-publication-target"
    assert note.read_bytes() == original


@pytest.mark.parametrize(
    "edit", ["body", "marker", "checksum", "duplicate", "copied-owner"]
)
def test_human_edits_or_markers_without_integrity_never_authorize_replacement(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    edit: str,
) -> None:
    """A marker, owner digest or edited owned section is not permission to overwrite."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    note = host[2].vault / TARGET
    saved = note.read_bytes()
    if edit == "body":
        changed = saved.replace(
            b"Synthetic supported result.", b"Human accepted correction."
        )
    elif edit == "marker":
        changed = saved.replace(
            b"<!-- /work-memory:publication", b"<!-- /human:publication"
        )
    elif edit == "checksum":
        changed = saved.replace(b"publication-sha256", b"publication-checksum")
    elif edit == "duplicate":
        changed = saved + saved
    else:
        marker = next(
            line for line in saved.splitlines() if b"work-memory:publication " in line
        )
        changed = UPDATE.content.encode() + marker + b"\nHuman contribution.\n"
    note.write_bytes(changed)
    later = replace(CHANGE, change_id="change-2")
    result = publish(bound(host, later), later, UPDATE)
    assert result.status == "failed"
    assert note.read_bytes() == changed


@pytest.mark.parametrize("changed", ["payload", "evidence", "render"])
def test_same_id_different_payload_evidence_or_render_never_certifies_an_old_change(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    changed: str,
) -> None:
    """Stable change IDs require exact logical proposal and generated update."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    publication = CHANGE
    update = UPDATE
    if changed == "payload":
        publication = replace(CHANGE, canonical_payload='{"result": "other"}')
    elif changed == "evidence":
        publication = replace(CHANGE, evidence=(Evidence("Another observation."),))
    else:
        update = NoteUpdate(
            UPDATE.content.replace("supported result", "different result")
        )
    saved = (host[2].vault / TARGET).read_bytes()
    result = publish(bound(host, publication), publication, update)
    assert result.status == "failed"
    assert (host[2].vault / TARGET).read_bytes() == saved


@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
def test_current_authority_vetoes_application_and_exact_noop_retries(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    retry: bool,
    control: str,
) -> None:
    """Already applied is historical; it cannot waive current retry authority."""
    binding = bound(host)
    if retry:
        assert publish(binding, CHANGE, UPDATE).status == "applied"
        binding = bound(host)
    note = host[2].vault / TARGET
    saved = note.read_bytes() if note.exists() else None
    authority, scope, _ = host
    if control == "off":
        authority.set_capture(scope, False)
    elif control == "pause":
        authority.global_pause(True)
    elif control == "grant":
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/projects/Project.md",))
        )
    elif control == "policy":
        authority.reload_policy()
    else:
        authority.invalidate_root(scope)
    result = publish(binding, CHANGE, UPDATE)
    assert result.status == "pending" and result.files == ()
    assert (note.read_bytes() if note.exists() else None) == saved


@pytest.mark.parametrize("fresh", [False, True])
def test_exact_retry_is_noop_without_creating_a_durable_job(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    fresh: bool,
) -> None:
    """Both same-binding and fresh-source retries check intact persisted content."""
    binding = bound(host)
    assert publish(binding, CHANGE, UPDATE).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    if fresh:
        binding = bound(host)
    result = publish(binding, CHANGE, UPDATE)
    assert result.status == "applied" and result.job_id is None
    assert (host[2].vault / TARGET).read_bytes() == saved


@pytest.mark.parametrize("target", [TARGET, "dev/projects/Project.md"])
def test_other_actor_cannot_take_over_an_intact_section(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    target: str,
) -> None:
    """Actor ownership remains tied to original project, not copied worker IDs."""
    assert publish(bound(host, target=target), CHANGE, UPDATE).status == "applied"
    saved = (host[2].vault / target).read_bytes()
    later = replace(CHANGE, change_id="change-2")
    assert (
        publish(bound(host, later, target=target, actor="other"), later, UPDATE).status
        == "pending"
    )
    assert (host[2].vault / target).read_bytes() == saved


def test_sealed_envelope_mismatch_and_unknown_seal_have_no_effects(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Neither changed evidence nor a constructed token can reuse a sealed proposal."""
    binding = bound(host)
    different = replace(CHANGE, evidence=(Evidence("A different observation."),))
    assert publish(binding, different, UPDATE).status == "failed"
    assert (
        publish(
            replace(binding, sealed=SealedProposal("invented")), CHANGE, UPDATE
        ).status
        == "pending"
    )
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("mutation", ["quote", "range", "revision", "selector"])
def test_exact_cited_evidence_is_required_at_admission(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    mutation: str,
) -> None:
    """A source citation must match actual durable quote, range, selector and bytes."""
    raw = (host[2].vault / "wiki/concepts/Source.md").read_bytes()
    citation = Citation(
        NoteRef("wiki/concepts/Source.md", "Source"), 8, 8, sha256(raw).hexdigest()
    )
    text = "Synthetic verification supports the result."
    if mutation == "quote":
        text = "An invented result."
    elif mutation == "range":
        citation = replace(citation, start_line=6, end_line=8)
    elif mutation == "revision":
        citation = replace(citation, revision="0" * 64)
    else:
        citation = replace(citation, ref=NoteRef("wiki/concepts/Source.md", "Missing"))
    publication = replace(CHANGE, evidence=(Evidence(text, citation, "source"),))
    with pytest.raises(ValueError, match="evidence|Evidence"):
        bound(host, publication)
    assert not (host[2].vault / TARGET).exists()


def test_evidence_revision_is_rechecked_before_application_and_persisted_exactly(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Recheck source support; persist the exact unchanged evidence."""
    note = host[2].vault / "wiki/concepts/Source.md"
    raw = note.read_bytes()
    citation = Citation(
        NoteRef("wiki/concepts/Source.md", "Source"), 8, 8, sha256(raw).hexdigest()
    )
    publication = replace(
        CHANGE,
        evidence=(
            Evidence("Synthetic verification supports the result.", citation, "source"),
        ),
    )
    binding = bound(host, publication)
    note.write_bytes(raw + b"Human later observation.\n")
    assert publish(binding, publication, UPDATE).status == "failed"
    assert not (host[2].vault / TARGET).exists()
    note.write_bytes(raw)
    result = publish(binding, publication, UPDATE)
    assert result.status == "applied"
    saved = (host[2].vault / TARGET).read_text()
    assert "lines 8-8" in saved and citation.revision in saved
    assert "Synthetic verification supports the result." in saved


@pytest.mark.parametrize(
    "kind",
    ["missing", "ambiguous", "selector", "unsafe", "metadata", "secret", "oversized"],
)
def test_invalid_generated_links_metadata_and_content_never_persist(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    kind: str,
) -> None:
    """The host generator still must meet bounded note/parser/resolver checks."""
    content = UPDATE.content
    if kind == "missing":
        content = content.replace("wiki/concepts/Source", "wiki/concepts/Missing")
    elif kind == "ambiguous":
        (host[2].vault / "dev/projects/Source.md").write_text("# Another source\n")
        content = content.replace("wiki/concepts/Source", "Source")
    elif kind == "selector":
        content = content.replace("wiki/concepts/Source", "wiki/concepts/Source#Absent")
    elif kind == "unsafe":
        content = content.replace("wiki/concepts/Source", "../outside")
    elif kind == "metadata":
        content = content.replace("type: concept", "type: !!python/object:fake {}")
    elif kind == "secret":
        content += "password=fakeSecretNeverPersist\n"
    else:
        content += "x" * 8192
    result = publish(bound(host), CHANGE, NoteUpdate(content))
    assert result.status == "failed"
    assert "fakeSecretNeverPersist" not in repr(result)
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize(
    "payload",
    [
        "{}",
        '{"b": 2, "a": 1}',
        '{"a": NaN}',
        '{"a": 1, "a": 1}',
        '{"x": "password=fakeSecretNeverPersist"}',
        "[" * 20 + "0" + "]" * 20,
    ],
)
def test_malformed_or_noncanonical_domain_json_is_rejected_without_echo(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    payload: str,
) -> None:
    """The common envelope is canonical and bounded, not a custom object decoder."""
    with pytest.raises(ValueError):
        bound(host, replace(CHANGE, canonical_payload=payload))
    result = publish(bound(host), replace(CHANGE, canonical_payload=payload), UPDATE)
    assert result.status == "failed" and "fakeSecretNeverPersist" not in repr(result)


@pytest.mark.parametrize(
    "target",
    [
        "raw/Original.md",
        "dev/adr/Decision.md",
        "dev/projects/Work-Memory.md",
        "dev/projects/work-memory/V1-Contract.md",
        "dev/projects/AGENTS.md",
        "dev/projects/CLAUDE.md",
        "dev/projects/Vault-Conventions.md",
        "../wiki/concepts/Escape.md",
    ],
)
def test_exact_collaborative_optin_cannot_authorize_protected_records(
    tmp_path: Path,
    target: str,
) -> None:
    """Configuration never converts raw, ADRs, policy or instructions into targets."""
    (tmp_path / "dev/projects/work-memory").mkdir(parents=True)
    (tmp_path / "dev/adr").mkdir()
    (tmp_path / "raw").mkdir()
    with pytest.raises(CaptureDenied):
        CaptureAuthority(tmp_path, publication_destinations=(target,))


def test_collaborative_scope_is_exact_default_deny_and_requires_exact_grant(
    tmp_path: Path,
) -> None:
    """An opted-in project target grants neither sibling nor folder-wide writes."""
    (tmp_path / "dev/projects").mkdir(parents=True)
    authority = CaptureAuthority(tmp_path)
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    with pytest.raises(CaptureDenied):
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/projects/Project.md",))
        )
    authority = CaptureAuthority(
        tmp_path, publication_destinations=("dev/projects/Project.md",)
    )
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    with pytest.raises(CaptureDenied):
        authority.register_grant(
            MemoryCaptureGrant(scope, ("dev/projects/Sibling.md",))
        )


@pytest.mark.parametrize("edit", ["newline", "symlink", "oversized"])
def test_concurrent_exact_byte_or_path_conflicts_do_not_overwrite(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    edit: str,
) -> None:
    """Newline-only changes, symlink substitutions and oversized reads stay pending."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    later = replace(CHANGE, change_id="change-2")
    binding = bound(host, later)
    note = host[2].vault / TARGET
    if edit == "newline":
        note.write_bytes(note.read_bytes().replace(b"\n", b"\r\n"))
    elif edit == "symlink":
        original = host[2].vault / "wiki/concepts/Original.md"
        note.rename(original)
        note.symlink_to(original)
    else:
        note.write_bytes(b"x" * 1048577)
    saved = note.read_bytes()
    result = publish(binding, later, UPDATE)
    assert result.status == "pending" and note.read_bytes() == saved


def test_oversized_collaborative_rewrite_is_refused_without_truncating_human_bytes(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """One-note replacement does not inherit daily's bounded append exemption."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    note = host[2].vault / TARGET
    saved = note.read_bytes() + b"\nHuman prose: " + b"x" * 8192
    note.write_bytes(saved)
    later = replace(CHANGE, change_id="change-2")
    result = publish(bound(host, later), later, UPDATE)
    assert result.status == "pending" and note.read_bytes() == saved


def test_publication_envelope_includes_evidence_in_sealed_historical_proposal(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Rendering never replaces the original completed canonical proposal evidence."""
    binding = bound(host)
    before = host[0].origin_receipt(binding.sealed)
    assert before.proposal.content == publication_payload(CHANGE)
    assert publish(binding, CHANGE, UPDATE).status == "applied"
    assert host[0].origin_receipt(binding.sealed) == before


@pytest.mark.parametrize("control", ["off", "pause", "grant", "policy", "invalid"])
def test_control_ack_after_preparation_vetoes_the_publication_commit(
    tmp_path: Path,
    control: str,
) -> None:
    """The same authority owns transform, controls and final checked rename."""

    class ControlledAuthority(CaptureAuthority):
        """Synthetic host accepts a control at the public commit boundary."""

        scope: RootScope

        def commit(self, prepared: PreparedCapture) -> Path:
            """Accept control then attempt prepared commit; CaptureDenied propagates."""
            if control == "off":
                self.set_capture(self.scope, False)
            elif control == "pause":
                self.global_pause(True)
            elif control == "grant":
                self.register_grant(
                    MemoryCaptureGrant(self.scope, ("wiki/concepts/Other.md",))
                )
            elif control == "policy":
                self.reload_policy()
            else:
                self.invalidate_root(self.scope)
            return super().commit(prepared)

    (tmp_path / "wiki/concepts").mkdir(parents=True)
    (tmp_path / "wiki/concepts/Source.md").write_text("# Source\nSynthetic source.\n")
    authority = ControlledAuthority(tmp_path)
    authority.scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(authority.scope, (TARGET,)))
    access = ReadAccess(
        tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    result = publish(bound((authority, authority.scope, access)), CHANGE, UPDATE)
    assert result.status == "pending" and not result.files
    assert not (tmp_path / TARGET).exists()


@pytest.mark.parametrize("context", ["personal", "ineligible"])
def test_unverified_work_access_cannot_apply_a_sealed_publication(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    context: Literal["personal", "ineligible"],
) -> None:
    """A seal never grants personal context access or waives trusted routing."""
    binding = bound(host)
    result = publish(
        replace(binding, access=replace(binding.access, context=context)),
        CHANGE,
        UPDATE,
    )
    assert result.status == "failed" and not (host[2].vault / TARGET).exists()


def test_ordinary_write_failure_propagates_without_applied_receipt(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An actual rename failure cannot yield an applied receipt or accepted job."""
    import os

    def fail_replace(source: str | Path, destination: str | Path) -> None:
        """Raise synthetic disk failure for source/destination; no return."""
        raise OSError("synthetic disk unavailable")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="disk unavailable"):
        publish(bound(host), CHANGE, UPDATE)
    assert not (host[2].vault / TARGET).exists()


@pytest.mark.parametrize("payload", [None, {}, (), [], "worker-string"])
def test_untrusted_shapes_are_structured_failures_not_host_bindings(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    payload: object,
) -> None:
    """Workers cannot supply serialized binding or update dictionaries."""
    binding = bound(host)
    assert publish(binding, payload, UPDATE).status == "failed"  # ty: ignore[invalid-argument-type] - hostile boundary
    assert publish(payload, CHANGE, UPDATE).status == "failed"  # ty: ignore[invalid-argument-type] - hostile boundary
    assert publish(binding, CHANGE, payload).status == "failed"  # ty: ignore[invalid-argument-type] - hostile boundary
    assert not (host[2].vault / TARGET).exists()


def test_unknown_actor_cannot_create_a_managed_publication(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Daily's actorless non-task compatibility does not grant section ownership."""
    result = publish(bound(host, actor=""), CHANGE, UPDATE)
    assert result.status == "failed" and not (host[2].vault / TARGET).exists()


def test_unverified_profile_is_rejected_before_admission(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """A claimed provider profile is not trusted work routing."""
    authority, scope, access = host
    with pytest.raises(ValueError, match="profile"):
        bound((authority, scope, replace(access, routing_profile="claimed-approved")))
    assert not (access.vault / TARGET).exists()


def test_new_source_from_a_different_original_project_cannot_take_over_section(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """Same trusted actor name is not shared ownership across projects."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    saved = (host[2].vault / TARGET).read_bytes()
    authority, _, access = host
    scope = authority.register_scope("/synthetic/other-project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, (TARGET,)))
    source = authority.bind_worker(
        "other-child",
        scope,
        "/synthetic/other-project",
        origin=VerifiedOrigin(
            "other-child", "other-parent", "/synthetic/other-project", "v2", "actor"
        ),
    )
    later = replace(CHANGE, change_id="change-2")
    binding = bind_publication(
        authority,
        source,
        access,
        later,
        destination=NoteRef(TARGET),
        recorded_at=NOW,
        execution_id="tool-2",
    )
    assert publish(binding, later, UPDATE).status == "pending"
    assert (access.vault / TARGET).read_bytes() == saved


def test_secret_json_fields_are_rejected_even_when_values_look_like_plain_text(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """JSON quoting must not hide credential-shaped fields from safe admission."""
    publication = replace(
        CHANGE, canonical_payload='{"password": "fakeSecretNeverPersist"}'
    )
    with pytest.raises(ValueError, match="Invalid|Unsafe"):
        bound(host, publication)
    result = publish(bound(host), publication, UPDATE)
    assert result.status == "failed" and "fakeSecretNeverPersist" not in repr(result)


@pytest.mark.parametrize(
    "metadata", ["type: adr", "type: policy", "type: concept\ntags: [policy]"]
)
def test_owned_section_cannot_turn_a_protected_record_into_an_ordinary_target(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
    metadata: str,
) -> None:
    """Policy/ADR records stay protected even with a formerly generated section."""
    assert publish(bound(host), CHANGE, UPDATE).status == "applied"
    note = host[2].vault / TARGET
    protected = note.read_bytes().replace(
        b"type: concept\ntags: [test]", metadata.encode()
    )
    note.write_bytes(protected)
    later = replace(CHANGE, change_id="change-2")
    result = publish(bound(host, later), later, UPDATE)
    assert result.status == "failed" and note.read_bytes() == protected


def test_quoted_credential_metadata_is_not_published_or_echoed(
    host: tuple[CaptureAuthority, RootScope, ReadAccess],
) -> None:
    """YAML quoting does not waive the generated note's secret-field protection."""
    update = NoteUpdate(
        UPDATE.content.replace(
            "type: concept", 'type: concept\n"password": fakeSecretNeverPersist'
        )
    )
    result = publish(bound(host), CHANGE, update)
    assert result.status == "failed" and "fakeSecretNeverPersist" not in repr(result)
    assert not (host[2].vault / TARGET).exists()


def test_binding_is_proposal_only_and_publication_is_recalled(tmp_path: Path) -> None:
    """A host seal writes nothing; checked publication returns a real note receipt."""
    (tmp_path / "wiki/concepts").mkdir(parents=True)
    (tmp_path / "AGENTS.md").write_text(
        "---\nowner: human\n---\n# Safeguards\nKeep synthetic sources intact.\n"
    )
    (tmp_path / "wiki/concepts/Source.md").write_text(
        "---\ntitle: Source\ntype: concept\ntags: [test]\nsources: []\n---\n"
        "# Source\nSynthetic verification supports the result.\n"
    )
    authority = CaptureAuthority(tmp_path)
    scope = authority.register_scope("/synthetic/project", mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("wiki/concepts/Result.md",)))
    source = authority.bind_worker(
        "child",
        scope,
        "/synthetic/project",
        origin=VerifiedOrigin("child", "parent", "/synthetic/project", "v1", "actor"),
    )
    access = ReadAccess(
        tmp_path, "verified-work", "trusted-compatible-text-http-explicit-key"
    )
    publication = Publication(
        "change-1",
        '{"result": "synthetic"}',
        (Evidence("Synthetic verification supports the result."),),
    )
    binding = bind_publication(
        authority,
        source,
        access,
        publication,
        destination=NoteRef("wiki/concepts/Result.md"),
        recorded_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        execution_id="tool-1",
    )
    note = tmp_path / "wiki/concepts/Result.md"
    assert not note.exists()
    update = NoteUpdate(
        "---\ntitle: Result\ntype: concept\ntags: [test]\n"
        'sources: ["[[wiki/concepts/Source]]"]\ncreated: 2026-11-05\n'
        "updated: 2026-11-05\n---\n# Result\nSynthetic supported result.\n"
        "[[wiki/concepts/Source]]\n"
    )
    result = publish(binding, publication, update)
    assert result.status == "applied" and result.job_id is None
    assert result.files[0].ref == NoteRef("wiki/concepts/Result.md")
    assert result.files[0].old_revision is None
    assert validate(access).status == "ok"
    packet = recall(
        access, RecallRequest("inspect", "synthetic", focus=(result.files[0].ref,))
    )
    assert packet.status == "ok"
    assert any("Synthetic supported result." in item.text for item in packet.items)
    saved = note.read_bytes()
    assert publish(binding, publication, update).status == "applied"
    assert note.read_bytes() == saved
