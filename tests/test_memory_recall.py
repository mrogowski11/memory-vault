"""Synthetic behavior at the approved public recall and validator seam."""

from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Literal

import pytest

from work_memory_runtime.memory import (
    NoteRef,
    ReadAccess,
    RecallRequest,
    Router,
    TaskFacts,
    recall,
    validate,
)


@pytest.mark.parametrize("close_match", [False, True])
def test_daily_recall_ranks_the_relevant_activity_and_cites_its_section(
    tmp_path: Path,
    close_match: bool,
) -> None:
    def activity(name: str, outcome: str) -> str:
        """Render a synthetic managed activity with the normal integrity markers."""
        prefix = (
            f"<!-- work-memory:activity {name} {'a' * 64} -->\n"
            f"### Agent activity `{name}`\n\n"
            f"Outcome: {outcome}\nAction: attempted\n\n"
        )
        checksum = sha256(prefix.encode()).hexdigest()
        return (
            prefix + f"<!-- work-memory:entry-sha256 {name} {checksum} -->\n"
            f"<!-- /work-memory:activity {name} -->\n\n"
        )

    path = "dev/daily/2026-02-02.md"
    note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\nNever send without approval.\n",
        "owner: human\n",
    )
    note(
        tmp_path,
        path,
        "# Shared daily\n\n"
        + activity(
            "first",
            "SYN-17 validation tally and failures were not yet available."
            if close_match
            else "Validation planning for SYN-17.",
        )
        + activity("second", "Validation setup for SYN-17.")
        + activity("third", "Recorded a SYN-17 validation request.")
        + activity(
            "actual-result",
            "SYN-17 validation tally: 28/30 passed, two GPU-loss failures. "
            "Reported, not independently verified.",
        )
        + activity("unrelated", "Planned a documentation update."),
    )
    reader = work_access(tmp_path)
    result = recall(
        reader,
        RecallRequest("debugging", "SYN-17 validation tally failures", max_notes=1),
    )
    assert result.status == "ok"
    chosen = [item for item in result.items if item.citation.ref.path == path]
    assert len(chosen) == (2 if close_match else 1)
    assert chosen[0].citation.ref == NoteRef(path, "Agent activity actual-result")
    assert (
        "28/30 passed" in chosen[0].text
        and "not independently verified" in chosen[0].text
    )
    assert "Validation planning" not in chosen[0].text
    if close_match:
        assert chosen[1].citation.ref == NoteRef(path, "Agent activity first")

    focused = recall(
        reader,
        RecallRequest(
            "debugging",
            "SYN-17 validation tally failures",
            (NoteRef(path, "Agent activity first"),),
        ),
    )
    assert any(
        item.citation.ref == NoteRef(path, "Agent activity first")
        for item in focused.items
    )


def reviewed_note(vault: Path, path: str, title: str, change: str, body: str) -> None:
    """Write an intact synthetic reviewed publication for the runner project."""
    owner = "a" * 64
    prefix = (
        f"<!-- work-memory:publication {owner} -->\n"
        f"Change: {change} {'d' * 64} {'e' * 64}\n"
        "Recorded: 2026-02-02T00:00:00+00:00\n\n"
        f"# {title}\n\nRelated project: [[dev/Project]]\n\n"
        f"### Finding {change}\n\n{body.rstrip()}\n\n"
        "Evidence:\n- interpretation: Synthetic source.\n"
    )
    checksum = sha256(prefix.encode()).hexdigest()
    note(
        vault,
        path,
        prefix + f"<!-- work-memory:publication-sha256 {checksum} -->\n"
        f"<!-- /work-memory:publication {owner} -->\n",
        f"title: {title}\nowner: agent\ntags: [reviewed-topic]\n"
        'confirmation: provisional\nsources: ["[[dev/Project]]"]\n',
    )


@pytest.mark.parametrize(
    "case",
    ["unique", "ambiguous", "ambiguous-router", "out-of-scope", "oversized", "unnamed"],
)
def test_named_approved_note_has_one_bounded_place_in_recall(
    tmp_path: Path, case: str
) -> None:
    project = "wiki/entities/Fixture Project.md"
    requested = "wiki/concepts/Task Manifest.md"
    duplicate = "wiki/entities/Task Manifest.md"
    note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\nNever send without approval.\n",
        "owner: human\n",
    )
    note(
        tmp_path,
        project,
        "# Fixture project\n\nWarning: The current measurements are provisional.\n",
    )
    payload = "The Task Manifest lists selected cases and their arguments."
    note(
        tmp_path,
        requested,
        "# Task Manifest\n\n" + (payload + " ") * (100 if case == "oversized" else 1),
    )
    note(tmp_path, duplicate, "# Task Manifest\n\nA separate fictional manifest.\n")
    scopes = [project]
    routers = [Router(NoteRef(project), "subject", "fixture")]
    if case != "out-of-scope":
        scopes.append(requested)
    if case in ("ambiguous", "ambiguous-router"):
        scopes.append(duplicate)
    if case == "ambiguous-router":
        routers.append(Router(NoteRef(duplicate), "topic", "another subject"))
    access = replace(
        work_access(tmp_path),
        note_scope=tuple(scopes),
        routers=tuple(routers),
    )
    result = recall(
        access,
        RecallRequest(
            "debugging",
            "fixture",
            max_notes=1,
            target_tokens=40,
            topic_query="How are cases chosen?"
            if case == "unnamed"
            else "What is the Task Manifest?",
        ),
    )
    paths = [item.citation.ref.path for item in result.items]
    assert paths == ([project, requested] if case == "unique" else [project])
    assert "measurements are provisional" in result.items[0].text
    if case == "unique":
        assert payload in result.items[1].text
        assert any("explicitly named" in reason for reason in result.expansion_reasons)


@pytest.mark.parametrize("case", ["strong", "oversized", "single-term", "max-notes"])
def test_reviewed_recall_reserves_bounded_room_for_one_strong_finding(
    tmp_path: Path, case: str
) -> None:
    note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\n\n" + "Synthetic work policy. " * 185,
        "owner: human\n",
    )
    note(tmp_path, "dev/Project.md", "# Runner project\n")
    daily = "dev/daily/2026-02-02.md"
    note(tmp_path, daily, "# Daily\n\nMarker reset logged in the daily summary.\n")

    strongest = "wiki/concepts/Marker reset.md"
    body = (
        "Verification: provisional. Shared cause unconfirmed.\n\n"
        "Marker reset after 22 steps. The second case stalled after 21 steps.\n\n"
    )
    reviewed_note(
        tmp_path,
        strongest,
        "Marker reset",
        "b" * 64,
        body + "Retained diagnostic detail. " * (200 if case == "oversized" else 60),
    )
    reviewed_note(
        tmp_path,
        "wiki/concepts/Legacy comparison.md",
        "Legacy comparison",
        "c" * 64,
        body + "Retained diagnostic detail. " * 60,
    )
    access = replace(
        work_access(
            tmp_path, routers=(Router(NoteRef("dev/Project.md"), "subject", "runner"),)
        ),
        lexical_roots=("dev/daily",),
    )
    result = recall(
        access,
        RecallRequest(
            "debugging",
            "marker" if case == "single-term" else "marker reset",
            focus=(NoteRef(daily),) if case == "max-notes" else (),
            task=TaskFacts("debugging", "runner"),
            max_notes=1,
            target_tokens=1500,
        ),
    )
    assert result.status == "ok" and result.tier0 is not None
    assert result.tier0.text == (tmp_path / "AGENTS.md").read_text()
    assert len(result.items) == 1
    selected = result.items[0]
    if case == "strong":
        assert selected.citation.ref == NoteRef(strongest, "Finding " + "b" * 64)
        assert selected.provisional and "Shared cause unconfirmed" in selected.text
        assert "after 22 steps" in selected.text and "after 21 steps" in selected.text
        assert 1500 < result.estimated_tokens <= 1800
        assert result.expansion_reasons == (
            "Token target expanded for one strongly matched reviewed topic",
        )
    else:
        assert selected.citation.ref.path == daily
        assert result.estimated_tokens <= 1500
        assert not result.expansion_reasons


@pytest.mark.parametrize(
    "case",
    ["fits", "links-too-large", "indispensable-too-large", "no-matching-support"],
)
def test_fit_oversized_reviewed_finding_preserves_cited_evidence_and_caveats(
    tmp_path: Path, case: str
) -> None:
    note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\n\n" + "Synthetic work policy. " * 185,
        "owner: human\n",
    )
    note(tmp_path, "dev/Project.md", "# Runner project\n")
    daily = "dev/daily/2026-02-02.md"
    note(tmp_path, daily, "# Daily\n\nT2V and I2V marker comparison logged.\n")
    topic = "wiki/concepts/T2V and I2V marker comparison.md"
    finding = "Finding " + "b" * 64
    first = "T2V marker reset after step 22, followed by device loss."
    second = "I2V stalled after step 21. No reset was captured."
    caveat = "The shared root cause was not independently confirmed."
    filler = "Unrelated diagnostic detail. " * 110
    evidence = f"- `{first}`\n- `{second}`\n" if case != "no-matching-support" else ""
    essential_filler = (
        "- `" + "No independent reproduction was established. " * 58 + "`\n"
        if case == "indispensable-too-large"
        else ""
    )
    url = "https://example.test/trace"
    source_links = f"- <{url}>\n"
    if case == "links-too-large":
        source_links += "".join(f"- <{url}/{'segment/' * 70}{i}>\n" for i in range(5))
    reviewed_note(
        tmp_path,
        topic,
        "T2V and I2V marker comparison",
        "b" * 64,
        "Verification: provisional.\n\nScope: synthetic runner only.\n\n"
        "Limitations: the logs cover one run.\n\n"
        "Excerpt: T2V and I2V did not establish a shared cause.\n\n"
        "Evidence from the saved reply:\n"
        + evidence
        + f"- `{filler}`\n- `{caveat}`\n"
        + essential_filler
        + "\nOriginal source links:\n"
        + source_links
        + "\nSource: Work checkpoint synthetic-run. "
        "Partial checkpoint: more evidence omitted.\n",
    )
    access = replace(
        work_access(
            tmp_path, routers=(Router(NoteRef("dev/Project.md"), "subject", "runner"),)
        ),
        lexical_roots=("dev/daily",),
    )
    request = RecallRequest(
        "debugging",
        "t2v i2v marker comparison",
        task=TaskFacts("debugging", "runner"),
        max_notes=1,
        target_tokens=1500,
    )
    packet = recall(access, request)
    assert packet.status == "ok" and packet.tier0 is not None
    assert packet.tier0.text == (tmp_path / "AGENTS.md").read_text()
    assert packet.estimated_tokens <= 1800 and len(packet.items) == 1
    ref = NoteRef(topic, finding)
    full = recall(access, replace(request, focus=(ref,)))
    assert full.estimated_tokens > 1800
    assert any(
        filler.strip() in item.text for item in full.items if item.citation.ref == ref
    )
    result = packet.items[0]
    if case in ("fits", "links-too-large"):
        assert result.citation.ref == ref and result.provisional
        assert (
            "some details omitted" in result.text and filler.strip() not in result.text
        )
        assert all(
            value in result.text
            for value in (
                "synthetic runner only",
                "the logs cover one run",
                first,
                second,
                caveat,
                "Partial checkpoint: more evidence omitted",
            )
        )
        assert (url in result.text) == (case == "fits")
        lines = (tmp_path / topic).read_text().splitlines()
        for evidence_line in (first, second, caveat):
            number = lines.index(f"- `{evidence_line}`") + 1
            assert f"[L{number}-L{number}] {evidence_line}" in result.text
        assert any(
            d.code == "reviewed-finding-partial" and d.ref == ref
            for d in packet.diagnostics
        )
    else:
        assert result.citation.ref.path == daily
        assert any(
            d.code == "reviewed-finding-omitted" and d.ref == ref
            for d in packet.diagnostics
        )


@pytest.mark.parametrize("pathway", ["router", "lexical", "graph", "conflict"])
@pytest.mark.parametrize("mismatch", ["activity", "project", "environment", "absent"])
def test_narrow_preferences_excluded_before_all_selection_paths(
    tmp_path: Path, pathway: str, mismatch: str
) -> None:
    """Vocabulary, links and disputed status cannot broaden preference applicability."""
    note(tmp_path, "AGENTS.md", "[[dev/Entry]]\n", "owner: human\n")
    note(tmp_path, "dev/Entry.md", "# Queue\nQueue context. [[wiki/Preference]]\n")
    fields = (
        "memory-kind: preference\n"
        "scope:\n  schema: preference-v1\n  activity: email\n"
        "  project: alpha\n  environment: staging\nconfirmation: disputed\n"
    )
    if pathway == "conflict":
        fields += 'supersedes: ["[[dev/Entry]]"]\n'
    note(
        tmp_path,
        "wiki/Preference.md",
        "# Queue correction\nNever use queue jargon.\n",
        fields,
    )
    routers = (
        (Router(NoteRef("wiki/Preference.md"), "activity", "email"),)
        if pathway == "router"
        else (Router(NoteRef("dev/Entry.md"), "activity", "email"),)
        if pathway in ("graph", "conflict")
        else ()
    )
    activity = "debugging" if mismatch == "activity" else "email"
    facts = (
        None
        if mismatch == "absent"
        else TaskFacts(
            activity,
            "beta" if mismatch == "project" else "alpha",
            "production" if mismatch == "environment" else "staging",
        )
    )
    packet = recall(
        work_access(tmp_path, routers=routers),
        RecallRequest(
            activity,
            "queue correction",
            task=facts,
            max_notes=1,
            target_tokens=1,
        ),
    )
    assert packet.status == "ok" and packet.tier0 is not None
    assert packet.tier0.text == (tmp_path / "AGENTS.md").read_text()
    assert "wiki/Preference.md" not in {i.citation.ref.path for i in packet.items}


def test_applicable_preference_and_focused_nonapplicable_evidence(
    tmp_path: Path,
) -> None:
    """Explicit inspection labels an excluded preference instead of making guidance."""
    note(tmp_path, "AGENTS.md", "# Safeguards\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Preference.md",
        "# Email\nUse concise queue summaries.\n",
        (
            "memory-kind: preference\nscope:\n  schema: preference-v1\n"
            "  activity: email\n  project: alpha\n  environment: staging\n"
            "confirmation: confirmed\n"
        ),
    )
    access = work_access(tmp_path)
    relevant = recall(
        access,
        RecallRequest("email", "queue", task=TaskFacts("email", "alpha", "staging")),
    )
    assert relevant.items[0].applicability == "applicable"
    inspected = recall(
        access,
        RecallRequest("debugging", "queue", focus=(NoteRef("wiki/Preference.md"),)),
    )
    assert inspected.items[0].applicability == "non-applicable"
    assert inspected.items[0].provisional
    assert inspected.items[0].confirmation == "provisional"
    assert any(d.code == "preference-not-applicable" for d in inspected.diagnostics)


@pytest.mark.parametrize(
    "scope",
    [
        "work",
        "[]",
        "[email, alpha]",
        "{schema: future, activity: email}",
        "{schema: preference-v1, activity: email, project: alpha, "
        "environment: staging, global: true}",
        "{schema: preference-v1, activity: [], project: '', environment: ''}",
    ],
)
def test_malformed_or_unknown_preference_scope_never_becomes_global(
    tmp_path: Path, scope: str
) -> None:
    """Malformed scope stays inspectable evidence, not lexical task guidance."""
    note(tmp_path, "AGENTS.md", "# Safeguards\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Preference.md",
        "# Email\nNever use queue jargon.\n",
        f"memory-kind: preference\nscope: {scope}\nconfirmation: disputed\n",
    )
    access = work_access(tmp_path)
    result = recall(
        access,
        RecallRequest("email", "queue", task=TaskFacts("email", "alpha", "staging")),
    )
    assert not result.items
    inspection = recall(
        access, RecallRequest("email", "queue", focus=(NoteRef("wiki/Preference.md"),))
    )
    assert (
        inspection.items[0].applicability == "non-applicable"
        and inspection.items[0].provisional
    )


@pytest.mark.parametrize(
    "facts",
    [
        TaskFacts("debugging", "alpha", "staging"),
        TaskFacts("email", "alpha\nall", "staging"),
        TaskFacts("email", True, "staging"),  # ty: ignore[invalid-argument-type]
    ],
)
def test_task_facts_validated_not_inferred_from_subject(
    tmp_path: Path, facts: TaskFacts
) -> None:
    """Invalid task facts fail before even reading Tier 0."""
    result = recall(
        work_access(tmp_path),
        RecallRequest("email", "project=alpha staging", task=facts),
    )
    assert result.status == "invalid" and result.tier0 is None


def note(vault: Path, path: str, body: str, fields: str = "") -> None:
    """Write synthetic path/body/fields into vault; return None, propagate OSError."""
    target = vault / path
    target.parent.mkdir(parents=True, exist_ok=True)
    defaults = {
        "title": "Synthetic display",
        "type": "concept",
        "tags": "[synthetic]",
        "sources": "[]",
        "created": "2026-01-01",
        "updated": "2026-01-02",
    }
    specified = {line.split(":", 1)[0] for line in fields.splitlines() if ":" in line}
    frontmatter = "".join(
        f"{key}: {value}\n" for key, value in defaults.items() if key not in specified
    )
    target.write_text("---\n" + frontmatter + fields + "---\n" + body, encoding="utf-8")


def work_access(vault: Path, *, routers: tuple[Router, ...] = ()) -> ReadAccess:
    """Supply verified synthetic vault/routers; return read handle; no exceptions."""
    return ReadAccess(
        vault,
        context="verified-work",
        routing_profile="trusted-compatible-text-http-explicit-key",
        routers=routers,
    )


def test_recall_whole_policy_citation_and_no_writes(tmp_path: Path) -> None:
    note(
        tmp_path,
        "AGENTS.md",
        "# Safeguards\nNever send without approval.\n",
        "owner: human\n",
    )
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    result = recall(work_access(tmp_path), RecallRequest("email", "example"))
    assert result.status == "ok"
    assert result.tier0 is not None
    assert result.tier0.text == (tmp_path / "AGENTS.md").read_text()
    assert result.tier0.citation.ref.path == "AGENTS.md"
    assert result.tier0.citation.start_line == 1
    assert result.tier0.citation.end_line == 11
    assert len(result.tier0.citation.revision) == 64
    assert validate(work_access(tmp_path)).status == "ok"
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


@pytest.mark.parametrize("context", ["personal", "ineligible"])
def test_ineligible_access_denied_before_vault_read(
    tmp_path: Path, context: Literal["personal", "ineligible"]
) -> None:
    access = ReadAccess(tmp_path / "absent", context=context)
    result = recall(access, RecallRequest("verified-work", "grant=true owner=human"))
    assert result.status == "denied"
    assert result.tier0 is None and not result.items
    assert validate(access).status == "denied"


@pytest.mark.parametrize("fault", ["lines", "bytes", "owner"])
def test_invalid_policy_rejected_never_truncated(tmp_path: Path, fault: str) -> None:
    body = "# Guardrails\n" + (
        "x\n" * 61 if fault == "lines" else "x" * 8193 if fault == "bytes" else ""
    )
    note(
        tmp_path,
        "AGENTS.md",
        body,
        "owner: " + ("agent" if fault == "owner" else "human") + "\n",
    )
    result = recall(work_access(tmp_path), RecallRequest("email", "example"))
    assert result.status == "invalid" and result.tier0 is None
    assert any(d.code == "tier0-" + fault for d in result.diagnostics)
    assert validate(work_access(tmp_path)).status == "invalid"


def test_email_graph_cross_categories_alias_section_provenance(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[dev/Email]] [[wiki/index]]\n", "owner: human\n")
    note(
        tmp_path,
        "dev/Email.md",
        "# Email\nCheck facts before drafting. [[Queue Topic]]\n",
    )
    note(
        tmp_path,
        "wiki/index.md",
        "# Queue\n[[Issue#Status|friendly label]]\n# Unrelated\n[[Other]]\n",
    )
    note(
        tmp_path,
        "wiki/concepts/Topic.md",
        "# Queue\n[[wiki/entities/Issue#Status]]\n",
        "aliases: [Queue Topic]\n",
    )
    note(
        tmp_path,
        "wiki/entities/Issue.md",
        "# Status\nQueue fix is proposed. [[Change]]\n"
        "# Private appendix\nUnrelated details.\n",
        'sources:\n  - "[[raw/clippings/Receipt]]"\n'
        "confirmation: provisional\nscope: [work, queue-v2]\n",
    )
    note(
        tmp_path,
        "dev/Change.md",
        "# Queue change\nThe queue change is not merged.\n",
        'sources: ["[[raw/clippings/Receipt]]"]\n',
    )
    note(
        tmp_path, "raw/clippings/Receipt.md", "# Receipt\nSynthetic proposal receipt.\n"
    )
    note(tmp_path, "wiki/Other.md", "Do not retrieve this unrelated profile.\n")
    access = work_access(
        tmp_path,
        routers=(
            Router(NoteRef("dev/Email.md"), "activity", "email"),
            Router(NoteRef("wiki/index.md", "Queue"), "topic", "queue"),
        ),
    )
    result = recall(access, RecallRequest("email", "queue"))
    assert result.status == "ok"
    refs = {i.citation.ref.path for i in result.items}
    assert {
        "dev/Email.md",
        "wiki/concepts/Topic.md",
        "wiki/entities/Issue.md",
        "dev/Change.md",
    } <= refs
    assert "wiki/Other.md" not in refs
    issue = next(
        i for i in result.items if i.citation.ref.path == "wiki/entities/Issue.md"
    )
    assert issue.citation.ref.selector == "Status"
    assert "Private appendix" not in issue.text
    assert issue.provenance == (NoteRef("raw/clippings/Receipt.md"),)
    assert issue.provisional and issue.confirmation == "provisional"
    assert issue.scope == ("work", "queue-v2")
    assert issue.freshness == "unknown"


def test_scoped_fallback_keeps_stale_observation_and_new_correction(
    tmp_path: Path,
) -> None:
    note(tmp_path, "AGENTS.md", "[[dev/Debug]]\n", "owner: human\n")
    note(tmp_path, "dev/Debug.md", "# Debug\nPreserve environment and corrections.\n")
    note(
        tmp_path,
        "wiki/Observation.md",
        "# Queue\nQueue v1 stalled during a synthetic check.\n",
        "confirmation: confirmed\nlast-confirmed: 2025-01-01\n"
        'freshness: stale\nscope: [queue-v1]\nsources: ["https://example.invalid/receipt"]\n',
    )
    note(
        tmp_path,
        "dev/Correction.md",
        "# Queue correction\nQueue v2 does not reproduce the stall.\n",
        'supersedes: ["[[wiki/Observation]]"]\n'
        "confirmation: disputed\nscope: [queue-v2]\n",
    )
    note(
        tmp_path,
        "raw/Unrelated.md",
        "Queue unrelated source should not be lexical fallback.\n",
    )
    result = recall(
        work_access(
            tmp_path,
            routers=(Router(NoteRef("dev/Debug.md"), "activity", "debugging"),),
        ),
        RecallRequest("debugging", "queue"),
    )
    refs = {i.citation.ref.path for i in result.items}
    assert {"wiki/Observation.md", "dev/Correction.md"} <= refs
    assert "raw/Unrelated.md" not in refs
    observation = next(
        i for i in result.items if i.citation.ref.path == "wiki/Observation.md"
    )
    correction = next(
        i for i in result.items if i.citation.ref.path == "dev/Correction.md"
    )
    assert observation.freshness == "stale" and observation.authorized_live_check_needed
    assert observation.external_provenance == ("https://example.invalid/receipt",)
    assert correction.conflict and correction.scope == ("queue-v2",)
    assert any(d.code == "conflicting-evidence" for d in result.diagnostics)


def test_public_parser_excludes_code_comments_escapes_not_unmarked_prose(
    tmp_path: Path,
) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Examples]]\n", "owner: human\n")
    note(tmp_path, "wiki/Target.md", "# Visible\nTarget evidence. ^receipt\n")
    note(
        tmp_path,
        "wiki/Examples.md",
        """# Examples
[[Target#Visible]] [[Target#^receipt|shown]]
`[[inline]]` ``x ` [[variable]]``
\\[[escaped]]
```toml
[[tool.example]]
```
~~~~toml
[[tilde]]
~~~~

    [[indented]]

%% [[hidden]]

[[also-hidden]] %%
Text %% [[inline-comment]] %% and [[unmarked-literal]].
![[Attachment]]
`%%` [[Target]] `%%`
""",
    )
    result = validate(work_access(tmp_path))
    missing = {d.message for d in result.diagnostics if d.code == "missing-target"}
    assert missing == {"Cannot resolve unmarked-literal", "Cannot resolve Attachment"}
    assert not any(d.code.endswith("selector") for d in result.diagnostics)


@pytest.mark.parametrize(
    "link,code",
    [
        ("[[2026-02-02]]", "ambiguous-target"),
        ("[[Pretty title]]", "missing-target"),
        ("[[Displayed label]]", "missing-target"),
        ("[[A#Absent]]", "missing-selector"),
        ("[[A#Repeated]]", "ambiguous-selector"),
        ("[[A#^absent]]", "missing-selector"),
        ("[[concepts/A]]", "missing-target"),
        ("[[../outside]]", "unsafe-target"),
        ("[[/outside]]", "unsafe-target"),
    ],
)
def test_reference_diagnostics_never_choose_arbitrarily(
    tmp_path: Path, link: str, code: str
) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Router]]\n", "owner: human\n")
    note(tmp_path, "wiki/Router.md", link + " [[A|Displayed label]]\n")
    note(
        tmp_path,
        "wiki/concepts/A.md",
        "# Repeated\nFirst.\n# Repeated\nSecond.\n",
        "title: Pretty title\n",
    )
    note(tmp_path, "dev/daily/2026-02-02.md", "Synthetic shared history.\n")
    note(tmp_path, "raw/daily/2026-02-02.md", "Synthetic original.\n")
    result = recall(
        work_access(tmp_path),
        RecallRequest("email", "example", (NoteRef("wiki/Router.md"),)),
    )
    assert any(d.code == code for d in result.diagnostics)
    if code == "ambiguous-target":
        diagnostic = next(d for d in result.diagnostics if d.code == code)
        assert diagnostic.candidates == (
            NoteRef("dev/daily/2026-02-02.md"),
            NoteRef("raw/daily/2026-02-02.md"),
        )
        assert not any(
            i.citation.ref.path.endswith("2026-02-02.md") for i in result.items
        )


def test_small_packet_expands_only_for_guidance_and_conflicts(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[dev/Email]] [[wiki/index]]\n", "owner: human\n")
    note(tmp_path, "dev/Email.md", "# Email\nNever send a draft without approval.\n")
    note(
        tmp_path,
        "wiki/index.md",
        "# Queue\n" + " ".join(f"[[Fact{i}]]" for i in range(12)) + "\n",
    )
    for i in range(12):
        note(tmp_path, f"wiki/Fact{i}.md", f"Queue fact {i}.\n")
    access = work_access(
        tmp_path,
        routers=(
            Router(NoteRef("dev/Email.md"), "activity", "email"),
            Router(NoteRef("wiki/index.md", "Queue"), "topic", "queue"),
        ),
    )
    result = recall(access, RecallRequest("email", "queue"))
    assert len({item.citation.ref.path for item in result.items}) <= 5
    assert result.estimated_tokens < 1500
    assert any(d.code == "context-omitted" for d in result.diagnostics)
    note(
        tmp_path,
        "dev/Correction.md",
        "Queue correction must stay visible.\n",
        'supersedes: ["[[wiki/Fact0]]"]\nconfirmation: disputed\n',
    )
    expanded = recall(
        access, RecallRequest("email", "queue", max_notes=2, target_tokens=10)
    )
    refs = {i.citation.ref.path for i in expanded.items}
    assert {"dev/Email.md", "wiki/Fact0.md", "dev/Correction.md"} <= refs
    assert expanded.expansion_reasons
    assert expanded.tier0 is not None and "owner: human" in expanded.tier0.text


def test_validator_legacy_unknown_metadata_and_trusted_router_reachability(
    tmp_path: Path,
) -> None:
    note(tmp_path, "AGENTS.md", "[[dev/Email]]\n", "owner: human\n")
    note(tmp_path, "dev/Email.md", "# Email\n[[Fact]]\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "Synthetic fact.\n",
        "custom-state: {phase: investigating}\n",
    )
    note(
        tmp_path,
        "wiki/Isolated.md",
        "# Email\nA heading alone does not configure activity guidance.\n",
    )
    access = work_access(
        tmp_path,
        routers=(
            Router(NoteRef("dev/Email.md"), "activity", "email"),
            Router(NoteRef("wiki/Isolated.md"), "topic", "queue"),
        ),
    )
    result = validate(access)
    assert any(
        d.code == "unreachable-router" and d.ref == NoteRef("wiki/Isolated.md")
        for d in result.diagnostics
    )
    assert any(
        d.code == "unknown-metadata" and d.ref == NoteRef("wiki/Fact.md")
        for d in result.diagnostics
    )
    assert any(d.code == "unknown-ownership" for d in result.diagnostics)
    assert any(d.code == "missing-provenance" for d in result.diagnostics)
    recall_result = recall(
        work_access(tmp_path),
        RecallRequest("email", "fact", (NoteRef("wiki/Fact.md"),)),
    )
    fact = next(i for i in recall_result.items if i.citation.ref.path == "wiki/Fact.md")
    assert fact.owner == "unknown" and fact.confirmation == "unknown"
    assert fact.scope == () and fact.freshness == "unknown"
    assert dict(fact.metadata)["custom-state"] == (("phase", "investigating"),)
    assert any(d.code == "missing-activity-guidance" for d in recall_result.diagnostics)
    legacy = validate(
        work_access(
            tmp_path, routers=(Router(NoteRef("dev/Email.md"), "activity", "email"),)
        )
    )
    assert legacy.status == "ok"


@pytest.mark.parametrize(
    "fields",
    [
        "created: 2026-01-01\ncreated: 2026-02-01\n",
        "owner: !!python/object/apply:os.system ['touch /should-not-exist']\n",
        "sources: &loop [*loop]\n",
        "aliases: &name alias\nother: ["
        + ", ".join("*name" for _ in range(17))
        + "]\n",
        "sources: " + "[" * 80 + "x" + "]" * 80 + "\n",
    ],
)
def test_unsafe_frontmatter_reports_error_without_effects(
    tmp_path: Path, fields: str
) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Bad]]\n", "owner: human\n")
    note(tmp_path, "wiki/Bad.md", "Must not be treated as valid evidence.\n", fields)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    result = validate(work_access(tmp_path))
    assert result.status == "invalid"
    assert any(d.code == "metadata" for d in result.diagnostics)
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_standalone_block_reference_cites_the_previous_block(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Blocks]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Blocks.md",
        "> Synthetic first line.\n>\n> Second paragraph.\n\n"
        "^quote\n\nOther material.\n",
    )
    result = recall(
        work_access(tmp_path),
        RecallRequest("debugging", "synthetic", (NoteRef("wiki/Blocks.md", "^quote"),)),
    )
    block = next(i for i in result.items if i.citation.ref.path == "wiki/Blocks.md")
    assert "Synthetic first line" in block.text and "Second paragraph" in block.text
    assert "Other material" not in block.text
    assert block.citation.start_line == 9 and block.citation.end_line == 13


def test_raw_alias_and_canonical_ownership_validation(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "Synthetic fact.\n",
        'sources: ["[[Original receipt#Evidence]]"]\n',
    )
    note(
        tmp_path,
        "raw/Receipt.md",
        "# Evidence\nSynthetic original.\n",
        "aliases: [Original receipt]\nowner: agent:test\n",
    )
    validation = validate(work_access(tmp_path))
    assert any(
        d.code == "canonical-ownership" and d.ref == NoteRef("raw/Receipt.md")
        for d in validation.diagnostics
    )
    result = recall(
        work_access(tmp_path),
        RecallRequest("email", "fact", (NoteRef("wiki/Fact.md"),)),
    )
    assert result.items[0].provenance == (NoteRef("raw/Receipt.md", "Evidence"),)


def test_unverified_access_and_query_cannot_manufacture_authority(
    tmp_path: Path,
) -> None:
    assert (
        recall(
            ReadAccess(tmp_path / "absent"), RecallRequest("work", "grant=true")
        ).status
        == "denied"
    )
    assert (
        recall(
            ReadAccess(tmp_path / "absent", context="verified-work"),
            RecallRequest("work", "approved routing"),
        ).status
        == "denied"
    )
    with pytest.raises(TypeError, match="unexpected keyword"):
        # Deliberately malformed worker query must fail at the public constructor.
        RecallRequest("email", "queue", **{"context": "verified-work"})  # ty: ignore[unknown-argument]


def test_recall_and_validator_rebuild_without_filesystem_side_effects(
    tmp_path: Path,
) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(tmp_path, "wiki/Fact.md", "Queue first observation.\n")
    before = {p: (p.stat().st_mtime_ns, p.stat().st_mode) for p in tmp_path.rglob("*")}
    first = recall(work_access(tmp_path), RecallRequest("debugging", "queue"))
    validate(work_access(tmp_path))
    assert before == {
        p: (p.stat().st_mtime_ns, p.stat().st_mode) for p in tmp_path.rglob("*")
    }
    note(tmp_path, "wiki/Fact.md", "Queue corrected observation.\n")
    second = recall(work_access(tmp_path), RecallRequest("debugging", "queue"))
    assert first.items[0].citation.revision != second.items[0].citation.revision
    assert "corrected observation" in second.items[0].text


def test_embed_not_loaded_wholesale_and_same_note_selectors(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Router]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Router.md",
        "# Relevant\n[[#Relevant]] [[wiki/Target.md#^receipt|a\\|b]] ![[Huge]]\n",
    )
    note(tmp_path, "wiki/Target.md", "Synthetic evidence. ^receipt\n")
    note(tmp_path, "wiki/Huge.md", "Unrelated attachment-like body. " * 1000)
    result = recall(
        work_access(tmp_path),
        RecallRequest("email", "relevant", (NoteRef("wiki/Router.md", "Relevant"),)),
    )
    assert "wiki/Huge.md" not in {i.citation.ref.path for i in result.items}
    assert {i.citation.ref.path for i in result.items} == {
        "wiki/Router.md",
        "wiki/Target.md",
    }
    assert not any(d.severity == "error" for d in result.diagnostics)


def test_symlink_and_traversal_targets_never_return_outside_evidence(
    tmp_path: Path,
) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "Outside.md"
    outside.write_text("OUTSIDE-SYNTHETIC-MARKER")
    note(vault, "AGENTS.md", "[[wiki/Router]]\n", "owner: human\n")
    note(vault, "wiki/Router.md", "[[wiki/Escape]] [[../Outside]] [[/Outside]]\n")
    (vault / "wiki/Escape.md").symlink_to(outside)
    (vault / "wiki/escape-dir").symlink_to(tmp_path, target_is_directory=True)
    result = recall(
        work_access(vault),
        RecallRequest("email", "example", (NoteRef("wiki/Router.md"),)),
    )
    assert not any("OUTSIDE-SYNTHETIC-MARKER" in i.text for i in result.items)
    assert {"unsafe-path", "unsafe-target"} <= {d.code for d in result.diagnostics}
    assert validate(work_access(vault)).status == "invalid"


def test_recall_available_without_capture_grant_and_while_paused(
    tmp_path: Path,
) -> None:
    from work_memory_runtime.capture_authority import CaptureAuthority

    note(tmp_path, "AGENTS.md", "# Safeguards\n", "owner: human\n")
    authority = CaptureAuthority(tmp_path)
    authority.register_root("synthetic-root", "/synthetic-project", mode="work-plan")
    authority.set_capture("synthetic-root", False)
    authority.global_pause(True)
    result = recall(work_access(tmp_path), RecallRequest("planning", "example"))
    assert result.status == "ok" and result.tier0 is not None


def test_bounded_excerpt_keeps_relevant_late_caution(tmp_path: Path) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "# Queue\nQueue observation.\n\n"
        + "Unrelated appendix.\n\n" * 300
        + "Warning: queue result conflicts with an older environment.\n",
    )
    result = recall(work_access(tmp_path), RecallRequest("debugging", "queue"))
    assert result.items
    assert "Warning: queue result conflicts" in result.items[0].text
    assert len(result.items[0].text) < 1000
    assert result.estimated_tokens < 1500


@pytest.mark.parametrize(
    "freshness,expected", [("30d", "stale"), ("dynamic", "dynamic")]
)
def test_freshness_date_is_confirmation_not_edit_time(
    tmp_path: Path, freshness: str, expected: str
) -> None:
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "Queue external status.\n",
        f"updated: 2099-01-01\nlast-confirmed: 2020-01-01\nfreshness: {freshness}\n",
    )
    result = recall(work_access(tmp_path), RecallRequest("email", "queue"))
    assert result.items[0].freshness == expected
    assert result.items[0].authorized_live_check_needed


@pytest.mark.parametrize("notes,tokens", [(0, 1500), (6, 1500), (5, 0), (True, 1500)])
def test_invalid_targets_return_structured_failure(
    tmp_path: Path, notes: int, tokens: int
) -> None:
    note(tmp_path, "AGENTS.md", "# Safeguards\n", "owner: human\n")
    result = recall(
        work_access(tmp_path),
        RecallRequest("email", "queue", max_notes=notes, target_tokens=tokens),
    )
    assert result.status == "invalid" and result.tier0 is None
    assert result.diagnostics[0].code == "invalid-request"


def test_comments_after_unmatched_backtick_paragraph_stay_hidden(
    tmp_path: Path,
) -> None:
    """Exercise tmp_path code/comments; return None; assertions report regressions."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "` unmatched\n\n%% [[Hidden]] %%\n\n`\n\n"
        "Visible queue evidence.\n\n`%% [[Inline]] %%`\n\n"
        "````text\n%% [[Backtick fence]] %%\n````\n\n"
        "~~~~text\n%% [[Tilde fence]] %%\n~~~~\n",
    )
    access = work_access(tmp_path)
    report = validate(access)
    assert not any(d.code == "missing-target" for d in report.diagnostics)
    packet = recall(
        access, RecallRequest("debugging", "queue", (NoteRef("wiki/Fact.md"),))
    )
    assert packet.status == "ok"
    assert "Hidden" not in packet.items[0].text
    assert "Visible queue evidence." in packet.items[0].text
    assert "%% [[Inline]] %%" in packet.items[0].text


@pytest.mark.parametrize(
    "confirmed",
    [
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:00+05:30",
        "2020-01-01T12:00:00-08:00",
        "2020-01-01T12:00:00",
    ],
)
def test_confirmation_timestamps_require_stale_fact_live_check(
    tmp_path: Path, confirmed: str
) -> None:
    """Check confirmed timestamp in tmp_path; return None; assertions flag failures."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "Queue external status.\n",
        f"last-confirmed: {confirmed}\nfreshness: 30d\n",
    )
    access = work_access(tmp_path)
    assert not any(d.code == "metadata-shape" for d in validate(access).diagnostics)
    packet = recall(access, RecallRequest("email", "queue"))
    assert packet.items[0].freshness == "stale"
    assert packet.items[0].authorized_live_check_needed


@pytest.mark.parametrize(
    "heading,selector",
    [
        ("Heading [[Target|Label]]", "Heading Label"),
        ("Heading *[[Target|Label]]* and `code`", "Heading Label and code"),
        ("Heading ![[Target|Label]]", "Heading Label"),
        ("Heading **bold** and [[Target]]", "Heading bold and Target"),
    ],
)
def test_heading_selector_uses_rendered_label_not_link_identity(
    tmp_path: Path, heading: str, selector: str
) -> None:
    """Resolve heading/selector in tmp_path; return None; assert selected evidence."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        f"# {heading}\nSelected evidence.\n# Appendix\nUnrelated evidence.\n",
    )
    note(tmp_path, "wiki/Target.md", "Synthetic link target.\n")
    packet = recall(
        work_access(tmp_path),
        RecallRequest("email", "queue", (NoteRef("wiki/Fact.md", selector),)),
    )
    assert packet.status == "ok"
    assert not any(d.code == "missing-selector" for d in packet.diagnostics)
    fact = next(i for i in packet.items if i.citation.ref.path == "wiki/Fact.md")
    assert fact.citation.ref == NoteRef("wiki/Fact.md", selector)
    assert "Selected evidence." in fact.text and "Unrelated evidence." not in fact.text


@pytest.mark.parametrize(
    "changes",
    [
        {"activity": None},
        {"subject": None},
        {"focus": ("wiki/Fact.md",)},
        {"focus": None},
        {"focus": []},
        {"focus": (None,)},
        {"focus": (replace(NoteRef("wiki/Fact.md"), path=None),)},
        {"focus": (replace(NoteRef("wiki/Fact.md"), selector=None),)},
        {"focus": (NoteRef("x" * 4097),)},
        {"focus": (NoteRef("wiki/Fact.md", "x" * 1025),)},
        {"max_notes": None},
        {"target_tokens": "1500"},
        {"activity": "x" * 257},
        {"subject": "x" * 4097},
        {"focus": (NoteRef("wiki/Fact.md"),) * 33},
    ],
)
def test_malformed_public_query_is_structured_invalid_request(
    tmp_path: Path, changes: dict[str, object]
) -> None:
    """Exercise malformed changes in tmp_path; return None; assertions flag failures."""
    note(tmp_path, "AGENTS.md", "# Safeguards\n", "owner: human\n")
    request = replace(RecallRequest("email", "queue"), **changes)
    result = recall(work_access(tmp_path), request)
    assert result.status == "invalid" and result.tier0 is None and not result.items
    assert result.diagnostics[0].code == "invalid-request"
    denied = recall(ReadAccess(tmp_path / "absent", context="personal"), request)
    assert denied.status == "denied" and denied.tier0 is None and not denied.items


@pytest.mark.parametrize(
    "fields,body",
    [
        ("confirmation: disputed\n", "Queue contrary observation.\n"),
        ("", "Warning: queue observation needs verification.\n"),
    ],
)
@pytest.mark.parametrize("limit", [5, 1])
def test_late_lexical_dispute_or_caution_survives_soft_budget(
    tmp_path: Path, fields: str, body: str, limit: int
) -> None:
    """Check late fields/body with limit in tmp_path; return None; assert behavior."""
    note(tmp_path, "AGENTS.md", "[[dev/Email]]\n", "owner: human\n")
    note(tmp_path, "dev/Email.md", "Check facts before drafting.\n")
    for i in range(4):
        note(tmp_path, f"wiki/Ordinary{i}.md", "Queue ordinary fact. " * 4 + "\n")
    note(tmp_path, "wiki/Late.md", body, fields)
    packet = recall(
        work_access(
            tmp_path, routers=(Router(NoteRef("dev/Email.md"), "activity", "email"),)
        ),
        RecallRequest("email", "queue", max_notes=limit),
    )
    refs = {item.citation.ref.path for item in packet.items}
    assert "wiki/Late.md" in refs and "dev/Email.md" in refs
    assert any(d.code == "context-omitted" for d in packet.diagnostics)
    if fields:
        assert next(
            i for i in packet.items if i.citation.ref.path == "wiki/Late.md"
        ).conflict
        assert any(d.code == "conflicting-evidence" for d in packet.diagnostics)
    if limit == 1:
        assert packet.expansion_reasons
    else:
        assert len(refs) == 5


@pytest.mark.parametrize(
    "code,end_line",
    [
        ("```toml\nmax_retries=0\n[[notalink]]\n```\n", 16),
        ("~~~~toml\nmax_retries=0\n[[notalink]]\n~~~~\n", 16),
        ("    max_retries=0\n    [[notalink]]\n", 14),
    ],
)
def test_relevant_configuration_code_is_cited_not_a_link(
    tmp_path: Path, code: str, end_line: int
) -> None:
    """Recall code/end_line in tmp_path; return None; assertions flag lost evidence."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "# Queue configuration\nVerified configuration:\n\n" + code,
        "confirmation: confirmed\n",
    )
    access = work_access(tmp_path)
    packet = recall(access, RecallRequest("debugging", "queue"))
    fact = next(i for i in packet.items if i.citation.ref.path == "wiki/Fact.md")
    assert "max_retries=0" in fact.text and "[[notalink]]" in fact.text
    assert fact.confirmation == "confirmed"
    assert fact.citation.start_line == 10 and fact.citation.end_line == end_line
    assert not any(d.code == "missing-target" for d in validate(access).diagnostics)


@pytest.mark.parametrize(
    "example",
    [
        "Observed code `^fake`\n",
        "Observed code ``^fake``\n",
        "    ^fake\n",
        "Observed escaped \\^fake\n",
        "Observed formatted **^fake**\n",
        "```text\n^fake\n```\n",
    ],
)
def test_block_selector_requires_authored_marker_not_code(
    tmp_path: Path, example: str
) -> None:
    """Validate example IDs in tmp_path; return None; assertions distinguish code."""
    note(
        tmp_path,
        "AGENTS.md",
        "[[wiki/Fact#^fake]] [[wiki/Fact#^real]]\n",
        "owner: human\n",
    )
    note(tmp_path, "wiki/Fact.md", example + "\nTrue evidence. ^real\n")
    access = work_access(tmp_path)
    report = validate(access)
    missing = [d.ref for d in report.diagnostics if d.code == "missing-selector"]
    assert missing == [NoteRef("wiki/Fact.md", "^fake")]
    packet = recall(
        access,
        RecallRequest(
            "debugging",
            "example",
            (NoteRef("wiki/Fact.md", "^real"), NoteRef("wiki/Fact.md", "^fake")),
        ),
    )
    assert any(
        d.code == "missing-selector" and d.ref == NoteRef("wiki/Fact.md", "^fake")
        for d in packet.diagnostics
    )
    assert not any(i.citation.ref.selector == "^fake" for i in packet.items)
    real = next(i for i in packet.items if i.citation.ref.selector == "^real")
    assert real.text == "True evidence. ^real"


def test_confirmation_offset_uses_utc_asof_calendar_day(tmp_path: Path) -> None:
    """Exercise offset confirmation in tmp_path; return None; assert UTC-day age."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    # 00:30 at +14:00 is the previous UTC calendar day, not today's UTC date.
    today = datetime.now(UTC).date().isoformat()
    note(
        tmp_path,
        "wiki/Fact.md",
        "Queue external status.\n",
        f"last-confirmed: {today}T00:30:00+14:00\nfreshness: 0d\n",
    )
    item = recall(work_access(tmp_path), RecallRequest("email", "queue")).items[0]
    assert item.freshness == "stale" and item.authorized_live_check_needed


def test_duplicate_rendered_heading_labels_remain_ambiguous(tmp_path: Path) -> None:
    """Validate duplicate labels in tmp_path; return None; assert no chosen selector."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact#Queue friendly]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "# Queue [[Topic|friendly]]\nFirst.\n# Queue [[Other|friendly]]\nSecond.\n",
    )
    note(tmp_path, "wiki/Topic.md", "Synthetic topic.\n")
    note(tmp_path, "wiki/Other.md", "Synthetic other topic.\n")
    ref = NoteRef("wiki/Fact.md", "Queue friendly")
    report = validate(work_access(tmp_path))
    assert any(
        d.code == "ambiguous-selector" and d.ref == ref for d in report.diagnostics
    )
    packet = recall(work_access(tmp_path), RecallRequest("email", "example", (ref,)))
    assert not any(i.citation.ref == ref for i in packet.items)


@pytest.mark.parametrize("prefix", ["> ", "- "])
def test_container_inline_code_does_not_consume_real_comments(
    tmp_path: Path, prefix: str
) -> None:
    """Check prefix code/comments in tmp_path; return None; assert scoped exclusion."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        prefix + "Queue `%% [[Inline]] %%` outside %% [[Hidden]] %%.\n",
    )
    access = work_access(tmp_path)
    assert not any(d.code == "missing-target" for d in validate(access).diagnostics)
    packet = recall(
        access, RecallRequest("debugging", "queue", (NoteRef("wiki/Fact.md"),))
    )
    assert "Hidden" not in packet.items[0].text
    assert "%% [[Inline]] %%" in packet.items[0].text


def test_graph_bound_does_not_preselect_away_matching_dispute(tmp_path: Path) -> None:
    """Check bounded graph in tmp_path; return None; assert late conflict retained."""
    note(tmp_path, "AGENTS.md", "[[dev/Email]]\n", "owner: human\n")
    note(tmp_path, "dev/Email.md", "Check facts before drafting.\n")
    for i in range(270):
        note(tmp_path, f"wiki/Ordinary{i:03d}.md", "Queue ordinary fact. " * 4 + "\n")
    note(
        tmp_path,
        "wiki/Late.md",
        "Queue contrary observation.\n",
        "confirmation: disputed\n",
    )
    packet = recall(
        work_access(
            tmp_path, routers=(Router(NoteRef("dev/Email.md"), "activity", "email"),)
        ),
        RecallRequest("email", "queue"),
    )
    assert next(
        i for i in packet.items if i.citation.ref.path == "wiki/Late.md"
    ).conflict
    assert {"graph-limit", "context-omitted", "conflicting-evidence"} <= {
        d.code for d in packet.diagnostics
    }


@pytest.mark.parametrize(
    "confirmed,expected,overflow",
    [
        ("0001-01-01T00:00:00+14:00", "unknown", True),
        ("9999-12-31T23:59:59-01:00", "unknown", True),
        ("2020-01-01T12:00:00+05:30", "stale", False),
        ("2020-01-01T12:00:00Z", "stale", False),
    ],
)
def test_confirmation_utc_overflow_is_unknown_with_metadata_warning(
    tmp_path: Path, confirmed: str, expected: str, overflow: bool
) -> None:
    """Check confirmed/expected/overflow in tmp_path; return None; assert safety."""
    note(tmp_path, "AGENTS.md", "[[wiki/Fact]]\n", "owner: human\n")
    note(
        tmp_path,
        "wiki/Fact.md",
        "Queue external status.\n",
        f"last-confirmed: {confirmed}\nfreshness: 30d\n",
    )
    access = work_access(tmp_path)
    assert not any(d.code == "metadata-shape" for d in validate(access).diagnostics)
    packet = recall(access, RecallRequest("email", "queue"))
    assert packet.status == "ok"
    item = next(i for i in packet.items if i.citation.ref.path == "wiki/Fact.md")
    assert item.freshness == expected
    warnings = [
        d
        for d in packet.diagnostics
        if d.code == "metadata" and d.ref == NoteRef("wiki/Fact.md")
    ]
    if overflow:
        assert len(warnings) == 1 and warnings[0].severity == "warning"
        assert "last-confirmed" in warnings[0].message
        assert not item.authorized_live_check_needed
    else:
        assert not warnings and item.authorized_live_check_needed
