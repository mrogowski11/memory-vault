"""Markdown-derived recall. No writes, connectors or capture authority.

ReadAccess is host configuration under the accepted normal-host trust model.
Never deserialize it from a worker payload. Query fields supply relevance only.
Returned evidence grants no edit, send, tracker or policy-change permission.
"""

import json
import math
import os
import re
import stat
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from markdown_it import MarkdownIt
from markdown_it.rules_inline import backtick
from markdown_it.rules_inline.state_inline import StateInline
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
from yaml.tokens import AliasToken

from ..support import Deadline, JSONValue

type MetadataValue = str | int | float | bool | None | tuple[MetadataValue, ...]

_TOPIC_RECALL_TOKEN_ALLOWANCE = 300


@dataclass(frozen=True)
class NoteRef:
    """Canonical vault-root-relative path and optional exact heading/block selector."""

    path: str
    selector: str = ""


@dataclass(frozen=True)
class Citation:
    """Reference, inclusive one-based source lines, and SHA-256 file revision."""

    ref: NoteRef
    start_line: int
    end_line: int
    revision: str


@dataclass(frozen=True)
class Diagnostic:
    """Stable code/severity/message, referring note and qualified candidates."""

    code: str
    severity: Literal["error", "warning"]
    message: str
    ref: NoteRef | None = None
    candidates: tuple[NoteRef, ...] = ()


@dataclass(frozen=True)
class Router:
    """Trusted activity/subject/topic entry reference and exact relevance key."""

    ref: NoteRef
    role: Literal["activity", "subject", "topic"]
    key: str


@dataclass(frozen=True)
class ReadAccess:
    """Host-provided fixed vault and verified context, independent of capture state.

    The host must verify current work eligibility and the enforced provider
    profile before constructing/passing this handle. It is not a sandbox or an
    issuance proof. Workers receive recall, never the administrative constructor.
    Routers, lexical roots and exact note scopes are trusted host configuration,
    not query fields. A scope limits the recall view; it is not a write grant.
    """

    vault: Path
    context: Literal["verified-work", "personal", "ineligible"] = "ineligible"
    routing_profile: str = ""
    routers: tuple[Router, ...] = ()
    lexical_roots: tuple[str, ...] = ("wiki", "dev")
    note_scope: tuple[str, ...] | None = None
    shared_notes: tuple[str, ...] = ()
    allow_vault_search: bool = False
    article_directory: str | None = None


@dataclass(frozen=True)
class TaskFacts:
    """Explicit task activity/project/environment identities, never inferred from prose.

    Values are bounded single-line strings. Empty project/environment means unknown.
    These facts describe relevance only, not work eligibility or capture authority.
    """

    activity: str
    project: str = ""
    environment: str = ""


def _valid_task(task: object) -> bool:
    """Return whether task facts are bounded explicit identities; no I/O or raises."""
    return (
        isinstance(task, TaskFacts)
        and all(
            isinstance(value, str)
            and len(value) <= 256
            and not any(c in value for c in ("\n", "\r", "\x00"))
            and (not value or value.strip() == value)
            for value in (task.activity, task.project, task.environment)
        )
        and bool(task.activity)
    )


@dataclass(frozen=True)
class RecallRequest:
    """Activity/subject relevance, focus references and soft context targets.

    Activity/subject strings allow 256/4096 characters. topic_query optionally
    keeps up to 4096 characters of prompt terms when subject is routed separately.
    Focus must be a tuple of
    at most 32 NoteRefs with nonempty paths up to 4096 characters and selectors
    up to 1024 characters, without NUL. max_notes/target_tokens must be integers
    in 1..5/1..10000. Recall returns invalid-request for malformed field values.
    """

    activity: str
    subject: str
    focus: tuple[NoteRef, ...] = ()
    max_notes: int = 5
    target_tokens: int = 1500
    task: TaskFacts | None = None
    topic_query: str = ""


@dataclass(frozen=True)
class ContextItem:
    """Cited evidence and explicit applicability/claim states, never authority."""

    text: str
    citation: Citation
    scope: MetadataValue = ()
    provenance: tuple[NoteRef, ...] = ()
    confirmation: str = "unknown"
    freshness: str = "unknown"
    owner: str = "unknown"
    provisional: bool = False
    conflict: bool = False
    authorized_live_check_needed: bool = False
    metadata: tuple[tuple[str, MetadataValue], ...] = ()
    external_provenance: tuple[str, ...] = ()
    provenance_citations: tuple[Citation, ...] = ()
    last_confirmed: str | None = None
    applicability: Literal["applicable", "non-applicable", "unknown"] = "unknown"


@dataclass(frozen=True)
class RecallResult:
    """Whole Tier 0, focused items, diagnostics and honest soft-budget accounting."""

    status: Literal["ok", "invalid", "denied"]
    tier0: ContextItem | None = None
    items: tuple[ContextItem, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()
    estimated_tokens: int = 0
    expansion_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    """Rebuildable index diagnostics; no cache is persisted or permission inferred."""

    status: Literal["ok", "invalid", "denied"]
    diagnostics: tuple[Diagnostic, ...] = ()
    indexed_notes: int = 0


def _metadata(text: str) -> tuple[dict[str, MetadataValue], int]:
    """Parse text frontmatter; return fields/body offset; ValueError on unsafe YAML."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, 0
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        raise ValueError("Unclosed frontmatter")
    source = "".join(lines[1:end])
    if len(source.encode()) > 32768:
        raise ValueError("Frontmatter exceeds 32 KiB")
    try:
        if sum(isinstance(t, AliasToken) for t in yaml.scan(source)) > 16:
            raise ValueError("Too many YAML aliases")
        depth = 0
        events = 0
        for event in yaml.parse(source):
            events += 1
            if isinstance(
                event, (yaml.events.MappingStartEvent, yaml.events.SequenceStartEvent)
            ):
                depth += 1
            elif isinstance(
                event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)
            ):
                depth -= 1
            if depth > 16 or events > 4096:
                raise ValueError("YAML nesting/event limit exceeded")
        root = yaml.compose(source, Loader=yaml.SafeLoader)
        budget = [2048]
        if root is None:
            return {}, end + 1
        if not isinstance(root, MappingNode) or root.tag != "tag:yaml.org,2002:map":
            raise ValueError("Frontmatter must be a mapping")
        fields = _mapping(root, budget, 0)
    except yaml.YAMLError as exc:
        raise ValueError("Malformed YAML frontmatter") from exc
    return fields, end + 1


def _mapping(
    node: MappingNode, budget: list[int], depth: int
) -> dict[str, MetadataValue]:
    """Convert node under budget/depth; return fields; ValueError if invalid."""
    result: dict[str, MetadataValue] = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.tag != "tag:yaml.org,2002:str":
            raise ValueError(
                "Metadata keys must be strings; YAML merges are unsupported"
            )
        if key.value in result:
            raise ValueError("Duplicate metadata key: " + key.value)
        result[key.value] = _value(value, budget, depth + 1)
    return result


def _value(node: Node, budget: list[int], depth: int) -> MetadataValue:
    """Convert node under budget/depth; return frozen value; ValueError if unsafe."""
    budget[0] -= 1
    if budget[0] < 0 or depth > 16:
        raise ValueError("YAML expansion/depth limit exceeded")
    if isinstance(node, SequenceNode) and node.tag == "tag:yaml.org,2002:seq":
        return tuple(_value(v, budget, depth + 1) for v in node.value)
    if isinstance(node, MappingNode) and node.tag == "tag:yaml.org,2002:map":
        return tuple(tuple(pair) for pair in _mapping(node, budget, depth).items())
    if not isinstance(node, ScalarNode):
        raise ValueError("Unsupported YAML node")
    tag = node.tag.removeprefix("tag:yaml.org,2002:")
    if tag == "str":
        return node.value
    if tag == "null":
        return None
    if tag == "bool":
        return node.value.lower() in ("true", "yes", "on")
    if tag == "timestamp":
        try:
            return date.fromisoformat(node.value).isoformat()
        except ValueError:
            return datetime.fromisoformat(node.value.replace("Z", "+00:00")).isoformat()
    if tag in ("int", "float"):
        # SafeLoader's scalar-only numeric constructors cannot instantiate objects.
        loader = yaml.SafeLoader("")
        try:
            if tag == "int":
                return int(loader.construct_yaml_int(node))
            value = float(loader.construct_yaml_float(node))
            if not math.isfinite(value):
                raise ValueError("Nonfinite metadata number")
            return value
        finally:
            loader.dispose()
    raise ValueError("Unsupported YAML tag")


def _denial(access: ReadAccess) -> tuple[Diagnostic, ...]:
    """Check host access only; return denial diagnostics without I/O or exceptions."""
    if (
        access.context != "verified-work"
        or access.routing_profile != "trusted-compatible-text-http-explicit-key"
    ):
        return (
            Diagnostic(
                "access-denied", "error", "Verified work context/profile required"
            ),
        )
    return ()


@dataclass(frozen=True)
class _Link:
    """Parsed target, exact selector, source line and provenance/embed kind."""

    target: str
    selector: str
    line: int
    provenance: bool = False
    embed: bool = False


@dataclass(frozen=True)
class _Fragment:
    """Visible paragraph/heading with source range and parsed outgoing links."""

    text: str
    start: int
    end: int
    links: tuple[_Link, ...]
    level: int = 0
    block_start: int = 0
    block_end: int = 0
    heading: str = ""
    code: bool = False
    block_id: str = ""


@dataclass(frozen=True)
class _Document:
    """Derived immutable file facts; metadata claims confer no authority."""

    path: str
    text: str
    revision: str
    fields: dict[str, MetadataValue]
    fragments: tuple[_Fragment, ...]
    sources: tuple[_Link, ...]


def _strings(value: MetadataValue) -> tuple[str, ...]:
    """Return scalar/list strings from value; no inferred defaults or raises."""
    if isinstance(value, str):
        return (value,)
    if isinstance(value, tuple):
        return tuple(v for v in value if isinstance(v, str))
    return ()


def _wikilink(state: StateInline, silent: bool) -> bool:
    """Parse Obsidian link at state.pos; return match and advance; no exceptions."""
    pos = state.pos
    embed = state.src.startswith("![[", pos)
    opening = pos + int(embed)
    if not state.src.startswith("[[", opening):
        return False
    end = state.src.find("]]", opening + 2)
    if end < 0 or "\n" in state.src[opening:end]:
        return False
    raw = state.src[opening + 2 : end].replace("\\|", "|")
    if not silent:
        token = state.push("wikilink", "", 0)
        token.content = raw
        token.markup = "embed" if embed else "link"
        line = state.src.count("\n", 0, pos)
        token.map = [line, line + 1]
    state.pos = end + 2
    return True


def _code_span(state: StateInline, silent: bool) -> bool:
    """Parse state code with silent mode; return match with source span; no raises."""
    start = state.pos
    previous = len(state.tokens)
    matched = backtick(state, silent)
    if (
        not silent
        and len(state.tokens) > previous
        and state.tokens[-1].type == "code_inline"
    ):
        state.tokens[-1].meta["source_span"] = (start, state.pos)
    return matched


def _comments(body: str, md: MarkdownIt) -> str:
    """Mask body comments with md; return line-preserving text; no exceptions."""
    # Code spans come from CommonMark's paragraph-scoped inline parser, not a
    # body-wide delimiter search that could cross blank paragraphs.
    md.inline.ruler.at("backticks", _code_span)
    lines = body.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    protected: set[int] = set()
    for token in md.parse(body):
        if token.type in ("fence", "code_block") and token.map:
            protected.update(range(offsets[token.map[0]], offsets[token.map[1]]))
        elif token.type == "inline" and token.map:
            spans: list[tuple[int, int]] = []
            for child in token.children or ():
                span = child.meta.get("source_span")
                if (
                    child.type == "code_inline"
                    and isinstance(span, tuple)
                    and len(span) == 2
                    and all(type(v) is int for v in span)
                ):
                    spans.append((span[0], span[1]))
            local = 0
            for index, inline_line in enumerate(
                token.content.splitlines(keepends=True)
            ):
                source_line = token.map[0] + index
                prefix = lines[source_line].find(inline_line.rstrip("\r\n"))
                if prefix >= 0:
                    for start, end in spans:
                        left = max(start, local) - local
                        right = min(end, local + len(inline_line)) - local
                        if left < right:
                            base = offsets[source_line] + prefix
                            protected.update(range(base + left, base + right))
                local += len(inline_line)
    result = list(body)
    pos = 0
    while pos < len(body):
        if pos in protected:
            pos += 1
        elif body[pos] == "\\":
            pos += 2
        elif body.startswith("%%", pos):
            close = body.find("%%", pos + 2)
            end = close + 2 if close >= 0 else len(body)
            for i in range(pos, end):
                if body[i] not in "\r\n":
                    result[i] = " "
            pos = end
        else:
            pos += 1
    return "".join(result)


def _link(
    raw: str, line: int, *, provenance: bool = False, embed: bool = False
) -> _Link:
    """Split raw link identity/selector at line; return edge; no exceptions."""
    identity = raw.split("|", 1)[0]
    target, separator, selector = identity.partition("#")
    return _Link(
        target.strip(), selector.strip() if separator else "", line, provenance, embed
    )


def _document(path: str, raw: bytes) -> _Document:
    """Parse raw bytes at path; return document; ValueError/UnicodeError if invalid."""
    text = raw.decode("utf-8")
    fields, offset = _metadata(text)
    body = "".join(text.splitlines(keepends=True)[offset:])
    md = MarkdownIt("commonmark", {"html": False})
    md.inline.ruler.before("link", "wikilink", _wikilink)
    tokens = md.parse(_comments(body, md))
    body_lines = body.splitlines(keepends=True)
    fragments: list[_Fragment] = []
    containers: list[tuple[int, int]] = []
    for i, token in enumerate(tokens):
        if (
            token.type in ("blockquote_open", "bullet_list_open", "ordered_list_open")
            and token.map
        ):
            containers.append((offset + token.map[0] + 1, offset + token.map[1]))
        elif token.type in (
            "blockquote_close",
            "bullet_list_close",
            "ordered_list_close",
        ):
            containers.pop()
        if token.type in ("fence", "code_block") and token.map:
            start, end = token.map
            fragments.append(
                _Fragment(
                    "".join(body_lines[start:end]).rstrip("\r\n"),
                    offset + start + 1,
                    offset + end,
                    (),
                    block_start=offset + start + 1,
                    block_end=offset + end,
                    code=True,
                )
            )
            continue
        if token.type != "inline" or token.map is None:
            continue
        start, end = token.map
        links: list[_Link] = []
        visible: list[str] = []
        display: list[str] = []
        for child in token.children or ():
            if child.type == "wikilink":
                local = child.map[0] if child.map else 0
                links.append(
                    _link(
                        child.content,
                        offset + start + local + 1,
                        embed=child.markup == "embed",
                    )
                )
                visible.append("[[" + child.content + "]]")
                target, separator, label = child.content.partition("|")
                display.append(label if separator else target)
            elif child.type in ("text", "code_inline"):
                visible.append(child.content)
                display.append(child.content)
            elif child.type in ("softbreak", "hardbreak"):
                visible.append("\n")
                display.append("\n")
        level = (
            int(tokens[i - 1].tag[1:])
            if i and tokens[i - 1].type == "heading_open"
            else 0
        )
        block_id = ""
        children = token.children or ()
        if children and children[-1].type == "text":
            marker = re.search(r"(?:^|\s)(\^[A-Za-z0-9-]+)\s*$", children[-1].content)
            if marker and re.search(
                r"(?:^|\s)" + re.escape(marker[1]) + r"\s*$", token.content
            ):
                block_id = marker[1]
        fragments.append(
            _Fragment(
                "".join(visible),
                offset + start + 1,
                offset + end,
                tuple(links),
                level,
                containers[0][0] if containers else offset + start + 1,
                containers[0][1] if containers else offset + end,
                "".join(display) if level else "",
                block_id=block_id,
            )
        )
    sources: list[_Link] = []
    for key in ("sources", "evidence", "supersedes", "superseded-by"):
        for value in _strings(fields.get(key)):
            if value.startswith("[[") and value.endswith("]]"):
                line = next(
                    (
                        i + 1
                        for i, v in enumerate(text.splitlines()[:offset])
                        if value in v
                    ),
                    1,
                )
                sources.append(
                    _link(value[2:-2], line, provenance=key in ("sources", "evidence"))
                )
    return _Document(
        path, text, sha256(raw).hexdigest(), fields, tuple(fragments), tuple(sources)
    )


class _Index:
    """One ephemeral Markdown index/parser/resolver. Raw bodies load on demand only."""

    def __init__(
        self,
        access: ReadAccess,
        *,
        note_scope: tuple[str, ...] | None = None,
        shared_notes: tuple[str, ...] = (),
        deadline: Deadline | None = None,
        exact_paths: tuple[str, ...] | None = None,
        headers_only: bool = False,
    ) -> None:
        """Build from access; raise OSError/ValueError on host faults.

        exact_paths discovers only qualified references without indexing aliases.
        headers_only indexes names and frontmatter while deferring body parsing.
        """
        self.access = access
        self.deadline = deadline
        self.paths: set[str] = set()
        self.documents: dict[str, _Document] = {}
        self.headers: dict[str, _Document] = {}
        self.names: dict[str, set[str]] = {}
        self.diagnostics: list[Diagnostic] = []
        self.failed: set[str] = set()
        self.shared_notes = frozenset(shared_notes)
        for root in access.lexical_roots:
            if (
                not root
                or root.startswith("/")
                or "\\" in root
                or any(part in ("", ".", "..") for part in root.split("/"))
            ):
                raise ValueError("Host lexical roots must be canonical relative paths")
        if any(
            r.role not in ("activity", "subject", "topic") or not r.key
            for r in access.routers
        ):
            raise ValueError(
                "Host routers require an explicit known role and nonempty key"
            )
        if exact_paths is not None:
            self._discover_exact_paths(exact_paths)
            return
        if note_scope is None:
            if shared_notes:
                raise ValueError("Shared knowledge requires an exact project scope")
            self._discover_vault()
        else:
            self._discover_project_notes(note_scope)
        if len(self.paths) > 10000:
            raise ValueError("Host vault exceeds 10000 Markdown paths")
        for path in sorted(self.paths):
            if deadline is not None:
                deadline.remaining()
            self.names.setdefault(PurePosixPath(path).stem, set()).add(path)
            if not headers_only and not path.startswith("raw/"):
                doc = self.load(path)
                if doc:
                    for alias in _strings(doc.fields.get("aliases")):
                        self.names.setdefault(alias, set()).add(path)
            else:
                # Alias and title discovery needs frontmatter, not a Markdown body.
                try:
                    with (access.vault / path).open("rb") as stream:
                        first = stream.readline(32769)
                        header = first
                        if first.strip() == b"---":
                            while len(header) <= 32768:
                                line = stream.readline(32769 - len(header))
                                header += line
                                if not line or line.strip() == b"---":
                                    break
                            doc = _document(path, header)
                            self.headers[path] = doc
                            for alias in _strings(doc.fields.get("aliases")):
                                self.names.setdefault(alias, set()).add(path)
                except (UnicodeError, ValueError) as exc:
                    self.failed.add(path)
                    self.diagnostics.append(
                        Diagnostic("metadata", "error", str(exc), NoteRef(path))
                    )

    def _discover_exact_paths(self, paths: tuple[str, ...]) -> None:
        """Discover qualified regular notes with the same visible-zone rules."""
        from .common import _reference

        for path in set(paths):
            if self.deadline is not None:
                self.deadline.remaining()
            if not _reference(path) or any(
                part.startswith(".") for part in PurePosixPath(path).parts[:-1]
            ):
                continue
            target = self.access.vault / path
            if target.is_file() and target.resolve() == target:
                self.paths.add(path)

    def _discover_vault(self) -> None:
        """Discover legacy vault paths without following symlinks."""
        access = self.access
        for parent, dirs, files in os.walk(access.vault, followlinks=False):
            if self.deadline is not None:
                self.deadline.remaining()
            relative = Path(parent).relative_to(access.vault)
            if relative == Path("."):
                dirs[:] = [d for d in dirs if d in ("wiki", "dev", "raw")]
            else:
                dirs[:] = [d for d in dirs if not d.startswith(".")]
            for directory in tuple(dirs):
                if (Path(parent) / directory).is_symlink():
                    dirs.remove(directory)
                    ref = NoteRef((relative / directory).as_posix())
                    self.diagnostics.append(
                        Diagnostic(
                            "unsafe-path",
                            "error",
                            "Symlink directory is not indexed",
                            ref,
                        )
                    )
            for filename in sorted(files):
                if self.deadline is not None:
                    self.deadline.remaining()
                if not filename.endswith(".md"):
                    continue
                path = (relative / filename).as_posix()
                if (access.vault / path).is_symlink():
                    self.diagnostics.append(
                        Diagnostic(
                            "unsafe-path",
                            "error",
                            "Symlink note is not indexed",
                            NoteRef(path),
                        )
                    )
                    continue
                self.paths.add(path)

    def _discover_project_notes(self, scope: tuple[str, ...]) -> None:
        """Index exact approved notes plus intact reviewed topics for their project."""
        from .common import _reference, _text

        if (
            type(scope) is not tuple
            or not 1 <= len(scope) <= 16
            or not all(
                isinstance(p, str)
                and _text(p, 256)
                and p.isprintable()
                and _reference(p)
                for p in scope
            )
        ):
            raise ValueError("Bounded exact recall note scope required")
        if len(self.shared_notes) > 128 or not all(
            isinstance(p, str)
            and p.startswith("wiki/")
            and _text(p, 256)
            and p.isprintable()
            and _reference(p)
            for p in self.shared_notes
        ):
            raise ValueError("Bounded exact shared knowledge notes required")
        vault = self.access.vault
        for relative in sorted(set(scope) | self.shared_notes):
            target = vault / relative
            if target.is_symlink() or target.resolve() != target:
                self.diagnostics.append(
                    Diagnostic(
                        "unsafe-path",
                        "error",
                        "Noncanonical note path",
                        NoteRef(relative),
                    )
                )
            elif target.is_file():
                self.paths.add(relative)
        if self.access.article_directory is not None:
            relative = PurePosixPath(self.access.article_directory)
            directory = vault / relative
            if (
                relative.parts[:2] != ("wiki", "concepts")
                or len(relative.parts) != 3
                or directory.resolve() != directory
                or not directory.is_dir()
            ):
                raise ValueError("Canonical scoped article directory required")
            self._discover_exact_paths(
                tuple(p.relative_to(vault).as_posix() for p in directory.glob("*.md"))
            )

        projects = {
            router.ref.path.removesuffix(".md")
            for router in self.access.routers
            if router.role == "subject"
            and router.ref.path in self.paths
            and router.ref.path in scope
        }
        concepts = vault / "wiki/concepts"
        if not projects or concepts.resolve() != concepts or not concepts.is_dir():
            return
        links = tuple(f"Related project: [[{path}]]".encode() for path in projects)
        candidates = sorted(concepts.glob("*.md"))
        if len(candidates) > 10000:
            raise ValueError("Reviewed topic scan exceeds 10000 Markdown paths")
        for target in candidates:
            relative = target.relative_to(vault).as_posix()
            if relative in self.paths or target.is_symlink() or not target.is_file():
                continue
            try:
                fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                        continue
                    raw = stream.read(8193)
                if len(raw) > 8192 or not any(link in raw for link in links):
                    continue
                doc = _document(relative, raw)
            except (OSError, ValueError):
                continue
            if _reviewed_topic_span(doc, projects) is not None:
                self.paths.add(relative)
                self.documents[relative] = doc

    def load(self, path: str) -> _Document | None:
        """Load safe canonical path once; return document/None; OSError propagates."""
        if path in self.documents:
            return self.documents[path]
        if path in self.failed or path not in self.paths:
            return None
        target = self.access.vault / path
        if target.resolve(strict=True) != target or target.is_symlink():
            self.failed.add(path)
            self.diagnostics.append(
                Diagnostic(
                    "unsafe-path", "error", "Noncanonical note path", NoteRef(path)
                )
            )
            return None
        try:
            with target.open("rb") as stream:
                raw = stream.read(1048577)
            if len(raw) > 1048576:
                raise ValueError("Note exceeds 1 MiB")
            doc = _document(path, raw)
        except (UnicodeError, ValueError) as exc:
            self.failed.add(path)
            self.diagnostics.append(
                Diagnostic("metadata", "error", str(exc), NoteRef(path))
            )
            return None
        self.documents[path] = doc
        return doc

    def resolve(self, link: _Link, origin: str) -> NoteRef | None:
        """Resolve link from origin; return ref/None; OSError propagates on I/O."""
        name = link.target.removesuffix(".md")
        source = NoteRef(origin)
        parts = name.split("/")
        if (
            name.startswith("/")
            or "\\" in name
            or any(p in (".", "..") for p in parts)
            or "\x00" in name
        ):
            self.diagnostics.append(
                Diagnostic(
                    "unsafe-target",
                    "error",
                    "Absolute/traversal target rejected",
                    source,
                )
            )
            return None
        if not name:
            candidates = {origin}
        elif "/" in name:
            candidates = {name + ".md"} & self.paths
        else:
            candidates = self.names.get(name, set())
        if len(candidates) != 1:
            code = "ambiguous-target" if candidates else "missing-target"
            self.diagnostics.append(
                Diagnostic(
                    code,
                    "error",
                    "Cannot resolve " + link.target,
                    source,
                    tuple(NoteRef(p) for p in sorted(candidates)),
                )
            )
            return None
        path = next(iter(candidates))
        ref = NoteRef(path, link.selector)
        if link.selector:
            doc = self.load(path)
            if doc is None or self.range(doc, ref) is None:
                return None
        return ref

    def range(self, doc: _Document, ref: NoteRef) -> tuple[int, int] | None:
        """Resolve ref in doc; return inclusive range/None; no exceptions."""
        if not ref.selector:
            return (1, len(doc.text.splitlines()))
        if ref.selector.startswith("^"):
            matches = [f for f in doc.fragments if f.block_id == ref.selector]
        else:
            matches = [
                f for f in doc.fragments if f.level and f.heading == ref.selector
            ]
        if len(matches) != 1:
            code = "ambiguous-selector" if matches else "missing-selector"
            self.diagnostics.append(
                Diagnostic(
                    code, "error", "Cannot resolve selector " + ref.selector, ref
                )
            )
            return None
        first = matches[0]
        if ref.selector.startswith("^"):
            if first.text.strip() == ref.selector:
                previous = next(
                    (f for f in reversed(doc.fragments) if f.end < first.start), None
                )
                if previous:
                    return previous.block_start, first.end
            return first.start, first.end
        end = next(
            (
                f.start - 1
                for f in doc.fragments
                if f.start > first.start and f.level and f.level <= first.level
            ),
            len(doc.text.splitlines()),
        )
        return first.start, end

    def edges(self, doc: _Document, ref: NoteRef) -> tuple[_Link, ...]:
        """Return doc edges in ref section plus provenance; no exceptions."""
        span = self.range(doc, ref)
        if span is None:
            return ()
        start, end = span
        return doc.sources + tuple(
            link for f in doc.fragments if start <= f.start <= end for link in f.links
        )


def _focused_fragments(
    index: _Index, doc: _Document, ref: NoteRef, terms: set[str], whole: bool
) -> tuple[_Fragment, ...]:
    """Focus doc/ref in index on terms; whole keeps guidance; return fragments."""
    start, end = index.range(doc, ref) or (1, len(doc.text.splitlines()))
    fragments = [f for f in doc.fragments if start <= f.start <= end]
    if (
        whole
        or ref.selector
        or doc.fields.get("confirmation") == "disputed"
        or doc.fields.get("memory-kind") == "preference"
    ):
        return tuple(fragments)
    matching = [
        f
        for f in fragments
        if any(
            re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", f.text.casefold())
            for term in terms
        )
    ]
    selected = set(fragments[:2] + matching[:3])
    for fragment in fragments:
        if re.search(
            r"\b(warning|conflict|contradict\w*|correction|never|must|"
            r"approval|cannot|safety)\b|do not",
            fragment.text,
            re.IGNORECASE,
        ):
            selected.add(fragment)
    for i, fragment in enumerate(fragments):
        if fragment.code and i and fragments[i - 1] in selected:
            selected.add(fragment)
    return tuple(f for f in fragments if f in selected)


def _recall_focus(
    index: _Index, doc: _Document, ref: NoteRef, terms: set[str], whole: bool
) -> tuple[tuple[NoteRef, tuple[_Fragment, ...]], ...]:
    """Rank intact shared daily entries for lexical recall; preserve explicit focus."""
    if (
        not whole
        and not ref.selector
        and re.fullmatch(r"dev/daily/\d{4}-\d{2}-\d{2}\.md", doc.path)
    ):
        from .capture import _sections

        entries = _sections(doc.text)
        # Retain existing note-level correction context rather than isolating a
        # prior claim from its correction. A checksum does not verify a claim.
        if not any(
            re.search(r"(?m)^Correction of: ", prefix) for _, _, prefix in entries
        ):
            ranked: list[tuple[int, int, NoteRef, tuple[_Fragment, ...]]] = []
            for name, _, prefix in entries:
                selector = "Agent activity " + name
                headings = [
                    f for f in doc.fragments if f.level and f.heading == selector
                ]
                if len(headings) != 1:
                    continue
                first = doc.text.count("\n", 0, doc.text.index(prefix)) + 1
                end = first + prefix.count("\n") - 1
                if not first <= headings[0].start <= end:
                    continue
                fragments = tuple(
                    f for f in doc.fragments if first <= f.start <= f.end <= end
                )
                words = set(
                    re.findall(
                        r"[\w-]+", " ".join(f.text for f in fragments).casefold()
                    )
                )
                score = len(terms & words)
                if not score:
                    continue
                summary = next(
                    (f for f in fragments if f.text.startswith("Outcome: ")), None
                )
                if summary is None:
                    continue
                # Brief exact outcome and action lines leave room for two close
                # matches. The citation still identifies the full original section.
                lines = summary.text.splitlines()[:2]
                excerpt_end = summary.start + len(lines) - 1
                excerpt = replace(
                    summary,
                    text="\n".join(lines),
                    end=excerpt_end,
                    links=tuple(
                        link for link in summary.links if link.line <= excerpt_end
                    ),
                )
                ranked.append((score, first, NoteRef(doc.path, selector), (excerpt,)))
            if ranked:
                ranked.sort(key=lambda row: row[:2], reverse=True)
                best_score = ranked[0][0]
                return tuple(
                    (chosen, fragments)
                    for score, _, chosen, fragments in ranked[:2]
                    if best_score - score <= 1
                )
    return ((ref, _focused_fragments(index, doc, ref, terms, whole)),)


def _observation_fields(
    doc: _Document, fragments: tuple[_Fragment, ...]
) -> tuple[dict[str, MetadataValue], bool]:
    """Derive selected observation metadata, preserving the original note header.

    Stored records describe claims, not authority. Unknown/damaged support fails
    provisional. Same-scope contradictions are checked against all retained records,
    even when focus selects only one side. No I/O or confirmation is issued here.
    """
    fields = doc.fields.copy()
    if "technical-observation" not in _strings(fields.get("tags")):
        return fields, False
    records: list[dict[str, object]] = []
    selected: list[dict[str, object]] = []
    start = 0
    try:
        for fragment in doc.fragments:
            if fragment.level and fragment.heading.startswith("Observation "):
                start = fragment.start
            if not fragment.code or not fragment.text.startswith("```json\n"):
                continue
            raw = fragment.text.removeprefix("```json\n").removesuffix("\n```")
            if not start or len(raw.encode()) > 8192:
                continue
            record = json.loads(raw)
            if not isinstance(record, dict) or set(record) != {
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
                "verification",
            }:
                raise ValueError("Unknown observation record")
            if not all(
                isinstance(record[key], str)
                for key in (
                    "statement",
                    "environment",
                    "version",
                    "observed_on",
                    "kind",
                )
            ) or record["kind"] not in ("observation", "hypothesis", "root-cause"):
                raise ValueError("Invalid observation metadata")
            date.fromisoformat(record["observed_on"])
            records.append(record)
            if any(start <= f.start <= fragment.end for f in fragments):
                selected.append(record)
        provisional = not selected or any(r["kind"] != "observation" for r in selected)
        conflict = any(
            r["kind"] == other["kind"] == "observation"
            and r["environment"] == other["environment"]
            and r["version"] == other["version"]
            and r["statement"] != other["statement"]
            for r in selected
            for other in records
        )
        checks: list[str] = []
        for record in selected:
            verification = record["verification"]
            if record["kind"] == "observation" and isinstance(verification, dict):
                checked = verification.get("confirmed_on")
                observed = record["observed_on"]
                if (
                    not isinstance(checked, str)
                    or not isinstance(observed, str)
                    or date.fromisoformat(checked) < date.fromisoformat(observed)
                ):
                    raise ValueError("Invalid observation check date")
                checks.append(checked)
        fields["confirmation"] = (
            "disputed"
            if conflict
            else "provisional"
            if provisional
            else "confirmed"
            if len(checks) == len(selected)
            else "supported"
        )
        scopes = tuple(
            sorted(
                {
                    f"Environment: {r['environment']}; Version: {r['version']}"
                    for r in selected
                }
            )
        )
        fields["scope"] = scopes[0] if len(scopes) == 1 else scopes
        fields.pop("last-confirmed", None)
        if fields["confirmation"] == "confirmed":
            fields["last-confirmed"] = min(checks)
        return fields, provisional
    except (ValueError, TypeError, RecursionError):
        fields["confirmation"] = "provisional"
        fields["scope"] = ()
        fields.pop("last-confirmed", None)
        return fields, True


def _item(
    index: _Index, doc: _Document, ref: NoteRef, fragments: tuple[_Fragment, ...]
) -> ContextItem:
    """Cite doc/ref fragments via index; return item; OSError propagates.

    Freshness compares UTC calendar days, including the current as-of date.
    Date-only and naive timestamp confirmations use UTC; explicit offsets are
    converted to UTC before taking their calendar date. Edit dates are ignored.
    Unrepresentable UTC dates produce unknown freshness and a metadata warning.
    """
    start = fragments[0].start if fragments else 1
    end = fragments[-1].end if fragments else len(doc.text.splitlines())
    text = "\n[...]\n".join(f.text for f in fragments)
    provenance = tuple(
        resolved
        for link in doc.sources
        if link.provenance and (resolved := index.resolve(link, doc.path)) is not None
    )
    fields, observation_provisional = _observation_fields(doc, fragments)
    preference = _preference_record(doc)
    preference_confirmation, preference_date = _preference_status(preference)
    source_citations: list[Citation] = []
    for source in provenance:
        source_doc = index.load(source.path)
        if source_doc:
            span = index.range(source_doc, source)
            if span:
                source_citations.append(
                    Citation(source, span[0], span[1], source_doc.revision)
                )
            index.diagnostics.extend(_claim_diagnostics(source_doc))
    confirmation = str(fields.get("confirmation", "unknown"))
    if doc.fields.get("memory-kind") == "preference" and preference is not None:
        confirmation = preference_confirmation
    freshness = str(fields.get("freshness", "unknown"))
    interval = re.fullmatch(r"(\d+)d", freshness)
    if interval:
        confirmed = fields.get("last-confirmed")
        try:
            checked = datetime.fromisoformat(str(confirmed))
            if checked.tzinfo is None:
                checked = checked.replace(tzinfo=UTC)
            confirmed_date = checked.astimezone(UTC).date()
            freshness = (
                "stale"
                if (datetime.now(UTC).date() - confirmed_date).days > int(interval[1])
                else "within-window"
            )
        except ValueError:
            freshness = "unknown"
        except OverflowError:
            freshness = "unknown"
            index.diagnostics.append(
                Diagnostic(
                    "metadata",
                    "warning",
                    "last-confirmed UTC conversion exceeds the supported date range",
                    NoteRef(doc.path),
                )
            )
    scope = fields.get("scope", ())
    if ref.path in index.shared_notes:
        original = _reviewed_topic_span(doc, None)
        scope = (
            ("shared-knowledge", True),
            ("original-project", original[2] if original else "unspecified"),
            ("reported-scope", scope),
        )
    return ContextItem(
        text,
        Citation(ref, start, end, doc.revision),
        scope,
        provenance,
        confirmation,
        freshness,
        str(fields.get("owner", "unknown")),
        confirmation == "provisional" or observation_provisional,
        confirmation == "disputed"
        or bool(fields.get("supersedes") or fields.get("superseded-by")),
        freshness in ("dynamic", "changing", "live-check", "stale"),
        tuple(fields.items()),
        tuple(
            v
            for key in ("sources", "evidence")
            for v in _strings(fields.get(key))
            if v.startswith(("https://", "http://"))
        ),
        tuple(source_citations),
        preference_date
        or (str(fields["last-confirmed"]) if "last-confirmed" in fields else None),
    )


_KNOWN_FIELDS = frozenset(
    (
        "title",
        "type",
        "tags",
        "sources",
        "created",
        "updated",
        "aliases",
        "subjects",
        "scope",
        "owner",
        "evidence",
        "confirmation",
        "last-confirmed",
        "freshness",
        "supersedes",
        "superseded-by",
        "status",
        "decision-date",
        "incident-date",
        "severity",
        "cssclasses",
        "memory-kind",
    )
)


def _claim_diagnostics(doc: _Document) -> tuple[Diagnostic, ...]:
    """Inspect doc claims; return schema/provenance diagnostics; no exceptions."""
    result: list[Diagnostic] = []
    ref = NoteRef(doc.path)
    for key in doc.fields.keys() - _KNOWN_FIELDS:
        result.append(
            Diagnostic(
                "unknown-metadata",
                "warning",
                "Uninterpreted optional field: " + key,
                ref,
            )
        )
    for key in ("title", "type", "tags", "sources", "created", "updated"):
        if key not in doc.fields:
            result.append(
                Diagnostic(
                    "incomplete-metadata",
                    "warning",
                    "Missing legacy field: " + key,
                    ref,
                )
            )
    for key in ("title", "type", "owner", "confirmation", "freshness"):
        if key in doc.fields and not isinstance(doc.fields[key], str):
            result.append(
                Diagnostic("metadata-shape", "error", key + " must be a string", ref)
            )
    for key in (
        "aliases",
        "tags",
        "sources",
        "subjects",
        "evidence",
        "supersedes",
        "superseded-by",
    ):
        value = doc.fields.get(key)
        if value is not None and not (
            isinstance(value, str)
            or isinstance(value, tuple)
            and all(isinstance(v, str) for v in value)
        ):
            result.append(
                Diagnostic(
                    "metadata-shape", "error", key + " must contain strings", ref
                )
            )
    for key in (
        "created",
        "updated",
        "last-confirmed",
        "decision-date",
        "incident-date",
    ):
        if key in doc.fields:
            try:
                datetime.fromisoformat(str(doc.fields[key]))
            except ValueError:
                result.append(
                    Diagnostic(
                        "metadata-shape",
                        "error",
                        key + " must be an ISO date/timestamp",
                        ref,
                    )
                )
    for key, code in (
        ("owner", "unknown-ownership"),
        ("scope", "unknown-applicability"),
        ("confirmation", "unknown-confirmation"),
        ("freshness", "unknown-freshness"),
    ):
        if key not in doc.fields:
            result.append(
                Diagnostic(
                    code,
                    "warning",
                    key + " is unknown; no authority/check inferred",
                    ref,
                )
            )
    if (
        not _strings(doc.fields.get("sources"))
        and not _strings(doc.fields.get("evidence"))
        and doc.path != "AGENTS.md"
    ):
        result.append(
            Diagnostic(
                "missing-provenance",
                "warning",
                "No explicit supporting sources/evidence",
                ref,
            )
        )
    protected = doc.path == "AGENTS.md" or doc.path.endswith(
        ("/Vault-Conventions.md", "/V1-Contract.md")
    )
    if protected and doc.fields.get("owner") != "human":
        result.append(
            Diagnostic(
                "canonical-ownership",
                "error",
                "Canonical policy ownership must remain human",
                ref,
            )
        )
    if doc.path.startswith("raw/") and str(
        doc.fields.get("owner", "unknown")
    ).startswith("agent"):
        result.append(
            Diagnostic(
                "canonical-ownership",
                "error",
                "Raw originals cannot be designated agent-owned memory",
                ref,
            )
        )
    return tuple(result)


def _validate_index(index: _Index) -> None:
    """Validate index in memory; return None; OSError propagates on I/O."""
    graph: dict[str, set[str]] = {}
    pending_docs = list((index.headers | index.documents).values())
    queued = {(doc.path, doc.revision) for doc in pending_docs}
    known_documents = len(index.documents)
    while pending_docs:
        doc = pending_docs.pop()
        index.diagnostics.extend(_claim_diagnostics(doc))
        for edge in index.edges(doc, NoteRef(doc.path)):
            resolved = index.resolve(edge, doc.path)
            if resolved and not edge.embed:
                graph.setdefault(doc.path, set()).add(resolved.path)
        if len(index.documents) != known_documents:
            known_documents = len(index.documents)
            for added in index.documents.values():
                identity = (added.path, added.revision)
                if identity not in queued:
                    queued.add(identity)
                    pending_docs.append(added)
    for name, candidates in index.names.items():
        if len(candidates) > 1:
            index.diagnostics.append(
                Diagnostic(
                    "ambiguous-name",
                    "warning",
                    "Bare name requires qualification: " + name,
                    candidates=tuple(NoteRef(p) for p in sorted(candidates)),
                )
            )
    reachable: set[str] = set()
    pending = ["AGENTS.md"]
    while pending:
        path = pending.pop()
        if path in reachable:
            continue
        reachable.add(path)
        pending.extend(graph.get(path, ()))
    for router in index.access.routers:
        ref = index.resolve(_Link(router.ref.path, router.ref.selector, 1), "AGENTS.md")
        if ref and ref.path not in reachable:
            index.diagnostics.append(
                Diagnostic(
                    "unreachable-router",
                    "error",
                    "Configured router is not reachable from Tier 0",
                    ref,
                )
            )


def _is_preference(doc: _Document) -> bool:
    """Recognize preference markers even with damaged metadata; return bool."""
    return (
        doc.fields.get("memory-kind") == "preference"
        or "preference" in _strings(doc.fields.get("tags"))
        or any(
            f.code and f.text.startswith("```work-memory-preference\n")
            for f in doc.fragments
        )
    )


def _preference_record(doc: _Document) -> dict[str, object] | None:
    """Read bounded generated state from doc; return exact shape/None, no authority.

    This is persisted claim data, not a host proof constructor. Malformed records
    cannot broaden applicability or manufacture a global instruction.
    """
    records = [
        f.text
        for f in doc.fragments
        if f.code and f.text.startswith("```work-memory-preference\n")
    ]
    if doc.fields.get("memory-kind") != "preference" or len(records) != 1:
        return None
    raw = records[0].removeprefix("```work-memory-preference\n").removesuffix("\n```")
    if len(raw.encode()) > 8192:
        return None
    try:
        data = json.loads(raw)
        if (
            not isinstance(data, dict)
            or set(data) != {"schema", "topic", "scope", "events"}
            or data["schema"] != "preference-record-v1"
        ):
            return None
        scope = data["scope"]
        events = data["events"]
        if (
            not isinstance(scope, dict)
            or set(scope) != {"activity", "project", "environment"}
            or not _valid_task(TaskFacts(**scope))
        ):
            return None
        if (
            not isinstance(data["topic"], str)
            or not isinstance(events, list)
            or not 1 <= len(events) <= 16
        ):
            return None
        for event in events:
            if not isinstance(event, dict) or set(event) != {
                "change",
                "recorded_at",
                "confirmation",
                "examples",
            }:
                return None
            change = event["change"]
            if (
                not isinstance(change, dict)
                or change.get("scope") != scope
                or not isinstance(change.get("statement"), str)
            ):
                return None
        return data
    except (ValueError, TypeError, RecursionError):
        return None


def _preference_statement_key(text: str) -> tuple[str, ...]:
    """Normalize case/spacing, retaining ordered words and all operator punctuation."""
    return tuple(re.findall(r"[\w-]+|[^\w\s]", text.casefold()))


def _preference_status(record: dict[str, object] | None) -> tuple[str, str | None]:
    """Return aggregate status/proof date; malformed support remains provisional."""
    if record is None:
        return "provisional", None
    events = record["events"]
    assert isinstance(events, list)
    statements: set[tuple[str, ...]] = set()
    confirmed: list[datetime] = []
    disputed = False
    for event in events:
        assert isinstance(event, dict)
        change = event["change"]
        assert isinstance(change, dict)
        statements.add(_preference_statement_key(change["statement"]))
        disputed |= change.get("kind") == "disputed"
        proof = event["confirmation"]
        if (
            isinstance(proof, dict)
            and change.get("kind") == "explicit-durable"
            and all(
                proof.get(key) == change.get(key)
                for key in ("statement", "scope", "evidence")
            )
            and isinstance(proof.get("receipt_id"), str)
            and isinstance(proof.get("confirmed_at"), str)
        ):
            try:
                checked = datetime.fromisoformat(proof["confirmed_at"])
                recorded = datetime.fromisoformat(event["recorded_at"])
                if (
                    checked.utcoffset() is not None
                    and recorded.utcoffset() is not None
                    and checked <= recorded
                ):
                    confirmed.append(checked)
            except (ValueError, TypeError):
                pass
    return (
        "disputed"
        if disputed or len(statements) > 1
        else "confirmed"
        if confirmed
        else "provisional",
        max(confirmed).isoformat() if confirmed else None,
    )


def _preference_applicability(
    doc: _Document, request: RecallRequest
) -> Literal["applicable", "non-applicable", "unknown"]:
    """Evaluate generated preference scope against request facts; never filter Tier 0.

    Unknown/malformed preference scope fails closed. Legacy free-form knowledge
    scope is uninterpreted. Returns applicability, with no authority inference.
    """
    if doc.path == "AGENTS.md" or not _is_preference(doc):
        return "unknown"
    if doc.fields.get("memory-kind") != "preference":
        return "non-applicable"
    raw = doc.fields.get("scope")
    if not isinstance(raw, tuple) or not all(
        isinstance(pair, tuple) and len(pair) == 2 and isinstance(pair[0], str)
        for pair in raw
    ):
        return "non-applicable"
    scope = {pair[0]: pair[1] for pair in raw if isinstance(pair, tuple)}
    activity, project, environment = (
        scope.get(k) for k in ("activity", "project", "environment")
    )
    if (
        set(scope) != {"schema", "activity", "project", "environment"}
        or scope.get("schema") != "preference-v1"
        or not isinstance(activity, str)
        or not isinstance(project, str)
        or not isinstance(environment, str)
        or not _valid_task(TaskFacts(activity, project, environment))
    ):
        return "non-applicable"
    record = _preference_record(doc)
    has_record = any(
        f.code and f.text.startswith("```work-memory-preference\n")
        for f in doc.fragments
    )
    if has_record and (
        record is None
        or record.get("scope")
        != {key: scope[key] for key in ("activity", "project", "environment")}
    ):
        return "non-applicable"
    task = request.task or TaskFacts(request.activity)
    return (
        "applicable"
        if all(
            not scope[key] or scope[key] == value
            for key, value in (
                ("activity", task.activity),
                ("project", task.project),
                ("environment", task.environment),
            )
        )
        else "non-applicable"
    )


def _reviewed_topic_projects(index: _Index, request: RecallRequest) -> set[str]:
    """Return canonical subject entrypoints of the selected work project."""
    project = request.task.project.casefold() if request.task else ""
    return {
        ref.path.removesuffix(".md")
        for router in index.access.routers
        if router.role == "subject"
        and (not project or project == router.key.casefold())
        and (ref := index.resolve(_Link(router.ref.path, "", 1), "AGENTS.md"))
        is not None
    }


def _reviewed_topic_span(
    doc: _Document, projects: set[str] | None
) -> tuple[int, int, str] | None:
    """Return intact reviewed lines and project; None scope is for exact shares."""
    from .common import _reference
    from .publication import _managed

    if not (
        doc.fields.get("type") == "concept"
        and doc.fields.get("owner") == "agent"
        and doc.fields.get("confirmation") == "provisional"
        and "reviewed-topic" in _strings(doc.fields.get("tags"))
        and PurePosixPath(doc.path).parts[:-1] == ("wiki", "concepts")
        and len(doc.text.encode()) <= 8192
        and (
            owner := re.search(
                r"(?m)^<!-- work-memory:publication ([a-f0-9]{64}) -->$", doc.text
            )
        )
    ):
        return None
    try:
        section = _managed(doc.text, owner[1])
    except ValueError:
        return None
    if section is None:
        return None
    managed = doc.text[section[0] : section[1]]
    links = set(re.findall(r"(?m)^Related project: \[\[([^\[\]\n]+)\]\]$", managed))
    if len(links) != 1 or (projects is not None and not links <= projects):
        return None
    project = next(iter(links))
    if not _reference(project + ".md"):
        return None
    first = doc.text.count("\n", 0, section[0]) + 1
    appendix = managed.rsplit("\n\nEvidence:\n", 1)[0]
    return first, first + appendix.count("\n"), project


def _reviewed_topic_finding(
    index: _Index, doc: _Document, projects: set[str], terms: set[str]
) -> tuple[int, NoteRef, tuple[_Fragment, ...]] | None:
    """Rank one intact reviewed finding for the current project, with its caveats."""
    scope = None if doc.path in index.shared_notes else projects
    if not terms or (body := _reviewed_topic_span(doc, scope)) is None:
        return None
    first, last, _project = body
    title = str(doc.fields.get("title", "")).casefold()
    title_matches = terms.intersection(re.findall(r"[\w-]+", title))
    ranked: list[tuple[int, int, NoteRef, tuple[_Fragment, ...]]] = []
    for heading in doc.fragments:
        if not (
            first <= heading.start <= last
            and heading.level == 3
            and re.fullmatch(r"Finding [a-f0-9]{64}", heading.heading)
        ):
            continue
        ref = NoteRef(doc.path, heading.heading)
        span = index.range(doc, ref)
        if span is None:
            continue
        fragments = tuple(
            f for f in doc.fragments if span[0] < f.start <= f.end <= min(last, span[1])
        )
        content = " ".join(
            f.text
            for f in fragments
            if not f.text.startswith(
                ("Verification:", "Scope:", "Limitations:", "Source:", "http")
            )
        ).casefold()
        matches = terms.intersection(re.findall(r"[\w-]+", content))
        if fragments and (
            len(title_matches | matches) >= 2 or (len(terms) == 1 and title_matches)
        ):
            ranked.append(
                (len(title_matches) * 2 + len(matches), heading.start, ref, fragments)
            )
    if not ranked:
        return None
    score, _, ref, fragments = max(ranked, key=lambda row: row[:2])
    return score, ref, fragments


def _fit_reviewed_finding(
    item: ContextItem, fragments: tuple[_Fragment, ...], terms: set[str], limit: int
) -> ContextItem | None:
    """Fit whole cited blocks from one oversized reviewed finding, or decline.

    The caller supplies the checked finding and its remaining token allowance.
    Keep the claim, its scope and source, all query-matched support and any block
    carrying uncertainty or conflicting evidence. Do not shorten a block or
    infer a conclusion from incomplete support. Older unstructured findings are
    still available through explicit focus if a safe excerpt cannot be made.
    """
    evidence = next(
        (
            i
            for i, f in enumerate(fragments)
            if f.text == "Evidence from the saved reply:"
        ),
        None,
    )
    if evidence is None or not fragments[-1].text.startswith(
        "Source: Work checkpoint "
    ):
        return None
    prefix = fragments[:evidence]
    if not all(
        any(f.text.startswith(label) for f in prefix)
        for label in ("Verification: provisional", "Scope:", "Limitations:", "Excerpt:")
    ):
        return None

    links = next(
        (
            i
            for i in range(evidence + 1, len(fragments) - 1)
            if fragments[i].text == "Original source links:"
        ),
        len(fragments) - 1,
    )
    if any(
        not f.text.startswith(("https://", "http://"))
        for f in fragments[links + 1 : -1]
    ):
        return None
    blocks = fragments[evidence + 1 : links]
    matched = {
        f
        for f in blocks
        if terms.intersection(re.findall(r"[\w-]+", f.text.casefold()))
    }
    if not matched:
        return None
    required = tuple(
        f
        for f in blocks
        if f in matched
        or re.search(
            r"\b(?:not|no|never|cannot|only|except|but|however|without|unknown|unclear|"
            r"unconfirmed|unverified|unproven|inconclusive|uncertain|insufficient|limited|"
            r"caveat\w*|scope|limitation\w*|confidence|provisional|may|might|"
            r"differ\w*|conflict\w*|contradict\w*)\b|n['’]t\b",
            f.text,
            re.IGNORECASE,
        )
    )
    retained = (*prefix, fragments[evidence], *required)

    def excerpt(selected: tuple[_Fragment, ...]) -> ContextItem:
        """Render retained blocks with exact note line ranges, in source order."""
        return replace(
            item,
            text="Reviewed finding excerpt; some details omitted. Line ranges refer "
            "to the cited note.\n"
            + "\n[...]\n".join(f"[L{f.start}-L{f.end}] {f.text}" for f in selected),
        )

    with_links = excerpt((*retained, *fragments[links:]))
    if _token_cost(with_links) <= limit:
        return with_links
    fitted = excerpt((*retained, fragments[-1]))
    return fitted if _token_cost(fitted) <= limit else None


def _select(
    index: _Index, request: RecallRequest, policy: ContextItem
) -> tuple[tuple[ContextItem, ...], tuple[str, ...]]:
    """Select request using index/policy; return items/reasons; I/O may raise."""
    queue: list[NoteRef] = []
    mandatory: set[str] = set()
    focused: set[str] = set()

    def applicable(path: str) -> bool:
        """Check indexed path relevance before selection; explicit focus is separate."""
        doc = index.load(path)
        return (
            doc is not None
            and _preference_applicability(doc, request) != "non-applicable"
        )

    routed: list[tuple[Router, NoteRef]] = []
    for router in index.access.routers:
        relevant = (
            router.key.casefold() == request.activity.casefold()
            if router.role == "activity"
            else bool(
                re.search(
                    r"(?<!\w)" + re.escape(router.key.casefold()) + r"(?!\w)",
                    request.subject.casefold(),
                )
            )
        )
        if relevant:
            canonical = index.resolve(
                _Link(router.ref.path, router.ref.selector, 1), "AGENTS.md"
            )
            if canonical and applicable(canonical.path):
                routed.append((router, canonical))

    project = request.task.project.casefold() if request.task else ""
    exact_topic = any(router.role == "topic" and ref.selector for router, ref in routed)
    activity_found = False
    for router, ref in routed:
        # A resolvable exact section is a better entrypoint than a whole project
        # for this question. Keep activity guidance and other named projects.
        if (
            exact_topic
            and router.role == "subject"
            and router.key.casefold() == project
        ):
            continue
        queue.append(ref)
        if router.role in ("activity", "subject"):
            mandatory.add(ref.path)
        activity_found = activity_found or router.role == "activity"
    # Generated activity guidance has an explicit applicability contract. It does
    # not depend on the later task repeating the user's correction vocabulary.
    for doc in tuple(index.documents.values()):
        if _preference_applicability(doc, request) == "applicable":
            queue.append(NoteRef(doc.path))
            mandatory.add(doc.path)
            activity_found = True
    if not activity_found:
        index.diagnostics.append(
            Diagnostic(
                "missing-activity-guidance",
                "warning",
                "No trusted entrypoint for activity " + request.activity,
            )
        )
    for focus in request.focus:
        canonical = index.resolve(_Link(focus.path, focus.selector, 1), "AGENTS.md")
        if canonical:
            queue.append(canonical)
            mandatory.add(canonical.path)
            focused.add(canonical.path)
    terms = set(re.findall(r"[\w-]+", request.subject.casefold()))
    if index.access.note_scope is not None:
        # Exact approved notes may match the topic even when the subject is routed
        # to a project name. No unapproved files enter this lexical search.
        terms.update(re.findall(r"[\w-]+", request.topic_query.casefold()))
    topic_terms = set(
        re.findall(r"[\w-]{3,}", (request.topic_query or request.subject).casefold())
    ) - {
        "about",
        "and",
        "any",
        "compare",
        "could",
        "did",
        "does",
        "evidence",
        "for",
        "from",
        "had",
        "have",
        "how",
        "learn",
        "same",
        "show",
        "that",
        "the",
        "their",
        "there",
        "these",
        "this",
        "was",
        "were",
        "what",
        "when",
        "whether",
        "which",
        "with",
        "would",
    }
    projects = _reviewed_topic_projects(index, request)
    inactive = {r.ref.path for r in index.access.routers}
    ranked: list[tuple[int, int, str]] = []
    reviewed: dict[str, tuple[tuple[NoteRef, tuple[_Fragment, ...]], ...]] = {}
    named: list[str] = []
    query_words = re.findall(
        r"[\w-]+", (request.topic_query or request.subject).casefold()
    )
    query = f" {' '.join(query_words)} "
    for path in index.access.note_scope or ():
        if path in index.documents:
            name = re.findall(r"[\w-]+", PurePosixPath(path).stem.casefold())
            if len(name) >= 2 and f" {' '.join(name)} " in query:
                named.append(path)
    for path, doc in index.documents.items():
        if path == "AGENTS.md" or not applicable(path) or path in inactive:
            continue
        if finding := _reviewed_topic_finding(index, doc, projects, topic_terms):
            score, citation, fragments = finding
            reviewed[path] = ((citation, fragments),)
            ranked.append((0, -score, path))
            continue
        if "reviewed-topic" in _strings(doc.fields.get("tags")):
            continue
        if (
            path not in (index.access.note_scope or ())
            and path not in index.shared_notes
            and PurePosixPath(path).parent.as_posix() != index.access.article_directory
            and not any(
                path.startswith(root.rstrip("/") + "/")
                for root in index.access.lexical_roots
            )
        ):
            continue
        haystack = " ".join(
            (
                path,
                *[f.text for f in doc.fragments],
                *_strings(doc.fields.get("subjects")),
                *_strings(doc.fields.get("tags")),
            )
        ).casefold()
        score = sum(
            len(re.findall(r"(?<!\w)" + re.escape(term) + r"(?!\w)", haystack))
            for term in terms
        )
        if score:
            ranked.append((1, -score, path))
    fallback = [NoteRef(path) for _, _, path in sorted(ranked)]
    named_path = (
        named[0]
        if len(named) == 1
        and named[0] not in reviewed
        and NoteRef(named[0]) in fallback
        else None
    )
    items: list[ContextItem] = []
    visited: set[NoteRef] = set()
    relationships: dict[str, set[str]] = {}
    for other in tuple(index.documents.values()):
        if not applicable(other.path):
            continue
        for relationship in other.sources:
            if not relationship.provenance:
                target = index.resolve(relationship, other.path)
                if target is not None and applicable(target.path):
                    relationships.setdefault(target.path, set()).add(other.path)
                    relationships.setdefault(other.path, set()).add(target.path)
    searched = False
    while queue or not searched:
        if not queue:
            searched = True
            seen_paths = {r.path for r in visited}
            queue.extend(ref for ref in fallback if ref.path not in seen_paths)
            if not queue:
                break
        supplied = queue.pop(0)
        ref = index.resolve(_Link(supplied.path, supplied.selector, 1), "AGENTS.md")
        if ref is None or ref in visited:
            continue
        visited.add(ref)
        if len(visited) > 256:
            index.diagnostics.append(
                Diagnostic(
                    "graph-limit",
                    "warning",
                    "Focused graph exceeded 256 references; narrow the subject",
                )
            )
            break
        doc = index.load(ref.path)
        if doc is None:
            continue
        applicability = _preference_applicability(doc, request)
        if applicability == "non-applicable" and ref.path not in focused:
            continue
        if ref.path != "AGENTS.md":
            selections = (
                reviewed.get(ref.path)
                if ref.path not in mandatory and not ref.selector
                else None
            ) or _recall_focus(index, doc, ref, terms, ref.path in mandatory)
            fragments = tuple(
                fragment for _, selected in selections for fragment in selected
            )
            for cited, selected in selections:
                item = replace(
                    _item(index, doc, cited, selected), applicability=applicability
                )
                if applicability == "non-applicable":
                    item = replace(item, confirmation="provisional", provisional=True)
                    index.diagnostics.append(
                        Diagnostic(
                            "preference-not-applicable",
                            "warning",
                            "Focused preference is inspection evidence, "
                            "not task guidance",
                            ref,
                        )
                    )
                items.append(item)
        else:
            fragments = doc.fragments
        if applicability == "non-applicable":
            continue
        # Corrections remain visible even when only the older note links from a router.
        queue[:0] = [
            NoteRef(path)
            for path in sorted(relationships.get(ref.path, ()))
            if NoteRef(path) not in visited and applicable(path)
        ]
        for edge in doc.sources + tuple(
            edge for fragment in fragments for edge in fragment.links
        ):
            if edge.provenance or edge.embed:
                continue
            resolved = index.resolve(edge, doc.path)
            if (
                resolved is not None
                and resolved not in visited
                and applicable(resolved.path)
            ):
                queue.append(resolved)
    # The graph's resource bound is not a lexical preselection budget. Inspect
    # every already-indexed scoped match before deciding what context to omit.
    inspected_paths = {item.citation.ref.path for item in items}
    for ref in fallback:
        if ref.path not in inspected_paths:
            doc = index.documents[ref.path]
            items.extend(
                replace(
                    _item(index, doc, cited, fragments),
                    applicability=_preference_applicability(doc, request),
                )
                for cited, fragments in (
                    reviewed.get(ref.path)
                    or _recall_focus(index, doc, ref, terms, ref.path in mandatory)
                )
            )
    if any(item.conflict for item in items):
        index.diagnostics.append(
            Diagnostic(
                "conflicting-evidence",
                "warning",
                "Retained disputed/superseding evidence; no automatic reconciliation",
            )
        )
    required = mandatory | {i.citation.ref.path for i in items if i.conflict}
    required.update(
        i.citation.ref.path
        for i in items
        if i.citation.ref.path not in reviewed
        and re.search(
            r"\b(warning|conflict|contradict\w*|correction|never|must|"
            r"approval|cannot|safety)\b|do not",
            i.text,
            re.IGNORECASE,
        )
    )
    for path in tuple(required):
        required.update(relationships.get(path, ()))
    # With multiple query terms a reviewed match already requires at least two
    # distinct overlaps. Only the top finding can use the extra token allowance.
    strongest = (
        next(
            (reviewed[ref.path][0][0] for ref in fallback if ref.path in reviewed), None
        )
        if len(topic_terms) >= 2
        else None
    )
    topic_limit = min(10000, request.target_tokens + _TOPIC_RECALL_TOKEN_ALLOWANCE)
    chosen: list[ContextItem] = []
    count: set[str] = set()
    used = _token_cost(policy)
    required_tokens = used
    expanded_topic = False
    expanded_named = False
    omitted = 0
    # Keep safeguards, guidance and conflicts first, then the user's named note.
    for item in sorted(
        items,
        key=lambda i: (
            i.citation.ref.path not in required,
            i.citation.ref.path not in required and i.citation.ref.path != named_path,
            i.citation.ref.path not in required and i.citation.ref != strongest,
        ),
    ):
        path = item.citation.ref.path
        requested = path == named_path
        if item.citation.ref in {i.citation.ref for i in chosen}:
            continue
        if path in relationships:
            item = replace(item, conflict=True)
        cost = _token_cost(item)
        if path not in required:
            if not requested and path not in count and len(count) >= request.max_notes:
                omitted += 1
                continue
            if used + cost > request.target_tokens:
                if requested:
                    limit = min(
                        10000,
                        max(request.target_tokens, required_tokens)
                        + _TOPIC_RECALL_TOKEN_ALLOWANCE,
                    )
                    if used + cost > limit:
                        index.diagnostics.append(
                            Diagnostic(
                                "named-note-omitted",
                                "warning",
                                "The named note exceeds bounded recall space. "
                                "Use scoped search for details.",
                                item.citation.ref,
                            )
                        )
                        omitted += 1
                        continue
                elif item.citation.ref != strongest:
                    omitted += 1
                    continue
                elif used + cost > topic_limit:
                    _, fragments = reviewed[path][0]
                    fitted = _fit_reviewed_finding(
                        item, fragments, topic_terms, topic_limit - used
                    )
                    if fitted is None:
                        index.diagnostics.append(
                            Diagnostic(
                                "reviewed-finding-omitted",
                                "warning",
                                "Finding, evidence and caveats exceed budget. "
                                "Focus the cited section for the full finding.",
                                item.citation.ref,
                            )
                        )
                        omitted += 1
                        continue
                    item = fitted
                    cost = _token_cost(item)
                    index.diagnostics.append(
                        Diagnostic(
                            "reviewed-finding-partial",
                            "warning",
                            "Reviewed finding excerpted to fit the context. "
                            "See the cited section for all details.",
                            item.citation.ref,
                        )
                    )
        chosen.append(item)
        doc = index.documents[path]
        index.diagnostics.extend(_claim_diagnostics(doc))
        count.add(path)
        used += cost
        if path in required:
            required_tokens += cost
        elif requested:
            expanded_named |= (
                used > request.target_tokens or len(count) > request.max_notes
            )
        elif used > request.target_tokens:
            expanded_topic = True
    reasons: list[str] = []
    if len(count & required) > request.max_notes:
        reasons.append(
            "Note target expanded for applicable guidance and conflicting evidence"
        )
    if required_tokens > request.target_tokens:
        reasons.append(
            "Token target expanded for whole Tier 0, applicable guidance "
            "and conflicting evidence"
        )
    if expanded_topic:
        reasons.append("Token target expanded for one strongly matched reviewed topic")
    if expanded_named:
        reasons.append("Recall target expanded for one explicitly named approved note")
    if omitted:
        index.diagnostics.append(
            Diagnostic(
                "context-omitted",
                "warning",
                f"{omitted} ordinary candidates omitted at soft targets; "
                "narrow/focus for more",
            )
        )
    return tuple(chosen), tuple(reasons)


def _token_cost(item: ContextItem) -> int:
    """Estimate item text/citation/claim tokens; return integer; no exceptions."""
    characters = len(item.text) + len(repr(item.metadata)) + len(repr(item.citation))
    characters += len(repr(item.provenance_citations)) + len(repr(item.scope))
    return (characters + 3) // 4


def _policy(access: ReadAccess) -> tuple[ContextItem | None, tuple[Diagnostic, ...]]:
    """Read access policy; return whole item/errors; raise on bad host root/I/O."""
    root = access.vault
    if (
        not root.is_absolute()
        or root.is_symlink()
        or root.resolve(strict=True) != root
        or not root.is_dir()
    ):
        raise ValueError("Host vault must be an existing canonical absolute directory")
    path = root / "AGENTS.md"
    if path.is_symlink():
        return None, (
            Diagnostic(
                "unsafe-path",
                "error",
                "Policy symlinks are rejected",
                NoteRef("AGENTS.md"),
            ),
        )
    if not path.exists():
        return None, (Diagnostic("tier0-missing", "error", "AGENTS.md is required"),)
    with path.open("rb") as stream:
        raw = stream.read(8193)
    ref = NoteRef("AGENTS.md")
    errors: list[Diagnostic] = []
    if len(raw) > 8192:
        return None, (Diagnostic("tier0-bytes", "error", "Tier 0 exceeds 8 KiB", ref),)
    try:
        text = raw.decode("utf-8")
        fields, _ = _metadata(text)
    except (UnicodeError, ValueError) as exc:
        return None, (Diagnostic("metadata", "error", str(exc), ref),)
    if len(text.splitlines()) > 60:
        errors.append(
            Diagnostic("tier0-lines", "error", "Tier 0 exceeds 60 lines", ref)
        )
    if fields.get("owner") != "human":
        errors.append(
            Diagnostic(
                "tier0-owner", "error", "Tier 0 must explicitly be human-owned", ref
            )
        )
    if errors:
        return None, tuple(errors)
    citation = Citation(ref, 1, len(text.splitlines()), sha256(raw).hexdigest())
    return ContextItem(
        text, citation, owner="human", metadata=tuple(fields.items())
    ), ()


def search_work_vault(
    access: ReadAccess, query: object, deadline: Deadline, *, project_only: bool = False
) -> dict[str, JSONValue]:
    """Return up to five cited Markdown snippets for one approved human lookup.

    Only the verified client supplies the current read access. Search uses the
    authorized work vault's Markdown zones, or only the approved project and
    shared notes when project_only is set. No prompt, connector, write capability
    or persistent results. Invalid input, scope, or deadlines and I/O failures
    return closed status values.
    """
    scope = access.note_scope if project_only else None
    if (
        _denial(access)
        or access.allow_vault_search is not True
        or (project_only and not scope)
    ):
        return {"status": "vault-search-disabled"}
    if (
        not isinstance(query, str)
        or len(query.encode()) > 256
        or not query.isprintable()
    ):
        return {"status": "invalid-search-query"}
    terms = set(re.findall(r"[\w-]{2,}", query.casefold())) - {
        "about",
        "and",
        "for",
        "from",
        "the",
        "find",
        "work",
        "vault",
    }
    if not 1 <= len(terms) <= 12:
        return {"status": "invalid-search-query"}
    try:
        index = _Index(
            access,
            note_scope=scope,
            shared_notes=access.shared_notes if project_only else (),
            deadline=deadline,
        )
        ranked: list[tuple[int, int, int, str, dict[str, JSONValue]]] = []
        for path in sorted(index.paths):
            deadline.remaining()
            doc = index.load(path)
            if doc is None or not doc.fragments:
                continue
            title = f"{path} {doc.fields.get('title', '')}"
            title_hits = terms.intersection(re.findall(r"[\w-]+", title.casefold()))
            blocks = [
                (terms.intersection(re.findall(r"[\w-]+", part.text.casefold())), part)
                for part in doc.fragments
                if part.text.strip()
            ]
            coverage = title_hits.union(*(hits for hits, _ in blocks))
            if not blocks or not coverage:
                continue
            hits, part = max(
                blocks, key=lambda block: (len(block[0]), not block[1].level)
            )
            first_match = next(
                (
                    m.start()
                    for m in re.finditer(r"[\w-]+", part.text)
                    if m[0].casefold() in hits
                ),
                0,
            )
            start = max(0, min(first_match - 80, len(part.text) - 320))
            ranked.append(
                (
                    -len(coverage),
                    -len(hits),
                    -len(title_hits),
                    path,
                    {
                        "path": path,
                        "start_line": part.start,
                        "end_line": part.end,
                        "revision": doc.revision,
                        "excerpt": part.text[start : start + 320],
                        "truncated": len(part.text) > 320,
                    },
                )
            )
        results: list[JSONValue] = [
            hit[4] for hit in sorted(ranked, key=lambda hit: hit[:4])[:5]
        ]
        deadline.remaining()
        return {"status": "searched", "hits": results}
    except (OSError, ValueError, TimeoutError):
        return {"status": "vault-search-unavailable"}


def recall(access: ReadAccess, request: RecallRequest) -> RecallResult:
    """Read host access for relevance request; return whole policy/cited packet.

    No capture grant is needed; capture pause has no effect. Denied access returns
    no packet before vault I/O. OSError propagates on I/O; ValueError signals an
    impossible host root. Invalid note/query input returns structured diagnostics.
    """
    denied = _denial(access)
    if denied:
        return RecallResult("denied", diagnostics=denied)
    if (
        not isinstance(request, RecallRequest)
        or not isinstance(request.activity, str)
        or not isinstance(request.subject, str)
        or not isinstance(request.topic_query, str)
        or not isinstance(request.focus, tuple)
        or type(request.max_notes) is not int
        or type(request.target_tokens) is not int
        or not 1 <= request.max_notes <= 5
        or not 1 <= request.target_tokens <= 10000
        or len(request.activity) > 256
        or len(request.subject) > 4096
        or len(request.topic_query) > 4096
        or len(request.focus) > 32
        or (
            request.task is not None
            and (
                not _valid_task(request.task)
                or request.task.activity != request.activity
            )
        )
        or any(
            not isinstance(ref, NoteRef)
            or not isinstance(ref.path, str)
            or not isinstance(ref.selector, str)
            or not 1 <= len(ref.path) <= 4096
            or len(ref.selector) > 1024
            or "\x00" in ref.path
            or "\x00" in ref.selector
            for ref in request.focus
        )
    ):
        return RecallResult(
            "invalid",
            diagnostics=(
                Diagnostic(
                    "invalid-request",
                    "error",
                    "Relevance request exceeds supported bounds",
                ),
            ),
        )
    policy, diagnostics = _policy(access)
    if policy is None:
        return RecallResult("invalid", diagnostics=diagnostics)
    index = _Index(
        access, note_scope=access.note_scope, shared_notes=access.shared_notes
    )
    items, reasons = _select(index, request, policy)
    if not items:
        index.diagnostics.append(
            Diagnostic(
                "missing-subject-context",
                "warning",
                "No focused subject context was selected",
            )
        )
    tokens = _token_cost(policy) + sum(_token_cost(i) for i in items)
    return RecallResult(
        "ok", policy, items, tuple(dict.fromkeys(index.diagnostics)), tokens, reasons
    )


def validate(access: ReadAccess) -> ValidationResult:
    """Rebuild from host access; return index diagnostics without filesystem writes.

    Denied access never reads the vault. OSError propagates on I/O; ValueError
    signals an impossible host root. Invalid notes return diagnostics, not raises.
    """
    denied = _denial(access)
    if denied:
        return ValidationResult("denied", denied)
    policy, diagnostics = _policy(access)
    if policy is None:
        return ValidationResult("invalid", diagnostics)
    index = _Index(
        access, note_scope=access.note_scope, shared_notes=access.shared_notes
    )
    _validate_index(index)
    return ValidationResult(
        "invalid" if any(d.severity == "error" for d in index.diagnostics) else "ok",
        tuple(dict.fromkeys(index.diagnostics)),
        len(index.paths),
    )
