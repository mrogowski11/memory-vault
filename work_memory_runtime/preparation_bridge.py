"""Private host stdin adapter, not a model tool, shell bridge or provider client.

Launch with an operator-fixed interpreter: python -I -m
work_memory_runtime.preparation_bridge /private/control/recall.json. Only the
native plugin supplies session identity/location. Normal MAIN host trust applies.
"""

import json
import os
import stat
import sys
from hashlib import sha256
from pathlib import Path
from typing import Literal

from work_memory_runtime.background import HostClient
from work_memory_runtime.deployment_config import load_shared_catalog, runtime_artifact
from work_memory_runtime.memory import (
    NoteRef,
    ReadAccess,
    RecallRequest,
    Router,
    TaskFacts,
)
from work_memory_runtime.preparation import prepare
from work_memory_runtime.support import JSONValue, decode_json, validate_json

PROFILE = "trusted-compatible-text-http-explicit-key"
LIMIT = 131072


def _object(value: JSONValue, keys: set[str]) -> dict[str, JSONValue]:
    """Validate exact value keys; return object, raise ValueError for excess/missing."""
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("Unexpected host adapter fields")
    return value


def _text(value: JSONValue, limit: int = 65536) -> str:
    """Return bounded text value; raise ValueError for invalid shape/size."""
    if not isinstance(value, str) or len(value.encode()) > limit:
        raise ValueError("Expected bounded text")
    return value


def _texts(value: JSONValue) -> tuple[str, ...]:
    """Return bounded string list; raise ValueError for other values."""
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError("Expected bounded list")
    return tuple(_text(item, 4096) for item in value)


def _canonical(value: JSONValue) -> Path:
    """Return exact absolute canonical path; ValueError for traversal/symlinks."""
    path = Path(_text(value, 4096))
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Canonical existing absolute host path required")
    return path


def _private_bytes(path: Path) -> bytes:
    """Read bounded private host file; OSError/ValueError for unsafe or faulty I/O."""
    if _canonical(str(path)) != path:
        raise ValueError("Invalid host control path")
    parent = path.parent.stat()
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or parent.st_uid != os.getuid()
            or parent.st_mode & 0o077
        ):
            raise ValueError("Private operator-owned control file/directory required")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Host control size exceeded")
    return data


def _control_config(control: Path) -> dict[str, JSONValue]:
    """Read closed control snapshot; unsafe input raises ValueError/OSError."""
    raw_config = decode_json(_private_bytes(control).decode())
    keys = {
        "version",
        "runtime_version",
        "routing_profile",
        "work_config",
        "work_config_revision",
        "vault",
        "work_roots",
        "marked_sessions",
        "routers",
    }
    if isinstance(raw_config, dict):
        keys.update({"relevance", "activation", "registry_host"} & raw_config.keys())
    return _object(raw_config, keys)


def _relevance(value: JSONValue) -> dict[str, JSONValue]:
    """Read legacy or exact-note project relevance, rejecting unknown fields."""
    keys = {"project", "environment", "focus", "lexical_roots"}
    if isinstance(value, dict) and "notes_only" in value:
        if value["notes_only"] is not True:
            raise ValueError("Explicit exact-note scope required")
        keys.add("notes_only")
        if "shared_catalog" in value:
            keys.add("shared_catalog")
    return _object(value, keys)


def _access(body: dict[str, JSONValue], config: dict[str, JSONValue]) -> ReadAccess:
    """Recheck fixed host configuration and ancestry; return reader, never a grant.

    The digest is the operator's attestation of the already passed #2 dedicated
    profile, not independent provider certification. Config edits invalidate it.
    Invalid control shape raises ValueError; filesystem failures raise OSError.
    Denial has an absent dummy root and occurs before corporate vault access.
    """
    denied = ReadAccess(Path("/unavailable-work-memory"))
    if (
        type(config["version"]) is not int
        or config["version"] != 1
        or config["routing_profile"] != PROFILE
    ):
        raise ValueError("Unsupported operator profile attestation")
    try:
        runtime_artifact(config["runtime_version"])
    except ValueError as error:
        raise ValueError("Unsupported operator profile attestation") from error
    if body["parentID"] is not None:
        return denied
    profile = _canonical(config["work_config"])
    if sha256(_private_bytes(profile)).hexdigest() != config["work_config_revision"]:
        raise ValueError("Operator work profile changed; revalidation required")
    location = _canonical(body["location"])
    roots = tuple(_canonical(path) for path in _texts(config["work_roots"]))
    if not (
        any(location.is_relative_to(root) for root in roots)
        or _text(body["sessionID"], 256) in _texts(config["marked_sessions"])
    ):
        return denied
    if "activation" in config:
        activation = _object(config["activation"], {"path", "revision"})
        if sha256(_private_bytes(_canonical(activation["path"]))).hexdigest() != _text(
            activation["revision"], 64
        ):
            raise ValueError("Current independent recall activation required")
    entries = config["routers"]
    if not isinstance(entries, list) or len(entries) > 128:
        raise ValueError("Bounded trusted router list required")
    routers: list[Router] = []
    for entry in entries:
        router = _object(entry, {"path", "selector", "role", "key"})
        role = router["role"]
        if role not in ("activity", "subject", "topic"):
            raise ValueError("Unknown router role")
        typed_role: Literal["activity", "subject", "topic"]
        if role == "activity":
            typed_role = "activity"
        elif role == "subject":
            typed_role = "subject"
        else:
            typed_role = "topic"
        routers.append(
            Router(
                NoteRef(_text(router["path"], 4096), _text(router["selector"], 4096)),
                typed_role,
                _text(router["key"], 256),
            )
        )
    lexical_roots = ("wiki", "dev")
    note_scope = None
    shared_notes: tuple[str, ...] = ()
    vault = _canonical(config["vault"])
    if "relevance" in config:
        relevance = _relevance(config["relevance"])
        _text(relevance["project"], 256)
        _text(relevance["environment"], 256)
        _texts(relevance["focus"])
        lexical_roots = _texts(relevance["lexical_roots"])
        if not 1 <= len(lexical_roots) <= 16:
            raise ValueError("Bounded host lexical selection required")
        if relevance.get("notes_only") is True:
            note_scope = lexical_roots
        if "shared_catalog" in relevance:
            catalog = _canonical(relevance["shared_catalog"])
            if any(catalog.is_relative_to(root) for root in roots):
                raise ValueError("Independent private shared catalog required")
            shared_notes = load_shared_catalog(catalog, vault)
    return ReadAccess(
        vault,
        "verified-work",
        PROFILE,
        tuple(routers),
        lexical_roots,
        note_scope=note_scope,
        shared_notes=shared_notes,
    )


def prepare_host(control: Path, value: JSONValue) -> dict[str, JSONValue]:
    """Return JSON preparation from operator control and native plugin input.

    value carries prompt, sessionID, actual parentID/location, and optional
    previous relevance only. No command, routing, vault, model or grant is
    accepted. This is HOST-only, not an identity-authenticating public RPC.
    ValueError/OSError propagate; denial contains no corporate packet.
    """
    body = _object(value, {"prompt", "sessionID", "parentID", "location", "previous"})
    _text(body["sessionID"], 256)
    _text(body["location"], 4096)
    if body["parentID"] is not None:
        _text(body["parentID"], 256)
    previous = None
    if body["previous"] is not None:
        old = _object(body["previous"], {"activity", "subject"})
        previous = RecallRequest(_text(old["activity"], 256), _text(old["subject"]))
    config = _control_config(control)
    if "registry_host" in config and body["parentID"] is None:
        response = HostClient(_canonical(config["registry_host"])).request(
            "project-read",
            session_id=body["sessionID"],
            location=body["location"],
        )
        if response == {"status": "unassigned"}:
            config.update(work_roots=[], marked_sessions=[])
        else:
            scoped = _object(
                validate_json(response), {"status", "routers", "relevance"}
            )
            if scoped["status"] != "selected":
                raise ValueError("Current bound project recall scope required")
            config.update(
                work_roots=[body["location"]],
                marked_sessions=[],
                routers=scoped["routers"],
                relevance=scoped["relevance"],
            )
    access = _access(body, config)
    task = None
    focus: tuple[NoteRef, ...] = ()
    if access.context == "verified-work":
        if "relevance" in config:
            relevance = _relevance(config["relevance"])
            task = TaskFacts(
                "general",
                _text(relevance["project"], 256),
                _text(relevance["environment"], 256),
            )
            focus = tuple(NoteRef(path) for path in _texts(relevance["focus"]))
    result = prepare(access, _text(body["prompt"]), previous, task=task, focus=focus)
    return {
        "status": result.status,
        "packet": result.packet,
        "request": {
            "activity": result.request.activity,
            "subject": result.request.subject,
        },
        "diagnostics": [
            diagnostic.code for diagnostic in result.recall_result.diagnostics
        ],
    }


def main() -> int:
    """Read bounded stdin, return exit status and JSON; errors reveal no host secrets.

    The plugin closes stdin immediately and bounds process duration/output. This
    CLI has no independent network client or write operations. Broken output I/O
    can raise OSError; expected control/query faults produce generic failure.
    """
    try:
        if len(sys.argv) != 2:
            raise ValueError("One fixed operator control path required")
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("Input limit exceeded")
        result = prepare_host(Path(sys.argv[1]), decode_json(data.decode()))
    except (ValueError, OSError, UnicodeError):
        print(
            json.dumps(
                {
                    "status": "failed",
                    "packet": "",
                    "diagnostics": ["preparation-failed"],
                }
            )
        )
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
