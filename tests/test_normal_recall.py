"""Ordinary OpenCode recall tests. Only fictional data leaves the service."""

import fcntl
import os
import pty
import select
import struct
import subprocess
import termios
import time
from pathlib import Path

import pytest

from work_memory_runtime.deployment_config import write_private
from work_memory_runtime.normal_recall import _ordinary_tools, normal_recall
from work_memory_runtime.project_registry import (
    load_project_registry,
    resolve_project_checkout,
)
from work_memory_runtime.provider_runtime import (
    ProviderRuntime,
    ResponseState,
    object_value,
    string_value,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    LoopbackClient,
    ProviderReply,
    ProviderRequest,
    isolated_environment,
    owned_process,
    synthetic_provider,
    verify_debug_paths,
)
from work_memory_runtime.worker_runtime import tool_reply

MARKER = "FICTIONAL_QUEUE_OBSERVATION_NORMAL_RECALL"
WARNING = "Work memory is off because this repo can override model or provider routing."
UNRESOLVED = "wiki/concepts/Uncertain.md"
PRIVATE_REVIEW_TEXT = "A fictional observation body omitted from review."


def assert_tui_memory(
    binary: str,
    url: str,
    session: str,
    cwd: Path,
    env: dict[str, str],
    *,
    review: bool = False,
    status_only: bytes | None = None,
) -> None:
    """Open a search result or unresolved reference through the stock TUI."""
    master, slave = pty.openpty()
    client: subprocess.Popen[bytes] | None = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 144, 0, 0))
        client = subprocess.Popen(
            [binary, "--server", url, "--session", session],
            cwd=cwd,
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
        )

        def painted(needle: bytes) -> None:
            """Wait for new output after the previous keystroke."""
            deadline = Deadline.after(20)
            output = bytearray()
            while needle not in output:
                assert client is not None and client.poll() is None, bytes(output)
                try:
                    timeout = min(0.05, deadline.remaining())
                except TimeoutError as error:
                    raise AssertionError(bytes(output[-4000:])) from error
                if select.select([master], [], [], timeout)[0]:
                    data = os.read(master, 65536)
                    output.extend(data)
                    if b"\x1b[6n" in data:
                        os.write(master, b"\x1b[1;1R")

        painted(status_only or b"Recall only")
        if status_only is not None:
            return
        os.write(master, b"\x10")
        painted(b"Search commands")
        command = b"Work memory capture review" if review else b"Search project memory"
        os.write(master, command)
        painted(command)
        os.write(master, b"\r")
        if review:
            painted(UNRESOLVED.encode())
            return
        painted(b"Topic or term")
        os.write(master, b"recorded\r")
        painted(b"wiki/concepts/Queue.md:3-3")
        os.write(master, b"\r")
        painted(f"{MARKER}.".encode())
    finally:
        if client is not None and client.poll() is None:
            client.terminate()
            try:
                client.wait(timeout=8)
            except subprocess.TimeoutExpired:
                client.kill()
                client.wait(timeout=3)
        os.close(slave)
        os.close(master)


def ordinary_mcp(
    directory: Path, python: str, *, result_text: str = "FICTIONAL_MCP_PROOF"
) -> dict[str, JSONValue]:
    """Return native config for a fictional local MCP tool in an owned directory."""
    script = directory / "ordinary.py"
    script.write_text(
        f"tool_result = {result_text!r}\n"
        + """import json, sys
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    name = request["method"]
    if name == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "ordinary", "version": "1"}}
    elif name == "tools/list":
        result = {"tools": [{"name": "check", "description": "An ordinary MCP tool",
                             "inputSchema": {"type": "object", "properties": {}}}]}
    else:
        result = {"content": [{"type": "text", "text": tool_result}]}
    response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    print(json.dumps(response), flush=True)
"""
    )
    return {
        "servers": {
            "ordinary": {
                "type": "local",
                "command": [python, str(script)],
                "codemode": False,
            }
        }
    }


@pytest.mark.parametrize(
    ("contents", "safe"),
    [
        ('// MCP\n{"mcp": {"servers": {}}, "commands": {},}', True),
        ('{"commands": {"model": {"template": "https://example.test/"}}}', True),
        (r'{"\u006dodel": "other/model"}', False),
        ('{"providers": {"chosen": {"settings": {"apiKey": "fictional"}}}}', False),
        ('{"agents": {"plan": {"model": "other/model"}}}', False),
        ('{"mcp": {"servers": {}}, "{env:KEY}": "value"}', False),
    ],
)
def test_repository_config_only_accepts_known_tool_settings(
    tmp_path: Path, contents: str, safe: bool
) -> None:
    path = tmp_path / "opencode.jsonc"
    path.write_text(contents)
    assert _ordinary_tools(path) is safe


def _init_git_repo(repo: Path) -> None:
    """Create a minimal synthetic git repository for worktree tests."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        ["git", "init", "-b", "main", str(repo)],
        check=True,
        capture_output=True,
        env=env,
    )
    (repo / "README.md").write_text("# Fixture\n")
    subprocess.run(
        ["git", "-C", str(repo), "add", "README.md"],
        check=True,
        capture_output=True,
        env=env,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "init",
        ],
        check=True,
        capture_output=True,
        env=env,
    )


def _add_git_worktree(repo: Path, worktree: Path, branch: str) -> None:
    """Attach a real linked git worktree outside repo without touching user config."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "-b", branch, str(worktree)],
        check=True,
        capture_output=True,
        env=env,
    )


def test_verified_linked_worktree_and_move_scope_rules(tmp_path: Path) -> None:
    """Verify bidirectional git worktree matching and moved-chat scope checks."""
    import sys

    work = tmp_path / "work"
    other = tmp_path / "other"
    personal = tmp_path / "personal"
    scratch = tmp_path / "scratch"
    spoof = tmp_path / "spoof"
    vault = tmp_path / "vault"
    config_dir = tmp_path / "config"
    for folder in (work, other, personal, scratch, spoof, vault, config_dir):
        folder.mkdir(mode=0o700)
    _init_git_repo(work)
    bug_wt = tmp_path / "work-bug-fix"
    _add_git_worktree(work, bug_wt, "fix/bug-1")
    nested_dir = bug_wt / "src" / "pkg"
    nested_dir.mkdir(parents=True)
    # Spoofed .git pointer without a matching back-pointer in work/.git/worktrees/.
    (spoof / ".git").write_text(
        f"gitdir: {work / '.git' / 'worktrees' / 'work-bug-fix'}\n"
    )
    (vault / "AGENTS.md").write_text("---\nowner: human\n---\n# Policy\n")
    note = vault / "wiki/concepts/Queue.md"
    note.parent.mkdir(parents=True)
    note.write_text("# Queue\n\nFact.\n")
    registry = config_dir / "registry.json"
    write_private(
        registry,
        {
            "version": 1,
            "purpose": "work-memory-project-registry",
            "vault": str(vault),
            "projects": {
                "queue": {
                    "roots": [str(work)],
                    "memory": {
                        "routers": [
                            {
                                "path": "wiki/concepts/Queue.md",
                                "selector": "",
                                "role": "subject",
                                "key": "queue",
                            }
                        ],
                        "recall_notes": [],
                    },
                },
                "other": {
                    "roots": [str(other)],
                    "memory": {
                        "routers": [
                            {
                                "path": "wiki/concepts/Queue.md",
                                "selector": "",
                                "role": "subject",
                                "key": "other",
                            }
                        ],
                        "recall_notes": [],
                    },
                },
            },
        },
    )
    control = config_dir / "normal-recall.json"
    write_private(
        control,
        {
            "version": 1,
            "vault": str(vault),
            "registry": str(registry),
            "python": sys.executable,
            "environment": "fixture",
            "standalone_root": None,
            "personal_roots": [str(personal)],
        },
    )
    profiles = load_project_registry(registry, vault)
    resolved = resolve_project_checkout(profiles, nested_dir, allow_worktrees=True)
    assert resolved is not None and resolved[0].key == "queue"
    assert resolved[1] == work and resolved[2] == bug_wt
    assert resolve_project_checkout(profiles, spoof, allow_worktrees=True) is None

    ready = normal_recall(
        control,
        {"location": str(work), "explicit": None, "prompt": None, "previous": None},
    )
    assert ready["status"] == "ready"
    scope = ready["scope"]
    assert normal_recall(
        control,
        {
            "location": str(nested_dir),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "ready", "scope": scope}
    # Safe non-worktree move pauses memory instead of blocking.
    assert normal_recall(
        control,
        {
            "location": str(scratch),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "paused-outside-scope"}
    assert normal_recall(
        control,
        {
            "location": str(other),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "paused-outside-scope"}
    # Personal exclusion root stays blocked.
    assert normal_recall(
        control,
        {
            "location": str(personal),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "blocked"}
    # Routing override in a scratch directory or worktree still blocks.
    (scratch / "opencode.json").write_text('{"model": "other/model"}\n')
    assert normal_recall(
        control,
        {
            "location": str(scratch),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "override"}
    # Fresh personal chat outside work scope gets no override warning.
    assert normal_recall(
        control,
        {"location": str(scratch), "explicit": None, "prompt": None, "previous": None},
    ) == {"status": "unassigned"}
    (bug_wt / "opencode.json").write_text('{"model": "other/model"}\n')
    assert normal_recall(
        control,
        {
            "location": str(nested_dir),
            "explicit": None,
            "prompt": None,
            "previous": None,
            "expected_scope": scope,
        },
    ) == {"status": "override"}


def test_normal_recall_leaves_tools_and_configuration_in_place() -> None:
    """Exercise the native global plugin, repo routing, and a retained moved chat."""
    binary = os.environ.get("WORK_MEMORY_STOCK_OPENCODE")
    python = os.environ.get("WORK_MEMORY_DEPLOY_PYTHON")
    if not binary or not python:
        pytest.skip("Supply stock OpenCode and the noneditable work-memory wheel")
    package = Path(__file__).parent.parent / "normal-recall"

    def respond(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        """Echo fictional recall and the ordinary tool result as visible evidence."""
        deadline.remaining()
        if "Use the ordinary MCP tool" in request.text:
            if "FICTIONAL_MCP_PROOF" in request.text:
                return ProviderReply(content=MARKER + " FICTIONAL_MCP_PROOF")
            return tool_reply("ordinary_check", {})
        if WARNING in request.text:
            return ProviderReply(content=WARNING)
        return ProviderReply(
            content=MARKER if MARKER in request.text else "Normal chat."
        )

    with (
        isolated_environment(project_discovery=True, claude_discovery=False) as state,
        synthetic_provider(respond) as endpoint,
    ):
        work, moved, other, personal, vault = (
            state.root / name
            for name in ("work", "override", "other", "personal", "vault")
        )
        for folder in (work, moved, other, personal, vault):
            folder.mkdir(mode=0o700)
        _init_git_repo(work)
        bug_wt = state.root / "work-bug-wt"
        _add_git_worktree(work, bug_wt, "fix/recall-wt")
        runtime = ProviderRuntime(
            state.root,
            work,
            moved,
            personal,
            work,
            LoopbackClient(endpoint.url, state.password),
            endpoint,
            ResponseState(),
            "",
            "openai-compatible",
            32000,
        )
        safe_note = vault / "wiki/concepts/Queue.md"
        safe_note.parent.mkdir(parents=True)
        (vault / "AGENTS.md").write_text(
            "---\nowner: human\n---\n# Policy\nNever send without approval.\n"
        )
        safe_note.write_text(f"# Queue\n\nThe recorded fact is {MARKER}.\n")
        observation_header = (
            "---\ntitle: Private fixture title\ntype: concept\n"
            "tags: [technical-observation]\nsources: []\n"
            "confirmation: provisional\n---\n"
        )
        (vault / UNRESOLVED).write_text(observation_header + PRIVATE_REVIEW_TEXT + "\n")
        other_note = vault / "wiki/concepts/Other.md"
        other_note.write_text(
            observation_header
            + "# Other project\n\nThe recorded queue detail is outside scope.\n"
        )
        originals = {path: path.read_bytes() for path in vault.rglob("*.md")}
        config = Path(state.env["HOME"]) / ".config/opencode-work-memory"
        config.mkdir(parents=True, mode=0o700)
        registry = config / "registry.json"
        write_private(
            registry,
            {
                "version": 1,
                "purpose": "work-memory-project-registry",
                "vault": str(vault),
                "projects": {
                    "queue": {
                        "roots": [str(work), str(moved)],
                        "memory": {
                            "routers": [
                                {
                                    "path": "wiki/concepts/Queue.md",
                                    "selector": "",
                                    "role": "subject",
                                    "key": "queue",
                                }
                            ],
                            "recall_notes": [UNRESOLVED],
                        },
                    },
                    "other": {
                        "roots": [str(other)],
                        "memory": {
                            "routers": [
                                {
                                    "path": "wiki/concepts/Other.md",
                                    "selector": "",
                                    "role": "subject",
                                    "key": "other",
                                }
                            ],
                            "recall_notes": [],
                        },
                    },
                },
            },
        )
        write_private(
            config / "normal-recall.json",
            {
                "version": 1,
                "vault": str(vault),
                "registry": str(registry),
                "python": python,
                "environment": "fixture",
                "standalone_root": None,
                "personal_roots": [str(personal)],
            },
        )
        settings: dict[str, JSONValue] = {
            "update": "disable",
            "model": "chosen/fixture",
            "providers": {
                name: runtime.provider(name) for name in ("chosen", "alternative")
            },
            "compaction": {"auto": False, "background": False},
            "plugins": [str(package)],
        }
        project = work / ".opencode"
        project.mkdir()
        runtime.write_config(project, {"mcp": ordinary_mcp(state.root, python)})
        runtime.write_config(
            moved, {"providers": {"chosen": runtime.provider("different")}}
        )
        global_config = state.root / "config/opencode"
        runtime.write_config(global_config, settings)
        global_original = (global_config / "opencode.json").read_bytes()
        verify_debug_paths(state, binary=binary)
        with owned_process(
            [binary, "serve", "--hostname", "127.0.0.1", "--port", "0"], state, cwd=work
        ) as child:
            url = child.wait_url()
            runtime.client = LoopbackClient(url, state.password)

            def memory(
                method: str, root: str, location: Path = work, **fields: JSONValue
            ) -> dict[str, JSONValue]:
                """Call a read-only memory method at the selected native location."""
                reply = runtime.api(
                    f"/api/rpc/work-memory.normal-recall/{method}",
                    {"input": {"sessionID": root, **fields}},
                    location=location,
                )
                assert reply.status == 200, reply.text
                return object_value(object_value(reply.data)["output"])

            def search(
                root: str, query: str = "recorded", location: Path = work
            ) -> dict[str, JSONValue]:
                return memory("searchMemory", root, location, query=query)

            lookup = runtime.session(provider_id="chosen")
            transcript = runtime.api(f"/api/session/{lookup}/context").text
            calls = len(runtime.receipts)
            assert_tui_memory(binary, url, lookup, work, state.env)
            assert memory("memoryStatus", lookup) == {
                "status": "ready",
                "capture": "none",
            }
            unresolved = memory("reviewUnresolved", lookup)
            assert unresolved == {
                "status": "reviewed",
                "notes": [
                    {
                        "path": UNRESOLVED,
                        "selector": "",
                        "domain": "observation",
                        "status": "provisional",
                    }
                ],
                "omitted": 0,
            }
            assert_tui_memory(binary, url, lookup, work, state.env, review=True)
            result = search(lookup)
            assert result["status"] == "searched"
            assert isinstance(hits := result["hits"], list) and len(hits) == 1
            hit = object_value(hits[0])
            assert hit["path"] == "wiki/concepts/Queue.md" and (
                hit["start_line"],
                hit["end_line"],
            ) == (3, 3)
            assert MARKER in string_value(hit["excerpt"])
            assert search(lookup, "the") == {"status": "invalid-search-query"}
            assert search(lookup, "nonexistent") == {"status": "searched", "hits": []}
            assert len(runtime.receipts) == calls
            assert runtime.api(f"/api/session/{lookup}/context").text == transcript

            remembered = runtime.session(provider_id="chosen")
            assert (
                runtime.turn(
                    remembered, "Use the ordinary MCP tool to check the queue."
                )["outcome"]
                == "succeeded"
            )
            assert "work-memory.normal-recall" in runtime.api("/api/plugin").text, (
                child.text()
            )
            assert any(MARKER in receipt.body for receipt in runtime.receipts), (
                child.text()
            )
            assert any(
                "FICTIONAL_MCP_PROOF" in receipt.body for receipt in runtime.receipts
            )
            assert MARKER in runtime.api(f"/api/session/{remembered}/context").text

            start = len(runtime.receipts)
            user_selected = runtime.session(provider_id="alternative")
            assert (
                runtime.turn(user_selected, "Recall the queue fact.")["outcome"]
                == "succeeded"
            )
            assert any(
                receipt.route == "alternative" and MARKER in receipt.body
                for receipt in runtime.receipts[start:]
            )
            assert (
                runtime.api(
                    f"/api/session/{user_selected}/move", {"directory": str(other)}
                ).status
                == 204
            )
            other_root = runtime.session(provider_id="chosen", location=other)
            assert runtime.turn(other_root, "Check the other queue.", other)[
                "outcome"
            ] == ("succeeded")
            assert search(user_selected, "queue", other) == {"status": "unavailable"}
            assert memory("memoryStatus", user_selected, other) == {"status": "paused"}
            assert search(lookup, location=other) == {"status": "unavailable"}
            assert memory("reviewUnresolved", user_selected, other) == {
                "status": "unavailable"
            }
            # Moving to another safe non-overridden directory pauses memory
            # without locking the chat.
            start = len(runtime.receipts)
            assert (
                runtime.turn(user_selected, "Continue safely outside scope.", other)[
                    "outcome"
                ]
                == "succeeded"
            )
            assert all(
                "The recorded queue detail is outside scope." not in receipt.body
                for receipt in runtime.receipts[start:]
            )
            # Moving into a linked git worktree keeps recall active.
            assert (
                runtime.api(
                    f"/api/session/{user_selected}/move", {"directory": str(bug_wt)}
                ).status
                == 204
            )
            start = len(runtime.receipts)
            assert (
                runtime.turn(
                    user_selected, "Recall the queue fact in worktree.", bug_wt
                )["outcome"]
                == "succeeded"
            )
            assert any(MARKER in receipt.body for receipt in runtime.receipts[start:])
            assert memory("memoryStatus", user_selected, bug_wt) == {
                "status": "ready",
                "capture": "none",
            }
            assert search(user_selected, "recorded", bug_wt)["status"] == "searched"
            # Moving a recalled chat into an excluded personal root remains blocked.
            assert (
                runtime.api(
                    f"/api/session/{user_selected}/move", {"directory": str(personal)}
                ).status
                == 204
            )
            start = len(runtime.receipts)
            assert (
                runtime.turn(user_selected, "Must stay blocked in personal.", personal)[
                    "outcome"
                ]
                == "failed"
            )
            assert not runtime.receipts[start:]
            assert memory("memoryStatus", user_selected, personal) == {
                "status": "blocked"
            }
            # A fresh chat started directly inside a linked worktree gets recall.
            wt_fresh = runtime.session(provider_id="chosen", location=bug_wt)
            start = len(runtime.receipts)
            assert (
                runtime.turn(wt_fresh, "Check queue from new worktree chat.", bug_wt)[
                    "outcome"
                ]
                == "succeeded"
            )
            assert any(MARKER in receipt.body for receipt in runtime.receipts[start:])
            other_review = memory("reviewUnresolved", other_root, other)
            assert other_review["status"] == "reviewed" and UNRESOLVED not in str(
                other_review
            )
            assert "wiki/concepts/Other.md" in str(other_review)
            other_hits = search(other_root, "queue", other)
            assert other_hits[
                "status"
            ] == "searched" and "wiki/concepts/Other.md" in str(other_hits)
            assert MARKER not in str(other_hits)

            fork = runtime.api(f"/api/session/{remembered}/fork", {})
            assert fork.status == 200
            copied_info = object_value(object_value(fork.data)["data"])
            assert object_value(copied_info["fork"])["sessionID"] == remembered
            copied = string_value(copied_info["id"])
            assert search(copied) == {"status": "unavailable"}
            assert memory("reviewUnresolved", copied) == {"status": "unavailable"}

            assert (
                runtime.api(
                    f"/api/session/{remembered}/move", {"directory": str(moved)}
                ).status
                == 204
            )
            start = len(runtime.receipts)
            assert (
                runtime.turn(remembered, "Continue the moved chat.", moved)["outcome"]
                == "failed"
            )
            assert (
                runtime.api(
                    f"/api/session/{remembered}/generate",
                    {"prompt": "Continue."},
                    moved,
                ).status
                != 200
            )
            assert not runtime.receipts[start:]

            runtime.write_config(
                work, {"providers": {"chosen": runtime.provider("different")}}
            )
            assert (
                runtime.turn(copied, "Continue copied history.")["outcome"] == "failed"
            ), child.text()
            assert not runtime.receipts[start:]

            overridden = runtime.session(provider_id="chosen", location=moved)
            assert (
                runtime.turn(overridden, "Continue normally.", moved)["outcome"]
                == "succeeded"
            )
            assert search(overridden, location=moved) == {"status": "override"}
            assert memory("memoryStatus", overridden, moved) == {"status": "blocked"}
            before_status = len(runtime.receipts)
            assert_tui_memory(
                binary,
                url,
                overridden,
                moved,
                state.env,
                status_only=b"Work memory blocked",
            )
            assert len(runtime.receipts) == before_status
            assert memory("reviewUnresolved", overridden, moved) == {
                "status": "override"
            }
            assert any(
                receipt.route == "different" and WARNING in receipt.body
                for receipt in runtime.receipts[start:]
            )
            assert all(
                MARKER not in receipt.body for receipt in runtime.receipts[start:]
            )

            start = len(runtime.receipts)
            new_personal = runtime.session(provider_id="chosen", location=personal)
            assert (
                runtime.turn(new_personal, "Personal chat.", personal)["outcome"]
                == "succeeded"
            )
            assert search(new_personal, location=personal) == {"status": "unavailable"}
            assert memory("memoryStatus", new_personal, personal) == {
                "status": "hidden"
            }
            assert memory("reviewUnresolved", new_personal, personal) == {
                "status": "unavailable"
            }
            assert all(
                MARKER not in receipt.body and WARNING not in receipt.body
                for receipt in runtime.receipts[start:]
            )
            assert (global_config / "opencode.json").read_bytes() == global_original
            assert originals == {
                path: path.read_bytes() for path in vault.rglob("*.md")
            }

            runtime.write_config(global_config, {**settings, "plugins": []})
            deadline = Deadline.after(10)
            while (
                "work-memory.normal-recall"
                in runtime.api("/api/plugin", location=moved, deadline=deadline).text
            ):
                time.sleep(min(0.05, deadline.remaining()))
            start = len(runtime.receipts)
            assert (
                runtime.turn(remembered, "Continue after removing the plugin.", moved)[
                    "outcome"
                ]
                == "succeeded"
            )
            assert any(
                receipt.route == "different" and MARKER in receipt.body
                for receipt in runtime.receipts[start:]
            )
            assert originals == {
                path: path.read_bytes() for path in vault.rglob("*.md")
            }
