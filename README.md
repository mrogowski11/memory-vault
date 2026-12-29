# Memory Vault Runtime for OpenCode

Scoped Obsidian-compatible memory recall and completed-turn capture runtime for OpenCode V2. Keep your actual notes in a separate vault repository; this repository contains only the engine, OpenCode plugins, systemd user unit, and test suite.

## Layout

- `work_memory_runtime/` - Python 3.12+ recall, authority, durable job ledger, checkpoint store, and capture owner.
- `normal-recall/` - OpenCode server and TUI plugin (`index.js`, `tui.js`, `package.json`, `README.md`) for ordinary OpenCode.
- `background/` - Background capture plugin (`capture-plugin.mjs`) and local TUI daily review renderer (`capture-client/`).
- `deployment/` - `work-memory-capture.service` systemd user unit and dedicated launcher `Operator-Runbook.md`.
- `pre-action/` - Recall plugin for the dedicated isolated launcher.
- `templates/` - Starter vault `AGENTS.md` (Tier 0 policy within 60 lines and 8 KiB) and `opencode.json`.
- `tests/` - Unit tests and isolated stock OpenCode integration tests.

## Quick start for normal OpenCode

1. Create a separate Markdown vault repository for your notes, starting from `templates/AGENTS.md` and `templates/opencode.json`.
2. Build and install the runtime wheel into a private Python 3.12+ virtual environment outside your checkouts and vault:

   ```sh
   uv build --wheel --out-dir dist
   uv venv --python 3.12 ~/.local/share/opencode-work-memory/venv
   uv pip install --python ~/.local/share/opencode-work-memory/venv/bin/python dist/work_memory_runtime-*.whl
   ```

3. Copy `normal-recall/` and `background/` into a user-owned release directory outside all project checkouts (mode 700 directories, mode 600 files).
4. Create private mode-600 approvals in `~/.config/opencode-work-memory/` (`registry.json`, `normal-recall.json`, and optionally `normal-capture.json` + `capture-service.env`) and add the installed `normal-recall` directory to `plugins` in your global `opencode.json`.

See `normal-recall/README.md` for the complete configuration schemas, TUI commands (`/memory-search`, `/memory-review`, `/memory-capture-off`, `/memory-capture-on`), linked git worktree handling, and systemd user service activation.

## Development and tests

Requires Python 3.12+ and `uv`. Native integration tests also require an installed OpenCode V2 binary.

```sh
uv sync --locked
uv run ruff check
uv run ruff format --check
uv run ty check
uv run pytest tests/test_bootstrap.py tests/test_memory_jobs.py tests/test_memory_checkpoints.py tests/test_memory_capture.py tests/test_registration_boundary.py
```

To run the isolated stock OpenCode recall and capture suites against a built wheel:

```sh
WORK_MEMORY_STOCK_OPENCODE="$(command -v opencode)" \
WORK_MEMORY_DEPLOY_PYTHON="/path/to/built/venv/bin/python" \
uv run pytest tests/test_normal_recall.py tests/test_normal_capture_owner.py tests/test_normal_capture.py -k worktree-move
```
