# Memory Vault for OpenCode

Project-scoped Obsidian-compatible memory recall and automatic completed-turn capture for OpenCode V2. Keep your Markdown notes in a separate vault repository. This repository contains only the Python runtime, OpenCode plugins, systemd user service, helper CLI, and test suite.

## What it does

- **Scoped recall:** Injects focused context from your Markdown vault before model dispatch for registered project checkouts (and their linked git worktrees). Personal and unregistered sessions stay untouched.
- **Completed-turn capture:** Runs a restricted proposal-only background worker after completed turns and writes bounded daily updates, project state/findings, and optional standalone articles through a crash-recoverable durable job ledger.
- **Safety boundaries:** Preserves human-authored notes and read-only `raw/` sources, checks repository routing overrides (`opencode.json` / `.opencode/`) before sending recalled context, blocks moves into excluded personal directories, and lets safe non-worktree directory changes continue with memory paused instead of locking the chat.
- **TUI controls:** Adds `/memory-search`, `/memory-review`, `/memory-capture-off`, `/memory-capture-on`, composer status, and global pause/resume palette commands while keeping your ordinary OpenCode providers, accounts, and MCP servers intact.

## Requirements

- Linux (or WSL2 with systemd enabled for login auto-start; see Troubleshooting below)
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- OpenCode V2 (verified on 2.4.4 through 2.6.7)

## Directory layout

The runtime enforces strict separation between notes, code checkouts, private approvals, and frozen releases:

```text
~/my-vault/                                   # Your separate Markdown vault repo
├── AGENTS.md                                 # Tier 0 rules (<= 60 lines, <= 8 KiB)
├── opencode.json                             # Loads AGENTS.md
├── raw/                                      # Read-only originals
├── dev/daily/YYYY-MM-DD.md                   # Chronological daily captures
├── dev/projects/<project>-state.md           # Current project state
└── wiki/concepts/<project>/                  # Scoped findings and optional articles

~/.config/opencode-work-memory/               # Mode 700, files mode 600
├── registry.json                             # Approved projects and checkout roots
├── normal-recall.json                        # Recall approval and interpreter path
├── normal-capture.json                       # Capture grant + SHA-256 revisions
└── capture-service.env                       # WORK_MEMORY_PYTHON for systemd

~/.local/share/opencode-work-memory/releases/ # Frozen wheel + copied JS plugins
~/.local/state/opencode-work-memory/          # Durable job ledger, checkpoints, backups
```

## Quick start

Clone this repository, sync dev dependencies, and use the built-in `memory-vault` CLI.

### 1. Create or prepare your Markdown vault

```sh
uv sync --locked
uv run memory-vault init-vault ~/my-vault --project my-project --articles
```

`init-vault` creates the expected folders and copies `templates/AGENTS.md` and `templates/opencode.json` without overwriting any existing notes.

### 2. Install the release and configure OpenCode

Run interactive setup (or pass flags explicitly):

```sh
uv run memory-vault configure
```

Non-interactive example enabling recall, capture, automatic articles, plugin registration, and the systemd user service:

```sh
uv run memory-vault configure \
  --vault ~/my-vault \
  --project my-project \
  --root ~/Dev/my-project \
  --capture \
  --auto-resume \
  --articles \
  --timezone "$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)" \
  --update-opencode-config \
  --enable-service
```

What `configure` does:
1. Builds and installs a frozen wheel and JS plugins into `~/.local/share/opencode-work-memory/releases/normal-<sha>/` with mode `700`/`600`.
2. Writes `registry.json`, `normal-recall.json`, `normal-capture.json`, and `capture-service.env` with exact SHA-256 revisions and verifies them using the installed isolated Python interpreter (`-I`).
3. Backs up existing configs before modifying them and updates `~/.config/opencode/opencode.json` (plain JSON) or prints the exact plugin line to add (JSONC).
4. Installs and starts `~/.config/systemd/user/work-memory-capture.service` when `--enable-service` is passed.

### 3. Verify and activate

```sh
uv run memory-vault doctor
```

If this is your first capture setup (or after an approval revision changes), confirm the policy once from an approved project checkout:

```sh
PY=$(python3 -c 'import json, pathlib; print(json.loads((pathlib.Path.home()/".config/opencode-work-memory/normal-recall.json").read_text())["python"])')
cd ~/Dev/my-project
"$PY" -I -B -m work_memory_runtime.normal_capture confirm-policy
"$PY" -I -B -m work_memory_runtime.normal_capture resume-all
```

In any already-open OpenCode chat, run `/reload` so OpenCode picks up the installed plugin.

## Daily usage in OpenCode

### Commands and palette actions
- `/memory-search` - Search scoped project notes in the vault without exposing other projects.
- `/memory-review` - Inspect global pause, policy readiness, latest chat capture outcome, pending jobs, and unresolved notes (read-only).
- `/memory-capture-off` - Turn capture off for the current chat (works from the blank composer before the first prompt). Pauses pending writes for that chat; recall stays available.
- `/memory-capture-on` - Re-enable capture for future turns without backfilling disabled turns, or re-enroll an existing chat after a daemon restart.
- Command palette (`Ctrl+P`): **Pause all capture** and **Resume all capture**. Manual global pause survives service restarts and midnight rollover.

### Composer status meanings
- `Recall ready · Capture on` - Recall and automatic capture are active.
- `Recall ready · Capture off for this chat` - Capture is opted out for this chat; recall still works.
- `Recall ready · Run /memory-capture-on to resume` - OpenCode restarted or the observer lost continuity; run `/memory-capture-on` in that chat to capture future turns.
- `Recall only` - Project is registered for recall without a capture grant.
- `Work memory paused · outside project` - A recalled chat moved to a safe directory outside its original project (for example `/tmp/opencode`). Model turns continue normally with recall and capture paused, and resume if you move back.
- `Work memory blocked` - The directory has a repository routing override (`opencode.json` or `.opencode/` changing providers/models/agents/plugins) or is inside a configured `personal_roots` / `standalone_root` path.

### Linked git worktrees
Any linked git worktree created from an approved checkout (via `git worktree add` or OpenCode's `worktree_create`) inherits the parent project's scope automatically, with no config edits or service restart. The runtime checks the two-way user-owned link between `<worktree>/.git` and `<approved-repo>/.git/worktrees/<entry>/gitdir`. Moving a chat into a worktree retires pre-move workers and starts a fresh capture registration on the next turn without backfill. If a capture job stays pending after a temporary worktree is deleted, `pending` and `retry` from the parent checkout still recover it.

## Managing projects and upgrades

Add another project or extra checkout roots to `registry.json` (automatically backs up and re-pins `registry_revision`):

```sh
uv run memory-vault add-project --project second-project --root ~/Dev/second-repo
```

Upgrade to a newer commit of this repository (installs a new frozen release, stops the service, verifies a private backup restored to an empty stage, updates configs and `opencode.json`, and restarts the service):

```sh
git pull
uv run memory-vault upgrade
```

After `upgrade`, run `confirm-policy` and `resume-all` from an approved checkout to approve the new revision.

To uninstall, stop and disable `work-memory-capture.service`, then remove the `normal-recall` entry from `plugins` in `~/.config/opencode/opencode.json`. Your vault notes, OpenCode chats, and job ledger stay intact.

## Troubleshooting

- **Permission failures:** `~/.config/opencode-work-memory/`, the release directory, and the ledger directory must be mode `700`; config and installed plugin files must be mode `600`. Run `uv run memory-vault doctor` to pinpoint any mismatch.
- **WSL2 without systemd:** If `systemctl --user is-system-running` reports `offline`, add `[boot]` / `systemd=true` to `/etc/wsl.conf`, run `wsl --terminate <distro>` from PowerShell, and reopen WSL. Alternatively, run `"$PY" -I -B -m work_memory_runtime.normal_capture serve` in a terminal.
- **Repository routing override warning:** A repo's `opencode.json` with only literal tool settings (`mcp`, `commands`, `instructions`, `permissions`, `skills`, `formatter`, `lsp`) coexists with work memory. Any `model`, `providers`, `agents`, `plugins`, or `{env:...}` substitution disables memory for that checkout.
- **Manual schemas and dedicated launcher:** See `normal-recall/README.md` for every JSON schema and `deployment/Operator-Runbook.md` for the isolated launcher and rollback steps.

## Development and tests

```sh
uv sync --locked
uv run ruff check
uv run ruff format --check
uv run ty check
uv run pytest tests/test_bootstrap.py tests/test_setup_cli.py tests/test_memory_jobs.py tests/test_memory_checkpoints.py tests/test_memory_capture.py tests/test_registration_boundary.py
```

Run the isolated stock OpenCode integration suites against a built wheel:

```sh
WORK_MEMORY_STOCK_OPENCODE="$(command -v opencode)" \
WORK_MEMORY_DEPLOY_PYTHON="/path/to/built/venv/bin/python" \
uv run pytest tests/test_normal_recall.py tests/test_normal_capture_owner.py tests/test_normal_capture_worker.py tests/test_normal_capture.py -k worktree-move
```
