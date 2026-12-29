# Work recall in normal OpenCode

This plugin adds work memory to ordinary OpenCode. It uses the same installation, settings, accounts, and MCP servers as your other sessions. Recall needs only its private scope approval. Capture needs a separate operator approval and a running capture owner. The existing launcher remains available, including for profiles that require a standalone work marker.

See `../README.md` for automated setup via `uv run memory-vault`, and `../deployment/Operator-Runbook.md` for dedicated launcher controls and release rollback steps.

## Install and remove

1. Install the `work_memory_runtime` wheel in a private Python 3.12 or newer virtual environment. Copy `index.js`, `tui.js`, and `package.json` from this directory into a stable user-owned directory outside all project checkouts.
2. Create `~/.config/opencode-work-memory/normal-recall.json` with mode 600 in the mode-700 parent directory. Set the absolute paths to the installed interpreter, approved work vault, and existing protected project registry. This approval selects recall in the registered work checkouts using your normal provider and account choices. It supplies no capture grant.

   ```json
   {
     "version": 1,
     "python": "/home/example/.local/share/work-memory/venv/bin/python",
     "vault": "/home/example/work-vault",
     "registry": "/home/example/.config/opencode-work-memory/registry.json",
     "environment": "example-work",
     "standalone_root": null
   }
   ```

   Set `standalone_root` to the existing marker-only root if the registry includes one. That directory stays excluded from normal recall. An optional absolute `shared_catalog` selects the existing protected shared knowledge catalog. An optional `personal_roots` list names personal directories where a recalled work chat remains blocked if moved there.

3. Add the absolute plugin directory as one entry in the `plugins` list in your global `opencode.json` or `opencode.jsonc`. Start `opencode` in an approved checkout. To remove it, pause capture first if enabled, then remove that entry. Chats, notes, and accepted capture jobs stay in place.

## When recall stops

- Eligible root chats get prepared memory before model dispatch. Personal and unassigned chats continue without memory. Recall adds no worker or MCP server.
- Verified linked git worktrees of an approved checkout inherit that project's scope automatically, including newly created bug worktrees. Worktree verification checks the two-way git link owned by your user between the worktree `.git` file and the approved checkout's `.git/worktrees/` entry. Routing-override checks still apply to the worktree and its ancestors.
- When repo configuration can override routing, new chats run without memory. The plugin emits a local warning and asks the assistant to show it once. Literal project MCP and command settings can coexist with recall. The plugin treats project agents, plugins, and configurations it cannot safely interpret as possible overrides.
- While loaded, the plugin remembers which chats used recall. Moving a recalled chat into a verified linked git worktree or another checkout of the same project keeps recall active (and capture re-registers fresh at the new location for future turns, preserving `/memory-capture-off`). Moving to another safe directory outside the project pauses recall and capture instead of blocking the chat, and resumes if the chat returns to its original project. Moving to a directory with a repository routing override, `standalone_root`, or any configured `personal_roots` still blocks the chat.
- Pending capture jobs created in a temporary linked worktree remain visible and retryable from the parent checkout even after the worktree is removed.
- Removing or disabling the plugin also removes that move check. Existing chat history can contain past replies based on recalled notes and follows normal OpenCode routing afterward.
- The plugin uses native hook capabilities without pinning the OpenCode executable. The first verified runtime is OpenCode 2.4.4. If the hooks are unavailable, recall does not activate.

## Enable completed-turn capture

Keep the normal recall files in the plugin directory. For capture, also install `background/capture-plugin.mjs` in the sibling `background` directory. Use the same installed wheel and interpreter selected in `normal-recall.json`. Your global `plugins` entry and ordinary providers and MCPs stay as they are.

The operator creates `normal-capture.json` beside `normal-recall.json`, mode 600. For example:

```json
{
  "version": 1,
  "recall_revision": "<sha256 of the approved normal-recall.json>",
  "actor_id": "example-operator",
  "state": "/home/example/.local/state/opencode-work-memory/ledger",
  "service": "/home/example/.local/state/opencode/service.json",
  "auto_resume": true,
  "timezone": "Europe/Warsaw",
  "registry_capture": {
    "project": "example-work",
    "registry_revision": "<sha256 of the approved registry.json>"
  }
}
```

Use the existing approved ledger to preserve accepted jobs. The existing launcher and ordinary capture owner cannot own it at the same time. Use the same approved actor and exact scope for recovery. The optional `timezone` selects an IANA timezone for daily note rollover (defaults to `Europe/Warsaw`). The optional `registry_capture.preference` selects one independently approved note in the project's read scope.

### Start at login

Set `auto_resume` to `true` after approving the selected `registry_capture.project`. The systemd user service waits for the configured ordinary OpenCode daemon and revalidates capture after daemon restarts and midnight in the configured timezone. It never starts or replaces OpenCode. An older ledger already marked paused needs one explicit resume, since older releases did not distinguish shutdown from a manual pause.

After deployment approval, install `deployment/work-memory-capture.service` in `~/.config/systemd/user/`. In the private mode-600 file `~/.config/opencode-work-memory/capture-service.env`, set `WORK_MEMORY_PYTHON` to the same absolute interpreter path as `python` in `normal-recall.json`. Stop any manually running capture owner, then enable the unit:

```sh
systemctl --user daemon-reload
systemctl --user enable --now work-memory-capture.service
```

Use `systemctl --user status work-memory-capture.service` to check the unit. Use ordinary `opencode` as usual. New chats can capture once the owner is ready. If the plugin was loaded before the capture approval existed, use `/reload`. When an existing chat shows **Run /memory-capture-on to resume**, use that command in the same chat. The owner verifies the current chat and starts a fresh registration for future turns. It does not replay earlier turns or reuse the old registration's job permissions.

### Capture controls

In the local Full TUI with the approved renderer sources below, use `/memory-capture-off` and `/memory-capture-on`. From the blank composer, `/memory-capture-off` opens an empty chat with capture already off. Off pauses the chat's pending writes. That job veto persists across restarts. New chats and forks do not inherit the choice. After an observation gap, reopen the same chat and use `/memory-capture-on` to capture future turns. Jobs that were already opted out stay paused if the old registration cannot be verified. The command palette has **Pause all capture** and **Resume all capture**. A manual global pause persists until you resume. Recall and search remain available.

You can also run the owner manually. With `auto_resume` omitted or `false`, it starts paused. `$PY` is the approved interpreter from `normal-recall.json`:

```sh
"$PY" -I -B -m work_memory_runtime.normal_capture serve
```

To confirm the current policy and resume manually, run these from an approved capture checkout:

```sh
"$PY" -I -B -m work_memory_runtime.normal_capture confirm-policy
"$PY" -I -B -m work_memory_runtime.normal_capture resume-all
```

`pause-all`, `health`, `pending`, and `retry --job JOB_ID` use the same command prefix. `status`, `off`, and `on` require `--session SESSION_ID`. Stopping the owner pauses capture and leaves OpenCode running. Accepted jobs stay available for explicit retry under their current grant. OpenCode can deliver its normal linked-worker completion notice to the chat; retry does not run analysis again.

Without `auto_resume`, `serve` follows the shared OpenCode service for the current local day and waits up to 60 seconds for a replacement daemon. Each reattachment starts paused. With `auto_resume`, the owner keeps waiting and switches the daily destination at midnight in the configured timezone. Chats under continuous observation keep their capture choice. A changed registration or listener on the same process cannot reattach under the old binding. Missing approval, routing overrides, and unverified application policy block capture. If the approval revision changes, confirm the policy and resume explicitly.

Use `serve --no-follow-service` for a single attachment.

Capture applies to verified completed turns. It stops in a chat before an unattested compaction rather than treating a summary as original evidence. OpenCode can still compact normally. Re-enable capture after the boundary or start a new chat. If the ordinary provider or native proposal permission cannot support the verified worker, the capture stays pending.

If a chat uses the default agent without an explicit selection, capture checks the completed turn's native agent and admits it only if it ran as Plan or Build.

Daily entries preserve unambiguous HTTPS issue links from the captured user input when the activity mentions the same issue key. The link is a reference to the supplied ticket, not a live tracker check.

### Automatic articles

To approve routine article capture for a registered project, create its `wiki/concepts/<project-key>/` directory and set `memory.article_directory` in the protected registry to that exact vault-relative path. Approve the updated registry revision in `registry_capture` and restart the capture owner. The new owner starts paused. Set up the directory and approve the scope once; normal article saves do not require per-article prompts.

An eligible completed turn can save reusable work knowledge as a standalone article. The worker proposes a stable title and short excerpts. The controller verifies those excerpts in the retained checkpoint, retains source links, records version or environment scope, and labels the finding provisional. It applies the article through the same recoverable job ledger as a daily entry. It can add a managed section to an ordinary existing article in the directory, preserving its frontmatter and human text. Protected files, typed preference and state notes, ambiguous title collisions, and edited managed sections stay out of automated updates. Preference changes under this option require an explicit user directive.

Scoped recall and `/memory-search` find articles in the approved project directory. Review the actual Markdown changes in Git when ready. In a tool-heavy turn, the worker can use short visible source excerpts, including complete trailing paragraphs from an oversized reply. Coverage still reports the omitted material. Articles use the existing 8 KiB publication bound.

When a completed turn is too large for the analysis prompt, capture checks bounded batches of visible text. Tool bodies and text that cannot fit a batch are omitted and cannot support verified claims. Use `status --session SESSION_ID` to see omitted evidence and remaining batches.

## Review capture in the TUI

From a chat in an approved work checkout, run `/memory-review` or select **Work memory capture review** in the command palette. In a capture checkout, the view shows global pause, policy readiness, the latest verified chat outcome, and pending jobs. Select a job to see its saved and remaining paths. After an owner restart, older jobs are still listed even if the current owner cannot verify the chat's outcome. Review is read-only and works while the owner is paused. Use the operator commands above to resume or retry.

**Unresolved project notes** lists scoped pending, provisional, and disputed references without exposing note bodies. This part of `/memory-review` also works in approved recall-only checkouts and when the capture owner is unavailable. The list is limited to 20 references and reports omissions. Opening it does not mark anything delivered or resolved.

### Automatic daily review

To approve automatic review and palette capture controls in the local Full TUI, install `background/capture-client/tui.tsx` beside the already installed `background/capture-plugin.mjs` (under `capture-client/`). Keep both the normal TUI file and this renderer outside the vault and registered checkouts, in private mode-700 directories with mode-600 files. Add `digest` to the protected `normal-capture.json`, using each installed file's actual SHA-256:

```json
"digest": {
  "tui": { "path": "/home/example/work-memory/normal-recall/tui.js", "revision": "<sha256>" },
  "renderer": { "path": "/home/example/work-memory/background/capture-client/tui.tsx", "revision": "<sha256>" }
}
```

Restart the capture owner to recognize the approval, then open a fresh chat in the approved capture checkout. The digest can display while capture is paused. A focused local Full TUI using the current OpenCode executable can prepare the scoped digest through the private Unix socket. The owner records delivery only after the renderer verifies the complete terminal write. It suppresses an unchanged digest for the current local date. A too-small or unverified terminal, SSH, and terminal multiplexers may prevent delivery; `/memory-review` remains available. The digest does not make a model call or write work notes. This feature creates no new scope or capture grant.

## Capture compatibility

`tests/test_normal_capture_worker.py` checks the same native service configuration model with a fictional provider and MCP. The linked worker gets explicit session rules before its first prompt. It sees only the proposal tool, while the main chat retains its usual tools and completes another turn during analysis. Changing the worker's submission permission or moving the main chat before the proposal prevents a successful submission.

`tests/test_normal_capture_owner.py` attaches the capture owner to an already-running OpenCode service while an unrelated protected process is present. Before sending authorization or work data, the owner verifies that the selected daemon accepted that exact loopback connection. It does not need access to the systemd user manager's descriptors. The test also recovers an accepted job after restarting the owner without another model call.

`tests/test_normal_capture.py` runs the installed owner and scheduler through ordinary OpenCode, including durable acceptance and explicit retry after an interrupted owner.
