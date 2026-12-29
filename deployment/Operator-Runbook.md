# Work-memory operator runbook

Use the approved private launcher from an assigned checkout. See `README.md` and `normal-recall/README.md` for normal OpenCode setup and safeguards.

## Start and inspect

```sh
opencode-work --check
opencode-work
opencode-work --capture
```

`--check` verifies the selected installed runtime and local setup offline. It does not check activation or contact the provider. A plain launch provides work recall with capture paused. With `--capture`, the launcher checks the independent grant before enabling capture for this launch. It pauses on shutdown. The local-day boundary also pauses capture; start a fresh launch for the new day's grant.

## Start repository-independent work

An operator can register a dedicated standalone work directory in the protected project registry and select that exact root as `work_marker_root` in the protected selection. Approve the resulting selection revision before using it. Start from the registered standalone directory with `opencode-work --work`; other checkouts cannot inherit that launch's marker. A normal launch leaves the standalone directory outside memory scope.

The marker selects work recall and its protected route. Use `opencode-work --work --capture` only when the standalone root is also covered by an independent current capture grant. Startup and later recall still verify the actual session location.

## Check a Jira issue live

From the work profile named in the private Jira approval, run:

```sh
opencode-work --jira-lookup /absolute/private/jira-read.json
```

Ask for the current status of an exact issue key. The tool returns the issue key, summary, status, Jira update time, and the time it checked. If the request fails, treat the current status as unverified. The Jira launch is recall-only, even when the selected work profile has a capture grant. Start normally to disable the Jira tool.

The operator supplies a mode-600 approval under a mode-700 directory outside work checkouts. Its fields are `selection_revision`, `python` (the absolute path to the private interpreter with `mcp-atlassian==0.23.1`), `endpoint` (the approved HTTPS Jira origin), `project` (the Jira project key), `work_project` (the registered work profile key), and `credential_sha256` (the digest of the approved `JIRA_PERSONAL_TOKEN`). Provide the token through the launcher environment. Renew the approval when the selection or token changes.

## Check capture health

From an approved capture checkout, while that launcher is running:

```sh
opencode-work --capture-health
opencode-work --pending-captures
opencode-work --control status --session SESSION_ID
```

Health reports global pause, current application-policy readiness, and the retained count and bytes against each storage limit. `pending_here` counts accepted jobs with remaining files in this checkout. Retained job usage includes completed jobs, and retained checkpoint usage includes inputs that never became jobs. `at_limit` means a count or byte limit is already reached; a large next record can fail earlier. A policy marked `ready` does not override pause or prove that capture is on in a particular chat.

If capacity is low, record the counts and preserve the state for an approved retention plan. Removing a completed job record can also remove a deduplication or evidence reference. Pending jobs are recoverable; an unaccepted turn is not a job.

## Pause, resume, and retry

Copy the selected chat's session ID from the TUI for per-chat controls.

```sh
opencode-work --control off --session SESSION_ID
opencode-work --control pause-all
opencode-work --control resume-all
opencode-work --control on --session SESSION_ID
```

`off` and `pause-all` stop capture while preserving recall, committed notes, and jobs. `resume-all` clears the global pause. Use `on` to re-enable an already registered chat at its latest completed boundary under current authority. It cannot override a global pause or revocation, and it does not backfill disabled turns.

Choose **Pending capture jobs** in the TUI to review one accepted job and confirm retry. The terminal alternative is `opencode-work --retry-capture JOB_ID`. Only the remaining paths covered by the current grant can be written. If the last unsaved daily path belongs to an earlier day, the current day's grant cannot write it.

After an interruption, `remaining` means the ledger has no durable receipt for that file. A file can already contain the saved bytes. If the recorded write intent and exact contents match, an authorized retry records the missing receipt without rewriting the file. If the file matches neither the recorded old nor new bytes, the job stays pending.

## Capture a scoped preference

The current activation must name a dedicated `wiki/concepts/` note as `registry_capture.preference` and include that exact path in `destinations`. The note must already be in that project's `recall_notes`. Use a new note or an existing managed preference note for the same scope. Updates require the original checkout and actor; other checkouts in the profile can recall it. The writer preserves conflicting guidance for review.

Enter the instruction on its own line as the whole user turn:

```text
Remember for future writing in sample-project: Put the verified result first.
Remember for future debugging in sample-project in environment staging: Include the repro command.
```

Supported activities are `email`, `writing`, `debugging`, `review`, and `research`. Use the registered project key and, if specified, the selected environment key. A matching later task can recall the saved guidance with its evidence. A third-party quote or an inferred preference does not provide user confirmation.

## Roll back a release

1. Pause capture, record pending counts, and close the owned work launcher. Keep its ledger and vault in place.
2. Verify the prior release's backup manifest and restore it to a new empty private directory with `verify_backup` and `restore_backup` from the selected runtime's `work_memory_runtime.bootstrap` module. Compare restored file hashes, modes, and any link targets against the manifest. Keep the restoration separate from the live paths.
3. Run the previous pinned interpreter against the restored selection and activation with `-I -B -m work_memory_runtime.deployment RESTORED_SELECTION RESTORED_ACTIVATION --check`. Review current approval separately; a matching backup does not renew an approval.
4. With the approved prior release and current selection verified, switch the launcher atomically while no owner is running. Open it in the protected work checkout with capture paused and check that recall configuration and pending job inspection are available. Keep the verified backup and current ledger so any later capture can resume under current controls.
