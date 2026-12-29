import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, realpath, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

export const overrideNotice = 'Work memory is off because this repo can override model or provider routing.';
const movedNotice = 'Work memory blocked this chat after its work scope changed. Return it to an approved checkout or start a new chat.';

const paths = { type: 'array', maxItems: 5, items: { type: 'string', maxLength: 1024 } };
const sessionID = { type: 'string', minLength: 1, maxLength: 256 };
const captureModes = ['inactive', 'on', 'off', 'paused', 'blocked', 'needs-on'];
class CaptureApprovalChanged extends Error {}

export const memoryRpc = {
  id: 'work-memory.normal-recall',
  methods: {
    captureEndpoint: {
      input: { type: 'object', additionalProperties: false },
      output: { type: 'object', properties: { run: { type: 'string', maxLength: 64 } }, additionalProperties: false },
    },
    memoryStatus: {
      input: { type: 'object', properties: { sessionID },
        required: ['sessionID'], additionalProperties: false },
      output: { type: 'object', properties: {
        status: { enum: ['hidden', 'ready', 'paused', 'blocked', 'unavailable'] },
        capture: { enum: ['none', 'unavailable', ...captureModes] }, digest: { type: 'string', maxLength: 64 },
      }, required: ['status'], additionalProperties: false },
    },
    inspectCapture: {
      input: { type: 'object', properties: { sessionID },
        required: ['sessionID'], additionalProperties: false },
      output: { type: 'object', properties: {
        status: { enum: ['available', 'unavailable'] }, paused: { type: 'boolean' },
        policy: { enum: ['ready', 'blocked'] },
        reason: { enum: ['approval-changed'] },
        latest: { type: 'object', properties: {
          status: { enum: ['off', 'waiting', 'no-change', 'pending', 'applied'] },
          paths,
          reason: { enum: ['awaiting-acceptance', 'not-applied', 'proposal-rejected', 'analysis-failed', 'timed-out',
            'registration-denied', 'registration-unavailable'] },
        }, required: ['status'], additionalProperties: false },
        coverage: { type: 'object', properties: {
          omitted: { type: 'integer', minimum: 0 }, pending: { type: 'integer', minimum: 0 },
          read_limited: { type: 'boolean' },
        }, required: ['omitted', 'pending', 'read_limited'], additionalProperties: false },
        jobs: { type: 'array', maxItems: 128, items: { type: 'object', properties: {
          job_id: { type: 'string', minLength: 64, maxLength: 64 }, saved: paths, remaining: paths,
        }, required: ['job_id', 'saved', 'remaining'], additionalProperties: false } },
      }, required: ['status'], additionalProperties: false },
    },
    searchMemory: {
      input: { type: 'object', properties: { sessionID, query: { type: 'string', maxLength: 256 } },
        required: ['sessionID', 'query'], additionalProperties: false },
      output: { type: 'object', properties: {
        status: { enum: ['searched', 'invalid-search-query', 'override', 'unavailable'] },
        hits: { type: 'array', maxItems: 5, items: { type: 'object', properties: {
          path: { type: 'string', maxLength: 1024 }, start_line: { type: 'integer', minimum: 1 },
          end_line: { type: 'integer', minimum: 1 }, revision: { type: 'string', minLength: 64, maxLength: 64 },
          excerpt: { type: 'string', maxLength: 640 }, truncated: { type: 'boolean' },
        }, required: ['path', 'start_line', 'end_line', 'revision', 'excerpt', 'truncated'], additionalProperties: false } },
      }, required: ['status'], additionalProperties: false },
    },
    reviewUnresolved: {
      input: { type: 'object', properties: { sessionID },
        required: ['sessionID'], additionalProperties: false },
      output: { type: 'object', properties: {
        status: { enum: ['reviewed', 'override', 'unavailable'] },
        omitted: { type: 'integer', minimum: 0 },
        notes: { type: 'array', maxItems: 20, items: { type: 'object', properties: {
          path: { type: 'string', maxLength: 256 }, selector: { type: 'string', maxLength: 128 },
          domain: { enum: ['preference', 'observation', 'project'] },
          status: { enum: ['pending', 'provisional', 'disputed'] },
        }, required: ['path', 'selector', 'domain', 'status'], additionalProperties: false } },
      }, required: ['status'], additionalProperties: false },
    },
  },
};

async function privateApproval(control, limit = 16384) {
  if (await realpath(control) !== control) throw new Error('Private work-memory approval required');
  const parent = await stat(dirname(control));
  const file = await open(control, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (parent.uid !== process.getuid() || (parent.mode & 0o777) !== 0o700 ||
        !info.isFile() || info.uid !== process.getuid() || info.nlink !== 1 ||
        (info.mode & 0o777) !== 0o600 || info.size > limit) throw new Error('Invalid approval file');
    const bytes = Buffer.alloc(info.size + 1);
    const { bytesRead } = await file.read(bytes);
    if (bytesRead !== info.size) throw new Error('Approval changed');
    return bytes.subarray(0, bytesRead);
  } finally {
    await file.close();
  }
}

export async function approvedDigest(tui, renderer) {
  const directory = join(homedir(), '.config/opencode-work-memory');
  const approval = await privateApproval(join(directory, 'normal-capture.json'));
  const { digest, state, recall_revision } = JSON.parse(approval);
  const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
  if (!digest || typeof state !== 'string' || !isAbsolute(state) || resolve(state) !== state ||
      hash(await privateApproval(join(directory, 'normal-recall.json'))) !== recall_revision) return;
  for (const [name, path] of [['tui', tui], ['renderer', renderer]]) {
    const approved = digest[name];
    if (approved?.path !== path || hash(await privateApproval(path, 131072)) !== approved.revision) return;
  }
  const { data: owner } = JSON.parse(await privateApproval(join(state, 'normal-capture-owner.json')));
  if (owner.approval_revision !== hash(approval) || !/^normal-capture-[a-zA-Z0-9_]{8}$/.test(owner.run)) return;
  const run = join(state, owner.run);
  const { data } = JSON.parse(await privateApproval(join(run, 'digest-ingress.json')));
  if (data.version !== 1 || data.socket !== join(run, 'digest.sock') ||
      !/^[a-zA-Z0-9_-]{43}$/.test(data.token)) return;
  if (await realpath(data.socket) !== data.socket) return;
  const socket = await stat(data.socket);
  if (!socket.isSocket() || socket.uid !== process.getuid() || (socket.mode & 0o777) !== 0o600) return;
  return { socketPath: data.socket, token: data.token, run: owner.run };
}

async function approvedPython(control) {
  const { python } = JSON.parse(await privateApproval(control));
  if (typeof python !== 'string' || !isAbsolute(python) || resolve(python) !== python) {
    throw new Error('Private work-memory interpreter required');
  }
  return python;
}

export default {
  id: memoryRpc.id,
  async setup(ctx) {
    // A repository's plugin options cannot redirect the helper or the vault.
    const control = join(homedir(), '.config/opencode-work-memory/normal-recall.json');
    const captureControl = join(dirname(control), 'normal-capture.json');
    const children = new Set();
    const registrations = [];
    const previous = new Map();
    const warned = new Set();
    let disposed = false;
    let disposeCapture;

    async function owner(requireUnpaused = true, scope) {
      let approval;
      try {
        approval = await privateApproval(captureControl);
      } catch (error) {
        if (scope !== undefined && error?.code === 'ENOENT') return null;
        throw error;
      }
      const { state, recall_revision, registry_capture, digest: digestApproval } = JSON.parse(approval);
      const digest = (raw) => createHash('sha256').update(raw).digest('hex');
      const recallApproval = await privateApproval(control);
      if (digest(recallApproval) !== recall_revision) throw new CaptureApprovalChanged();
      if (typeof state !== 'string' || !isAbsolute(state) || resolve(state) !== state) {
        throw new Error('Current private capture approval required');
      }
      if (scope !== undefined) {
        const { vault } = JSON.parse(recallApproval);
        const project = registry_capture?.project;
        if (typeof vault !== 'string' || typeof project !== 'string' || !project) {
          throw new Error('Current capture scope required');
        }
        if (digest(`${vault}\0${project}`) !== scope) return null;
      }
      const { data } = JSON.parse(await privateApproval(join(state, 'normal-capture-owner.json')));
      if (data.approval_revision !== digest(approval)) throw new CaptureApprovalChanged();
      if (data.version !== 1 || data.native_pid !== process.pid ||
          !/^normal-capture-[a-zA-Z0-9_]{8}$/.test(data.run) || !/^[a-f0-9]{64}$/.test(data.scope) ||
          typeof data.writer_system !== 'string' || !data.writer_system) {
        throw new Error('Current capture owner for this OpenCode process required');
      }
      if (requireUnpaused) {
        const { data: stateControl } = JSON.parse(await privateApproval(join(state, 'controller.json'), 16 * 1024 ** 2));
        if (stateControl.paused !== false || stateControl.ready !== true || stateControl.allowed !== true) {
          throw new Error('Capture is paused or the policy is not confirmed');
        }
      }
      return { descriptor: join(state, data.run, 'service-ingress.json'),
        python: await approvedPython(control), scope: data.scope, writerSystem: data.writer_system,
        digest: digestApproval === undefined ? undefined : data.run };
    }

    async function inspect(location, request = { prompt: null, previous: null }) {
      try {
        const python = await approvedPython(control);
        const explicit = process.env.OPENCODE_CONFIG;
        const input = JSON.stringify({ location, explicit: explicit ? resolve(explicit) : null, ...request });
        if (disposed || Buffer.byteLength(input) > 131072 || children.size >= 16) return null;
        return await new Promise((done) => {
          const child = spawn(python, ['-I', '-B', '-m', 'work_memory_runtime.normal_recall', control], {
            cwd: '/', env: { LANG: 'C.UTF-8' }, stdio: ['pipe', 'pipe', 'ignore'],
          });
          children.add(child);
          const chunks = [];
          let size = 0;
          const stop = () => child.kill('SIGKILL');
          const timer = setTimeout(stop, 5000);
          child.once('error', () => done(null));
          child.stdin.on('error', stop);
          child.stdout.on('data', (chunk) => {
            size += chunk.length;
            if (size > 2097152) stop();
            else chunks.push(chunk);
          });
          child.once('close', (code) => {
            clearTimeout(timer);
            children.delete(child);
            try {
              done(code === 0 && size <= 2097152 && !disposed
                ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null);
            } catch {
              done(null);
            }
          });
          child.stdin.end(input);
        });
      } catch {
        return null;
      }
    }

    const stamp = (id) => 'recalled/' + id;
    const session = (id) => ctx.session.get({ sessionID: id });

    async function readRoot(sessionID) {
      const root = await session(sessionID);
      if (root.id === sessionID && !root.parentID && !root.fork &&
          root.location.directory === ctx.location.directory) return root;
    }

    async function captureQuery(selected, command, location, sessionID, signal) {
      const { data } = JSON.parse(await privateApproval(selected.descriptor));
      if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(data.endpoint) ||
          typeof data.control_token !== 'string' || data.control_token.length < 32) return null;
      const reply = await fetch(`${data.endpoint}/control`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
        headers: { Authorization: `Bearer ${data.control_token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ command, location, session_id: sessionID }),
      });
      return reply.ok ? reply.json() : null;
    }

    async function captureEndpoint() {
      try {
        const selected = await owner(false);
        return selected.digest ? { run: selected.digest } : {};
      } catch {
        return {};
      }
    }

    async function prepareChatPrompt(selected, sessionID) {
      const { data } = JSON.parse(await privateApproval(selected.descriptor));
      if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(data.endpoint) ||
          typeof data.host_token !== 'string' || data.host_token.length < 32) return false;
      const reply = await fetch(`${data.endpoint}/host`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(3000),
        headers: { Authorization: `Bearer ${data.host_token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'prepare-chat-prompt', session_id: sessionID }),
      });
      return reply.ok && (await reply.json()).status === 'ready';
    }

    async function inspectCapture({ sessionID }, { signal }) {
      const unavailable = { status: 'unavailable' };
      try {
        const current = await readRoot(sessionID);
        if (!current) return unavailable;
        const location = current.location.directory;
        const selected = await owner(false);
        const scope = await inspect(location);
        if (scope?.status !== 'ready' || scope.scope !== selected.scope) return unavailable;
        const result = await captureQuery(selected, 'capture-review', location, sessionID, signal);
        if (!result) return unavailable;
        const latestScope = await inspect(location);
        const latest = await readRoot(sessionID);
        const stillSelected = await owner(false);
        if (disposed || !latest || latest.time.created !== current.time.created ||
            latestScope?.status !== 'ready' || latestScope.scope !== selected.scope ||
            stillSelected.descriptor !== selected.descriptor || result.status !== 'available' ||
            typeof result.paused !== 'boolean' || !['ready', 'blocked'].includes(result.policy) ||
            !Array.isArray(result.jobs) || result.jobs.length > 128 ||
            result.jobs.some((job) => !/^[a-f0-9]{64}$/.test(job?.job_id))) return unavailable;
        return result;
      } catch (error) {
        return error instanceof CaptureApprovalChanged ? { ...unavailable, reason: 'approval-changed' } : unavailable;
      }
    }

    async function recordedScope(current) {
      let id = current.id;
      for (let depth = 0; depth < 16; depth++) {
        const scope = await ctx.storage.get(stamp(id));
        if (typeof scope === 'string') return scope;
        current ??= await session(id).catch(() => null);
        id = current?.fork?.sessionID ?? current?.parentID;
        if (!id) return;
        current = null;
      }
    }

    async function captureMode(scope, location, sessionID, signal) {
      try {
        const selected = await owner(false, scope);
        if (!selected) return { capture: 'none' };
        const result = await captureQuery(selected, 'capture-status', location, sessionID, signal);
        const latest = await owner(false, scope);
        if (latest?.descriptor === selected.descriptor && captureModes.includes(result?.status)) {
          return { capture: result.status, ...(selected.digest ? { digest: selected.digest } : {}) };
        }
      } catch (error) {
        if (error instanceof CaptureApprovalChanged) return { capture: 'blocked' };
      }
      return { capture: 'unavailable' };
    }

    async function memoryStatus({ sessionID }, { signal }) {
      const hidden = { status: 'hidden' };
      try {
        const current = await readRoot(sessionID);
        if (!current || signal.aborted || disposed) return hidden;
        const location = current.location.directory;
        const expected = await recordedScope(current);
        const checked = await inspect(
          location,
          expected === undefined ? undefined : { prompt: null, previous: null, expected_scope: expected },
        );
        if (!checked || checked.status === 'unavailable') {
          return expected === undefined ? hidden : { status: 'unavailable' };
        }
        if (checked.status === 'paused-outside-scope') {
          return { status: 'paused' };
        }
        if (checked.status === 'override' || checked.status === 'blocked' ||
            (expected !== undefined && checked.scope !== expected)) {
          return { status: 'blocked' };
        }
        if (checked.status !== 'ready') return hidden;
        const capture = await captureMode(checked.scope, location, sessionID, signal);
        const latest = await readRoot(sessionID);
        if (!latest || latest.time.created !== current.time.created || signal.aborted || disposed) return hidden;
        const scope = await recordedScope(latest);
        if (scope !== undefined && scope !== checked.scope) return { status: 'blocked' };
        return { status: 'ready', ...capture };
      } catch {
        return hidden;
      }
    }

    async function readScoped(sessionID, request, signal) {
      const unavailable = { status: 'unavailable' };
      try {
        const current = await readRoot(sessionID);
        if (!current || signal.aborted) return unavailable;
        const location = current.location.directory;
        const expected = await recordedScope(current);
        const result = await inspect(location, { ...request, expected_scope: expected ?? null });
        if (result?.status === 'override') return { status: 'override' };
        if (!/^[a-f0-9]{64}$/.test(result?.scope)) return unavailable;
        const checked = await inspect(location);
        const latest = await readRoot(sessionID);
        const stampNow = latest && await recordedScope(latest);
        if (disposed || signal.aborted || !latest || latest.time.created !== current.time.created ||
            checked?.status !== 'ready' || checked.scope !== result.scope ||
            (stampNow !== undefined && stampNow !== result.scope)) return unavailable;
        return result;
      } catch {
        return unavailable;
      }
    }

    async function searchMemory({ sessionID, query }, { signal }) {
      const result = await readScoped(sessionID, { query }, signal);
      if (result.status === 'searched') return { status: 'searched', hits: result.hits };
      if (['invalid-search-query', 'override'].includes(result.status)) return { status: result.status };
      return { status: 'unavailable' };
    }

    async function reviewUnresolved({ sessionID }, { signal }) {
      const result = await readScoped(sessionID, { review_unresolved: true }, signal);
      if (result.status === 'reviewed') return { status: 'reviewed', notes: result.notes, omitted: result.omitted };
      return { status: result.status === 'override' ? 'override' : 'unavailable' };
    }

    async function guard(event) {
      const current = await session(event.sessionID).catch(() => null);
      if (!current) return;
      const scope = await recordedScope(current).catch(() => undefined);
      if (scope === undefined) return;
      const checked = await inspect(current.location.directory, {
        prompt: null, previous: null, expected_scope: scope,
      });
      if (checked?.status === 'override') throw new Error(`${overrideNotice} Start a fresh chat here.`);
      if (checked?.status === 'paused-outside-scope') return;
      if (checked?.status !== 'ready' || checked.scope !== scope) throw new Error(movedNotice);
    }

    async function recall(event) {
      try {
        const current = await session(event.sessionID);
        if (current.parentID) return;
        const message = [...event.messages].reverse().find((item) => item.role === 'user');
        if (!Array.isArray(message?.content)) return;
        const prompt = message.content.filter((part) => part.type === 'text').map((part) => part.text).join('\n');
        const result = await inspect(current.location.directory, { prompt, previous: previous.get(current.id) ?? null });
        if (result?.status === 'override' && !warned.has(current.id)) {
          warned.add(current.id);
          if (warned.size > 256) warned.delete(warned.values().next().value);
          console.warn(overrideNotice);
          event.system.push({ type: 'text', text: `${overrideNotice} Mention this briefly, then continue normally.` });
        }
        if (result?.status !== 'ok' || typeof result.packet !== 'string' || !result.packet ||
            !/^[a-f0-9]{64}$/.test(result.scope)) return;
        const original = await recordedScope(current);
        if (original !== undefined && original !== result.scope) return;
        if (original === undefined) await ctx.storage.set(stamp(current.id), result.scope);
        if (disposed || (await session(current.id)).location.directory !== current.location.directory) return;
        if (previous.size >= 128 && !previous.has(current.id)) previous.delete(previous.keys().next().value);
        previous.set(current.id, result.request);
        event.system.push({ type: 'text', text: result.packet });
      } catch {
        // The ordinary application can continue when recall itself is unavailable.
      }
    }

    async function dispose() {
      disposed = true;
      for (const child of children) child.kill('SIGKILL');
      await Promise.allSettled(registrations.map((registration) => registration.dispose()));
      await disposeCapture?.();
    }

    try {
      if (typeof ctx.storage?.get !== 'function' || typeof ctx.storage?.set !== 'function' ||
          typeof ctx.session?.get !== 'function' || typeof ctx.session?.hook !== 'function') return;
      for (const hook of ['experimental.model.resolve', 'http.request', 'experimental.ws.send']) {
        registrations.push(await ctx.session.hook(hook, guard));
      }
      registrations.push(await ctx.session.hook('context', recall));
      if (typeof ctx.rpc?.register === 'function') {
        try {
          registrations.push(await ctx.rpc.register(memoryRpc, { captureEndpoint, memoryStatus, inspectCapture, searchMemory, reviewUnresolved }));
        } catch { /* TUI memory commands require the native RPC shape. */ }
      }
      try {
        await privateApproval(captureControl);
        const { setupCapture } = await import('../background/capture-plugin.mjs');
        disposeCapture = await setupCapture(ctx, {
          owner,
          eligible: async (current) => {
            const checked = await inspect(current.location.directory);
            const selected = await owner();
            const original = await recordedScope(current).catch(() => undefined);
            if (original !== undefined && original !== checked?.scope) return false;
            return checked?.status === 'ready' && checked.scope === selected.scope &&
              await prepareChatPrompt(selected, current.id);
          },
        });
      } catch (error) {
        if (error?.code !== 'ENOENT') console.warn('Work memory capture is unavailable.');
      }
      return dispose;
    } catch {
      await dispose();
      console.warn('Work memory is off because the OpenCode plugin hooks are unavailable.');
    }
  },
};
