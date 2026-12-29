// Native 2.2.5 server glue. No repository options, model administration or display ACK.
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFile, lstat, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, parse } from 'node:path';
import { createInterface } from 'node:readline';

const fail = () => { throw new Error('Protected memory host unavailable'); };
const bytes = (text) => Buffer.byteLength(text, 'utf8');
const rootCapacity = 32;
class AdmissionExpired extends Error {}
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...keys].sort().join(',');

async function privateFile(path, bound) {
  if (typeof path !== 'string' || !isAbsolute(path) || await realpath(path) !== path) fail();
  let current = path;
  while (current !== parse(current).root) {
    if ((await lstat(current)).isSymbolicLink()) fail();
    current = dirname(current);
  }
  const info = await lstat(path);
  if (!info.isFile() || info.uid !== process.getuid() || info.nlink !== 1 ||
      (info.mode & 0o777) !== 0o600 || info.size > bound ||
      ((await lstat(dirname(path))).mode & 0o777) !== 0o700) fail();
  return { raw: await readFile(path), identity: `${info.dev}:${info.ino}` };
}

export async function setupCapture(ctx, normal) {
    let child;
    let launch;
    let stopped = false;
    let disposed = false;
    let activeOwner;
    let descriptorPath;
    let descriptorIdentity;
    let lines;
    const requests = new Map();
    const sources = new Map();
    const roots = new Map();
    const enabled = new Set();
    const unconfirmed = new Set();
    const fenced = new Set();
    const registrations = [];
    const controller = new AbortController();

    function stopCapture() {
      if (stopped) return;
      stopped = true;
      if (!normal || disposed) controller.abort();
      enabled.clear();
      unconfirmed.clear();
      sources.clear();
      roots.clear();
      for (const waiter of requests.values()) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error('Memory scheduler unavailable; durable state retained'));
      }
      requests.clear();
      lines?.close();
      // Destroy instead of flushing a broken pipe. Stream listeners remain attached
      // through close so deferred EPIPE/error events cannot escape this host adapter.
      child?.stdin.destroy();
      child?.stdout.destroy();
      child?.stderr.destroy();
      const closing = child;
      if (closing && closing.exitCode === null && closing.signalCode === null) {
        const timer = setTimeout(() => closing.kill('SIGTERM'), 8000);
        timer.unref();
        closing.once('close', () => clearTimeout(timer));
      }
    }

    function notify(event) {
      if (!child || stopped || !child.stdin.writable) fail();
      const raw = JSON.stringify(event) + '\n';
      if (bytes(raw) > 65536 || child.stdin.writableLength + bytes(raw) > 131072) fail();
      child.stdin.write(raw);
    }

    function call(event) {
      if (requests.size >= 32) fail();
      const request_id = randomUUID();
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          requests.delete(request_id);
          reject(new AdmissionExpired('Bounded memory admission expired'));
        }, 8000);
        requests.set(request_id, { resolve, reject, timer });
        try { notify({ ...event, request_id }); }
        catch (error) { clearTimeout(timer); requests.delete(request_id); reject(error); }
      });
    }

    async function descriptor() {
      const file = await privateFile(descriptorPath, 16384);
      if (descriptorIdentity && descriptorIdentity !== file.identity) fail();
      descriptorIdentity = file.identity;
      const data = JSON.parse(file.raw).data;
      if (!exact(data, ['version', 'endpoint', 'host_token', 'control_token', 'proposal_token']) ||
          data.version !== 1 || typeof data.proposal_token !== 'string' || data.proposal_token.length < 32) fail();
      const endpoint = new URL(data.endpoint);
      if (endpoint.protocol !== 'http:' || endpoint.hostname !== '127.0.0.1' ||
          !endpoint.port || endpoint.pathname !== '/' || endpoint.search || endpoint.hash ||
          endpoint.username || endpoint.password) fail();
      return data;
    }

    async function start() {
      if (normal) {
        const selected = await normal.owner();
        if (activeOwner?.descriptor !== selected.descriptor) {
          if (launch) stopCapture();
          child = undefined;
          launch = undefined;
          descriptorIdentity = undefined;
          stopped = false;
          activeOwner = selected;
        }
      }
      if (stopped || disposed) fail();
      if (launch) return launch;
      const selectedOwner = activeOwner;
      launch = (async () => {
        let interpreter = '/usr/bin/python3.12';
        let command;
        if (normal) {
          interpreter = selectedOwner.python;
          descriptorPath = selectedOwner.descriptor;
          command = ['-I', '-B', '-m', 'work_memory_runtime.background', descriptorPath];
        } else {
          // The protected launcher supplies this location independently of plugin options.
          const base = process.env.OPENCODE_CONFIG_DIR;
          if (typeof base !== 'string' || !isAbsolute(base)) fail();
          const selected = await privateFile(base + '/background-bootstrap.json', 4096);
          const config = JSON.parse(selected.raw);
          if (!exact(config, ['version', 'descriptor', 'scheduler', 'scheduler_sha256']) ||
              config.version !== 1 || !/^[a-f0-9]{64}$/.test(config.scheduler_sha256)) fail();
          const source = await privateFile(config.scheduler, 65536);
          if (createHash('sha256').update(source.raw).digest('hex') !== config.scheduler_sha256) fail();
          descriptorPath = config.descriptor;
          command = ['-I', config.scheduler, descriptorPath];
        }
        await descriptor();
        if (disposed || (normal && activeOwner !== selectedOwner)) fail();
        child = spawn(interpreter, command, {
          stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin' },
        });
        const owned = child;
        const stopOwned = () => { if (child === owned) stopCapture(); };
        child.on('error', stopOwned);
        child.stdin.on('error', stopOwned);
        child.stdout.on('error', stopOwned);
        child.stderr.on('error', stopOwned);
        child.on('exit', stopOwned);
        child.stderr.resume(); // Never forward private errors, paths, evidence or credentials.
        lines = createInterface({ input: child.stdout });
        lines.on('error', stopOwned);
        lines.on('close', stopOwned);
        lines.on('line', (line) => {
          try {
            if (child !== owned || stopped) return;
            if (bytes(line) > 131072) fail();
            const event = JSON.parse(line);
            if (event.event === 'response') {
              const waiter = requests.get(event.request_id);
              if (waiter) {
                clearTimeout(waiter.timer);
                requests.delete(event.request_id);
                waiter.resolve(event);
              }
            } else if (event.event === 'registration') {
              if (sources.size >= 512 || typeof event.worker_id !== 'string' ||
                  typeof event.analysis !== 'string' || typeof event.anchor !== 'string' ||
                  !exact(event.registration, ['parentID', 'location', 'incarnation', 'rootCreated', 'workerCreated'])) fail();
              sources.set(event.worker_id, event);
              // Private installation happens BEFORE prompt admission, never from a tool argument.
              notify({ event: 'registration-ready', worker_id: event.worker_id });
            } else fail();
          } catch { stopOwned(); }
        });
      })().catch((error) => {
        if (normal && activeOwner === selectedOwner) stopCapture();
        throw error;
      });
      return launch;
    }

    async function bootstrap(sessionID) {
      const session = await ctx.session.get({ sessionID });
      if (session.id !== sessionID || session.parentID || (normal && (session.fork || fenced.has(sessionID)))) return false;
      if (normal && !await normal.eligible(session)) return false;
      await start();
      if (!roots.has(sessionID)) {
        if (roots.size >= rootCapacity) fail();
        const boot = call({ event: 'bootstrap', session_id: sessionID }).then((result) => {
          if (result.status !== 'ready') fail();
          unconfirmed.delete(sessionID);
          enabled.add(sessionID);
          return true;
        }).catch((error) => {
          if (normal && roots.get(sessionID) === boot) {
            roots.delete(sessionID);
            // The prompt can proceed before a registered scheduler replies.
            // Keep one completion opportunity; the scheduler must already know the root.
            if (error instanceof AdmissionExpired && unconfirmed.size < rootCapacity) {
              unconfirmed.add(sessionID);
            }
          }
          throw error;
        });
        roots.set(sessionID, boot);
      }
      return roots.get(sessionID);
    }

    async function dispose() {
      disposed = true;
      controller.abort();
      stopCapture();
      await Promise.allSettled(registrations.map((registration) => registration.dispose()));
    }

    async function register(makeRegistration) {
      try {
        registrations.push(await makeRegistration());
      } catch (error) {
        await dispose();
        throw error;
      }
    }

    await register(() => ctx.session.hook('prompt', async (event) => {
      // Missing capture support must not prevent normal prompt admission.
      try { await bootstrap(event.sessionID); } catch { /* capture remains denied */ }
    }));

    await register(() => ctx.session.hook('experimental.idle', (event) => {
      // Current succeeded/idle marker does not exist yet. No service/model/writer await.
      if (enabled.has(event.sessionID) && child && !stopped) {
        try { notify({ event: 'idle', session_id: event.sessionID }); } catch { /* no capture ACK */ }
      }
    }));

    await register(() => ctx.session.hook('compaction', async (event) => {
      const expired = unconfirmed.delete(event.sessionID);
      if (!enabled.has(event.sessionID) && !expired) return;
      if (normal) {
        // The normal provider's pre-loss proof is not attested. Fence new input
        // while allowing OpenCode to compact its own context normally.
        try {
          await fence(event.sessionID);
        } catch {
          enabled.delete(event.sessionID);
          fenced.add(event.sessionID);
        }
        console.warn('Work memory capture stopped in this chat before compaction. Re-enable capture or start a new chat.');
        return;
      }
      if (event.result !== undefined) fail();
      const rows = event.messages.filter((message) => message.id).map((message) => ({
        id: message.id, role: message.role,
        text: typeof message.content === 'string' ? message.content
          : message.content.filter((part) => part.type === 'text').map((part) => part.text).join(''),
      }));
      // Actual native observation authenticates these selectors, never AI JSON/role labels.
      const result = await call({ event: 'preloss', session_id: event.sessionID,
        request_ids: rows.map((row) => row.id), request_messages: rows.map((row) =>
          JSON.stringify({ id: row.id, role: row.role, text: row.text })) });
      if (result.status === 'capture-off') return;
      if (result.status !== 'checkpointed-preloss-input') fail();
      // Deliberately leave ordinary model/system/messages/tools/options/result unchanged.
    }));

    async function fence(sessionID) {
      const host = await descriptor();
      const post = async (path, token, data) => {
        const response = await fetch(new URL(path, host.endpoint), {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(3000),
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify(data),
        });
        if (!response.ok) fail();
        return response.json();
      };
      const observed = await post('/host', host.host_token, { command: 'observe', session_id: sessionID });
      if (observed.status !== 'read-verified') fail();
      const result = await post('/control', host.control_token, { command: 'off', context: observed.context });
      if (result.status !== 'effective') fail();
    }

    async function workerScope(source, worker) {
      const root = await ctx.session.get({ sessionID: source.registration.parentID });
      if (worker.id !== source.worker_id || worker.agent !== (normal ? 'plan' : 'writer') || root.parentID ||
          worker.parentID !== root.id || worker.parentID !== source.registration.parentID ||
          worker.location.directory !== source.registration.location ||
          root.location.directory !== source.registration.location ||
          root.time.created !== source.registration.rootCreated || worker.time.created !== source.registration.workerCreated ||
          JSON.stringify(worker.permissions) !== JSON.stringify([{ action: '*', resource: '*', effect: 'deny' },
            { action: 'memory_propose', resource: '*', effect: 'allow' }])) fail();
      if (normal) {
        const model = root.model ?? [...await ctx.session.context({ sessionID: root.id })].reverse()
          .find((message) => message.type === 'assistant' && !message.error)?.model;
        if (!await normal.eligible(root) || !model || worker.model?.providerID !== model.providerID ||
            worker.model?.id !== model.id || (worker.model?.variant ?? 'default') !== (model.variant ?? 'default')) fail();
      }
      return root;
    }

    if (normal) await register(() => ctx.session.hook('context', async (event) => {
      const source = sources.get(event.sessionID);
      if (!source) {
        delete event.tools.memory_propose;
        return;
      }
      await workerScope(source, await ctx.session.get({ sessionID: event.sessionID }));
      event.system.splice(0, event.system.length, { type: 'text', text: activeOwner.writerSystem });
    }));

    await register(() => ctx.permission.hook('evaluate', (event) => {
      // Memory submission never creates a routine approval popup; ask means unsupported.
      if (event.action === 'memory_propose' && event.effect === 'ask') event.effect = 'deny';
    }));

    await register(() => ctx.tool.transform((editor) => {
      const inputSchema = { type: 'object', properties: {
        destination: { type: 'string' }, content: { type: 'string' },
      }, required: ['destination', 'content'], additionalProperties: false };
      editor.add({
        name: 'memory_propose', description: 'Return one bounded evidenced proposal. Does not save notes or jobs.',
        ...(normal ? { options: { codemode: false } } : {}),
        input: inputSchema,
        output: { type: 'object', properties: {
          status: { type: 'string', enum: ['proposed'] }, sessionID: { type: 'string' },
          parentID: { type: 'string' }, location: { type: 'string' },
          incarnation: { type: 'string' }, proposal: inputSchema,
        }, required: ['status', 'sessionID', 'parentID', 'location', 'incarnation', 'proposal'], additionalProperties: false },
        execute: async (input, actual) => {
          if (!exact(input, ['destination', 'content']) || typeof input.content !== 'string' ||
              !input.content || bytes(input.content) > 8192 || typeof input.destination !== 'string' ||
              bytes(input.destination) > 512) fail();
          const source = sources.get(actual.sessionID);
          if (!source || input.destination !== source.anchor) fail();
          const worker = await ctx.session.get({ sessionID: actual.sessionID });
           const root = await workerScope(source, worker);
          await ctx.permission.assert({ sessionID: worker.id, action: 'memory_propose', resources: [source.anchor] });
          await ctx.permission.assert({ sessionID: root.id, action: 'memory_propose', resources: [source.anchor] });
          const host = await descriptor();
          const response = await fetch(new URL('/proposal', host.endpoint), {
            method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${host.proposal_token}` },
            body: JSON.stringify({ source: source.analysis, destination: input.destination, content: input.content }),
            signal: AbortSignal.any([actual.signal, AbortSignal.timeout(3000)]), redirect: 'error',
          });
          if (!response.ok) fail();
          const raw = await response.text();
          if (bytes(raw) > 16384) fail();
          const proposal = JSON.parse(raw);
          if (!exact(proposal, ['status', 'sessionID', 'parentID', 'location', 'incarnation', 'proposal']) ||
              proposal.status !== 'proposed' || proposal.sessionID !== worker.id ||
              proposal.parentID !== root.id || proposal.location !== source.registration.location ||
              proposal.incarnation !== source.registration.incarnation ||
              !exact(proposal.proposal, ['destination', 'content']) ||
              proposal.proposal.destination !== input.destination || proposal.proposal.content !== input.content) fail();
          return { output: proposal, content: JSON.stringify(proposal) }; // proposal only, no note/job writes
        },
      });
    }));

    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ signal: controller.signal, types: [
          'session.created', 'session.forked', 'session.deleted', 'session.moved',
          'session.execution.succeeded', 'session.execution.failed', 'session.execution.interrupted',
          'session.compaction.ended',
        ] })) {
          const sessionID = event.data.sessionID;
          if (event.type === 'session.created' || event.type === 'session.forked') {
            // New native birth never inherits a cached context or old grant/job.
            roots.delete(sessionID);
            enabled.delete(sessionID);
            unconfirmed.delete(sessionID);
            fenced.delete(sessionID);
            // Prompt hook performs bounded authenticated empty registration before admission.
          } else if (event.type === 'session.execution.succeeded') {
            const expired = unconfirmed.delete(sessionID);
            if ((enabled.has(sessionID) || expired) && child && !stopped) {
              notify({ event: 'succeeded', session_id: sessionID });
            }
          } else if (event.type === 'session.compaction.ended') {
            if (enabled.has(sessionID) && child && !stopped) {
              notify({ event: 'compacted', session_id: sessionID });
            }
          } else if (normal && event.type === 'session.moved') {
            // Re-evaluate eligibility and register a fresh location-bound scope
            // on the next prompt without clearing compaction fencing.
            roots.delete(sessionID);
            enabled.delete(sessionID);
            unconfirmed.delete(sessionID);
          } else {
            unconfirmed.delete(sessionID);
          }
        }
      } catch { stopCapture(); }
    })();

    return dispose;
}

export default { id: 'work-memory-background', setup: (ctx) => setupCapture(ctx) };
