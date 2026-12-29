import { request } from 'node:http';
import { fileURLToPath } from 'node:url';
import { CliRenderEvents } from '@opentui/core';
import { jsx } from '@opentui/solid/jsx-runtime';
import { createEffect, createSignal, onCleanup, Show } from 'solid-js';
import { approvedDigest, memoryRpc, overrideNotice } from './index.js';

const literal = (text) => text.replace(/[\p{Cc}\p{Cf}]/gu, (char) => `\\u{${char.codePointAt(0).toString(16)}}`);

const pendingReasons = {
  'awaiting-acceptance': 'waiting for an accepted proposal',
  'not-applied': 'accepted changes not fully applied',
  'proposal-rejected': 'proposal rejected',
  'analysis-failed': 'analysis failed',
  'timed-out': 'capture timed out',
  'registration-denied': 'capture registration was denied',
  'registration-unavailable': 'capture registration could not complete',
};

function outcome(result) {
  switch (result?.status) {
    case 'applied': return `Applied: ${result.paths.map(literal).join(', ')}`;
    case 'no-change': return 'Checked: nothing to save.';
    case 'pending': {
      const pending = `Pending: ${pendingReasons[result.reason] ?? 'capture is pending'}`;
      return result.paths?.length ? `${pending}\nApplied: ${result.paths.map(literal).join(', ')}` : pending;
    }
    case 'waiting': return 'Waiting for a completed turn.';
    case 'off': return 'No capture outcome; capture is off for this chat.';
    default: return 'No verified capture outcome for this chat.';
  }
}

function coverageDetails(coverage) {
  if (!coverage) return '';
  const details = [];
  if (coverage.omitted || coverage.pending) details.push(`Partial: ${coverage.omitted} omitted, ${coverage.pending} pending`);
  if (coverage.read_limited) details.push('Native history read limit reached.');
  return details.join('\n');
}

const captureLabels = {
  inactive: 'Capture inactive',
  on: 'Capture on',
  off: 'Capture off for this chat',
  'needs-on': 'Run /memory-capture-on to resume',
  paused: 'Capture paused',
  blocked: 'Capture policy blocked',
  unavailable: 'Capture unavailable',
};

function statusLabel(state) {
  if (state?.status === 'blocked') return 'Work memory blocked';
  if (state?.status === 'paused') return 'Work memory paused · outside project';
  if (state?.status === 'unavailable') return 'Work memory unavailable';
  if (state?.status !== 'ready') return undefined;
  if (state.capture === 'none') return 'Recall only';
  return `Recall ready · ${captureLabels[state.capture] ?? captureLabels.unavailable}`;
}

function digestRequest(endpoint, payload) {
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const call = request({
      socketPath: endpoint.socketPath, path: '/digest', method: 'POST', agent: false,
      signal: AbortSignal.timeout(5000),
      headers: { Authorization: `Bearer ${endpoint.token}`, 'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body) },
    }, (response) => {
      let text = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => {
        text += chunk;
        if (Buffer.byteLength(text) > 32768) call.destroy(new Error('Digest response exceeds bound'));
      });
      response.on('error', reject);
      response.on('end', () => {
        try { resolve(response.statusCode === 200 ? JSON.parse(text) : undefined); }
        catch (error) { reject(error); }
      });
    });
    call.on('error', reject);
    call.end(body);
  });
}

function dailyDigest(ctx, selected) {
  if (typeof ctx.renderer?.keyInput?.on !== 'function' || typeof ctx.ui.panel?.open !== 'function') {
    return { update() {}, dispose() {} };
  }
  const panel = 'work-memory-digest';
  const renderer = new URL('../background/capture-client/tui.tsx', import.meta.url);
  const endpoint = () => approvedDigest(fileURLToPath(import.meta.url), fileURLToPath(renderer));
  const [display, setDisplay] = createSignal();
  let rows = [];
  let eligible;
  let approvedRun;
  let focused = false;
  let disposed = false;
  let loading = false;
  let nextCheck = 0;
  let generation = 0;
  let observer, remove;

  const chatKey = (chat) => chat && `${chat.id}\0${chat.time.created}\0${chat.location.directory}`;
  const current = () => !disposed && focused && eligible && eligible === chatKey(selected());

  function clear() {
    generation++;
    const previous = display();
    setDisplay(undefined);
    observer?.invalidate();
    if (previous && ctx.ui.panel.current()?.name === panel) ctx.ui.panel.close();
    if (previous && !previous.submitted) {
      void digestRequest(previous.endpoint, { command: 'cancel', transaction: previous.transaction }).catch(() => {});
    }
  }

  async function refresh() {
    if (!observer || !current() || loading || performance.now() < nextCheck) return;
    if (display() && ctx.ui.panel.current()?.name !== panel) clear();
    if (display() || ctx.ui.panel.current()) return;
    const epoch = generation;
    const root = selected()?.id;
    loading = true;
    nextCheck = performance.now() + 30000;
    try {
      const connection = await endpoint();
      if (!connection || connection.run !== approvedRun || !current() || generation !== epoch) return;
      const result = await digestRequest(connection, { command: 'prepare', session_id: root });
      if (result?.status !== 'ready' || typeof result.transaction !== 'string' ||
          typeof result.summary !== 'string' || result.expires_ms !== 5000) return;
      const lines = result.summary.split('\n');
      if (!current() || generation !== epoch || lines.length + 4 > ctx.renderer.height ||
          lines.some((line) => line.length > ctx.renderer.width - 4)) {
        void digestRequest(connection, { command: 'cancel', transaction: result.transaction }).catch(() => {});
        return;
      }
      setDisplay({ root, summary: result.summary, transaction: result.transaction,
        endpoint: connection, expires: performance.now() + result.expires_ms, submitted: false });
      ctx.ui.panel.open(panel, { presentation: 'fullscreen' });
      ctx.renderer.requestRender();
    } catch { /* Display is optional until a current local transaction is verified. */ }
    finally { loading = false; }
  }

  const focus = () => { focused = true; nextCheck = 0; void refresh(); };
  const blur = () => { focused = false; clear(); };
  const interaction = () => { void refresh(); };
  ctx.renderer.on(CliRenderEvents.FOCUS, focus);
  ctx.renderer.on(CliRenderEvents.BLUR, blur);
  ctx.renderer.keyInput.on('keypress', interaction);
  void (async () => {
    try {
      if (!await endpoint() || disposed) return;
      const { FrameDeliveryObserver, registerDigestPanel } = await import(renderer.href);
      if (disposed) return;
      observer = new FrameDeliveryObserver(ctx.renderer, () => {
        const prepared = display();
        if (!prepared || prepared.submitted || !current() ||
            selected()?.id !== prepared.root || performance.now() >= prepared.expires) return undefined;
        return { root: prepared.root, session: prepared.root, summary: prepared.summary,
          generation, rows, connected: true, selected: true };
      }, (event) => {
        const prepared = display();
        if (!prepared || prepared.submitted || event.generation !== generation ||
            event.root !== prepared.root || event.summary !== prepared.summary) return;
        prepared.submitted = true;
        void digestRequest(prepared.endpoint, { command: 'delivered', transaction: prepared.transaction,
          summary: event.summary, frame: event.frameId, delivered_at: event.presentationObservedAt }).catch(() => {});
      });
      remove = registerDigestPanel(ctx, display, (value) => { rows = value; }, () => {});
      void refresh();
    } catch { /* A missing or incompatible terminal verifier cannot acknowledge delivery. */ }
  })();
  return {
    update(chat, run) {
      const key = run ? chatKey(chat) : undefined;
      if (key !== eligible || run !== approvedRun) {
        clear();
        eligible = key;
        approvedRun = run;
        nextCheck = 0;
      }
      void refresh();
    },
    dispose() {
      disposed = true;
      clear();
      ctx.renderer.off(CliRenderEvents.FOCUS, focus);
      ctx.renderer.off(CliRenderEvents.BLUR, blur);
      ctx.renderer.keyInput.off('keypress', interaction);
      remove?.();
      observer?.dispose();
    },
  };
}

export default {
  id: 'work-memory.capture-review',
  setup(ctx) {
    if (typeof ctx.client?.rpc !== 'function' || typeof ctx.ui.slot !== 'function' ||
        typeof ctx.keymap.layer !== 'function') return;
    const memory = ctx.client.rpc(memoryRpc);
    const title = 'Work memory capture review';
    const [captureRevision, setCaptureRevision] = createSignal(0);
    let disposed = false;
    let active;

    function selected() {
      const route = ctx.ui.router.current();
      if (route.type !== 'session' || ctx.data.session.root(route.sessionID) !== route.sessionID ||
          (ctx.ui.tabs.enabled() && !ctx.ui.tabs.list().some((tab) => tab.active && tab.sessionID === route.sessionID))) return;
      return ctx.data.session.get(route.sessionID);
    }

    const digest = dailyDigest(ctx, selected);

    async function changeCapture(action) {
      if (disposed || active) return;
      let current = selected();
      const route = ctx.ui.router.current();
      const home = route.type === 'home';
      const chatAction = action === 'off' || action === 'on';
      if (chatAction && (current?.parentID || current?.fork || (!current && (!home || action !== 'off')))) return;
      const location = current?.location ?? ctx.location;
      const controller = new AbortController();
      active = controller;
      const stillSelected = () => !disposed && !controller.signal.aborted && (home
        ? ctx.ui.router.current().type === 'home' && ctx.location?.directory === location?.directory
        : (!chatAction || (selected()?.id === current.id && selected()?.time.created === current.time.created &&
          selected()?.location.directory === current.location.directory)));
      try {
        const renderer = new URL('../background/capture-client/tui.tsx', import.meta.url);
        const endpoint = await approvedDigest(fileURLToPath(import.meta.url), fileURLToPath(renderer));
        if (!endpoint) throw new Error('Capture controls unavailable');
        const { run } = await memory.captureEndpoint({}, {
          location, signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]),
        });
        if (!stillSelected()) return;
        if (run !== endpoint.run) throw new Error('Current capture owner required');
        const send = async (payload) => {
          const result = await digestRequest(endpoint, { command: 'capture-control', ...payload });
          if (result?.status !== 'effective') throw new Error('Capture control not acknowledged');
        };
        if (chatAction && home) {
          if (!location) throw new Error('Work checkout required');
          await send({ action: 'prepare-off', location: location.directory });
          if (!stillSelected()) return;
          const model = ctx.ui.model.current();
          current = await ctx.client.session.create({ location, ...(model && {
            model: { providerID: model.providerID, id: model.modelID, variant: model.variant },
          }) });
          if (!stillSelected()) return;
        }
        const session = chatAction ? {
          session_id: current.id, location: current.location.directory, created: current.time.created,
        } : {};
        await send({ action, ...session });
        if (!stillSelected()) return;
        if (chatAction && home) ctx.ui.router.navigate({ type: 'session', sessionID: current.id });
        setCaptureRevision((revision) => revision + 1);
        const message = {
          off: 'Capture off for this chat', on: 'Capture resume requested; send the next prompt',
          'pause-all': 'All capture paused', 'resume-all': 'Global capture resumed',
        }[action];
        ctx.ui.toast.show({ message });
      } catch {
        if (stillSelected()) ctx.ui.toast.show({ message: 'Could not change capture. See /memory-review for status.' });
      } finally {
        active = undefined;
      }
    }

    ctx.keymap.layer(() => {
      const current = selected();
      const chat = current && !current.parentID && !current.fork;
      const commands = [
        ['pause-all', 'Pause all capture'], ['resume-all', 'Resume all capture'],
      ];
      if (chat || ctx.ui.router.current().type === 'home') {
        commands.push(['off', 'Turn capture off for this chat', 'memory-capture-off']);
      }
      if (chat) commands.push(['on', 'Turn capture on for this chat', 'memory-capture-on']);
      return { mode: 'global', commands: commands.map(([action, title, slash]) => ({
        id: `work-memory.capture-${action}`, title, group: 'Work memory', bind: false, palette: true,
        ...(slash && { slash: { name: slash } }), run: () => changeCapture(action),
      })) };
    });

    function composerStatus(sessionID) {
      const [state, setState] = createSignal();
      createEffect(() => {
        captureRevision();
        const current = selected();
        setState(undefined);
        if (disposed || current?.id !== sessionID || current.parentID || current.fork) return;
        const created = current.time.created;
        const location = { ...current.location };
        const controller = new AbortController();
        let pending = false;
        const sameChat = () => {
          const latest = selected();
          return !disposed && !controller.signal.aborted && latest?.id === sessionID &&
            latest.time.created === created && latest.location.directory === location.directory;
        };
        async function refresh() {
          if (pending || !sameChat()) return;
          pending = true;
          try {
            const result = await memory.memoryStatus({ sessionID }, {
              location,
              signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]),
            });
            if (sameChat()) {
              setState(result);
              digest.update(current, result.status === 'ready' ? result.digest : undefined);
            }
          } catch {
            if (sameChat()) {
              setState((previous) => statusLabel(previous) ? { status: 'unavailable' } : undefined);
              digest.update(current, undefined);
            }
          } finally {
            pending = false;
          }
        }
        void refresh();
        const timer = setInterval(refresh, 5000);
        onCleanup(() => {
          controller.abort();
          clearInterval(timer);
          digest.update(current, undefined);
        });
      });
      return jsx(Show, {
        get when() { return statusLabel(state()); },
        keyed: true,
        children: (content) => jsx('text', {
          content, height: 1, flexShrink: 0, marginLeft: 3, wrapMode: 'none', truncate: true,
          get fg() {
            const current = state();
            const warning = ['blocked', 'unavailable'].includes(current?.status) ||
              ['blocked', 'unavailable'].includes(current?.capture);
            const muted = ctx.theme.text.muted ?? ctx.theme.text.base;
            return warning ? (ctx.theme.text.feedback?.warning?.muted ?? muted) : muted;
          },
        }),
      });
    }

    async function withCurrentChat(fallback, show) {
      const current = selected();
      if (disposed || active || !current || current.parentID || current.fork) return;
      const sessionID = current.id;
      const created = current.time.created;
      const location = { ...current.location };
      const controller = new AbortController();
      active = controller;
      const sameChat = () => {
        const latest = selected();
        return !disposed && latest?.id === sessionID && latest.time.created === created &&
          latest.location.directory === location.directory;
      };
      try {
        await show({ sessionID, location, sameChat, signal: controller.signal });
      } catch {
        if (sameChat()) ctx.ui.toast.show({ message: fallback });
      } finally {
        active = undefined;
      }
    }

    async function showUnresolved(result, sameChat) {
      const title = 'Unresolved project notes';
      if (!result.notes.length) {
        const message = result.omitted ? `${result.omitted} references omitted by the display limit.` : 'No unresolved project notes.';
        await ctx.ui.dialog.alert({ title, message });
        return;
      }
      const options = result.notes.map((note, index) => ({
        value: String(index),
        title: literal(note.path + (note.selector ? `#${note.selector}` : '')),
        description: `${note.domain}: ${note.status}`,
      }));
      const selected = await ctx.ui.dialog.select({
        title: result.omitted ? `${title} (${result.omitted} more omitted)` : title,
        options,
      });
      if (selected === undefined || !sameChat()) return;
      const note = options[Number(selected)];
      if (note) await ctx.ui.dialog.alert({ title: note.title, message: note.description });
    }

    function showReview() {
      const fallback = 'Capture review is unavailable in this chat.';
      return withCurrentChat(fallback, async ({ sessionID, location, sameChat, signal }) => {
        const request = {
          location,
          signal: AbortSignal.any([signal, AbortSignal.timeout(8000)]),
        };
        const unavailable = () => ({ status: 'unavailable' });
        const [result, unresolved] = await Promise.all([
          memory.inspectCapture({ sessionID }, request).catch(unavailable),
          memory.reviewUnresolved({ sessionID }, request).catch(unavailable),
        ]);
        if (!sameChat()) return;
        if (unresolved.status === 'override') {
          await ctx.ui.dialog.alert({ title, message: overrideNotice });
          return;
        }
        if (result.status !== 'available') {
          if (result.reason === 'approval-changed') {
            await ctx.ui.dialog.alert({ title, message: 'Capture approval changed. The owner must verify the current approval.' });
          } else if (unresolved.status === 'reviewed') await showUnresolved(unresolved, sameChat);
          else await ctx.ui.dialog.alert({ title, message: fallback });
          return;
        }
        const summary = `Global pause: ${result.paused ? 'on' : 'off'} | Policy: ${result.policy}`;
        const latest = outcome(result.latest);
        const notes = unresolved.status === 'reviewed' ? unresolved.notes.length + unresolved.omitted : 0;
        const noteStatus = unresolved.status === 'reviewed'
          ? (notes ? `${notes} unresolved references.` : 'No unresolved project notes.')
          : 'Unresolved notes are unavailable.';
        const details = [summary, latest, coverageDetails(result.coverage), noteStatus].filter(Boolean).join('\n');
        if (!result.jobs.length && !notes) {
          await ctx.ui.dialog.alert({ title, message: `${details}\nNo pending jobs in this checkout.` });
          return;
        }
        const id = await ctx.ui.dialog.select({ title: `${title} · ${summary}`, options: [
          { value: 'current-chat', title: 'Current chat', description: latest.split('\n')[0] },
          ...result.jobs.map((job) => ({
            value: job.job_id, title: `Job ${job.job_id.slice(0, 12)}`,
            description: `${job.saved.length} saved, ${job.remaining.length} remaining`,
          })),
          ...(notes ? [{ value: 'unresolved-notes', title: 'Unresolved project notes', description: noteStatus }] : []),
        ] });
        if (!sameChat()) return;
        if (id === 'current-chat') {
          await ctx.ui.dialog.alert({ title, message: details });
          return;
        }
        if (id === 'unresolved-notes') {
          await showUnresolved(unresolved, sameChat);
          return;
        }
        const job = result.jobs.find((item) => item.job_id === id);
        if (!job) return;
        await ctx.ui.dialog.alert({ title: `Capture job ${job.job_id.slice(0, 12)}`,
          message: `${summary}\nSaved: ${job.saved.map(literal).join(', ') || 'none'}\nRemaining: ${job.remaining.map(literal).join(', ') || 'none'}` });
      });
    }

    function showSearch() {
      const searchTitle = 'Search project memory';
      const fallback = 'Project memory search is unavailable in this chat.';
      const badQuery = 'Enter up to 12 search terms (256 bytes).';
      const messages = {
        'invalid-search-query': badQuery,
        searched: 'No matching notes.',
        override: overrideNotice,
      };
      return withCurrentChat(fallback, async ({ sessionID, location, sameChat, signal }) => {
        const query = (await ctx.ui.dialog.prompt({ title: searchTitle, placeholder: 'Topic or term' }))?.trim();
        if (!query || !sameChat()) return;
        if (new TextEncoder().encode(query).length > 256) {
          await ctx.ui.dialog.alert({ title: searchTitle, message: badQuery });
          return;
        }
        const result = await memory.searchMemory({ sessionID, query }, {
          location,
          signal: AbortSignal.any([signal, AbortSignal.timeout(8000)]),
        });
        if (!sameChat()) return;
        if (result.status !== 'searched' || !result.hits.length) {
          await ctx.ui.dialog.alert({ title: searchTitle, message: messages[result.status] ?? fallback });
          return;
        }
        const citations = result.hits.map((hit) => `${literal(hit.path)}:${hit.start_line}-${hit.end_line}`);
        const id = await ctx.ui.dialog.select({
          title: 'Project memory search results',
          options: citations.map((citation, index) => ({ title: citation, value: String(index) })),
        });
        if (id === undefined || !sameChat()) return;
        const hit = result.hits[Number(id)];
        if (!hit) return;
        const excerpt = hit.excerpt.split('\n').map(literal).join('\n');
        await ctx.ui.dialog.alert({
          title: citations[Number(id)],
          message: excerpt + (hit.truncated ? ' [excerpt shortened]' : ''),
        });
      });
    }

    const remove = ctx.ui.slot({ append: 'session.composer.top', render(input) {
      ctx.keymap.layer(() => ({ mode: 'global', commands: input.sessionID === selected()?.id ? [{
        id: 'work-memory.capture-review', title, group: 'Work memory', bind: false,
        palette: true, slash: { name: 'memory-review' }, run: showReview,
      }, {
        id: 'work-memory.project-search', title: 'Search project memory', group: 'Work memory', bind: false,
        palette: true, slash: { name: 'memory-search' }, run: showSearch,
      }] : [] }));
      return composerStatus(input.sessionID);
    } });
    return () => {
      disposed = true;
      active?.abort();
      digest.dispose();
      remove();
    };
  },
};
