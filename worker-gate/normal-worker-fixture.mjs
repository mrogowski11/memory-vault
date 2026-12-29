// Synthetic gate fixture. It records native handles and returns a proposal only.
import { writeFile } from 'node:fs/promises';

const action = 'memory_propose';
const agent = 'fixture-memory-writer';
const permissions = [
  { action: '*', resource: '*', effect: 'deny' },
  { action, resource: '*', effect: 'allow' },
];

export default {
  id: 'fixture.normal-memory-worker',
  async setup(ctx) {
    const { work, receipt } = ctx.options;
    const workers = new Map();
    const scheduled = new Set();
    const registrations = [];
    const get = (sessionID) => ctx.session.get({ sessionID });
    let disposed = false;

    async function verify(source) {
      const root = await get(source.rootID);
      const worker = await get(source.workerID);
      if (disposed || root.parentID || root.fork || worker.parentID !== root.id || worker.agent !== agent ||
          root.location.directory !== work || worker.location.directory !== work ||
          root.time.created !== source.rootCreated || worker.time.created !== source.workerCreated ||
          worker.model?.providerID !== root.model?.providerID || worker.model?.id !== root.model?.id ||
          JSON.stringify(worker.permissions) !== JSON.stringify(permissions)) {
        throw new Error('Synthetic worker authority changed');
      }
    }

    registrations.push(await ctx.tool.transform((editor) => editor.add({
      name: action,
      description: 'Return one fictional preference proposal without applying it.',
      options: { codemode: false },
      input: { type: 'object', properties: { statement: { type: 'string' } },
        required: ['statement'], additionalProperties: false },
      output: { type: 'object', properties: {
        status: { type: 'string', enum: ['proposed'] }, rootID: { type: 'string' },
        workerID: { type: 'string' }, statement: { type: 'string' },
      }, required: ['status', 'rootID', 'workerID', 'statement'], additionalProperties: false },
      execute: async (input, { sessionID }) => {
        const source = workers.get(sessionID);
        if (!source || typeof input.statement !== 'string' || input.statement.length > 500) {
          throw new Error('Synthetic registered worker required');
        }
        await verify(source);
        for (const id of [source.rootID, source.workerID]) {
          await ctx.permission.assert({ sessionID: id, action, resources: ['*'] });
        }
        const proposed = { status: 'proposed', rootID: source.rootID, workerID: source.workerID, statement: input.statement };
        return { output: proposed, content: JSON.stringify(proposed) };
      },
    })));

    registrations.push(await ctx.session.hook('context', async (event) => {
      const source = workers.get(event.sessionID);
      if (source) await verify(source);
      else delete event.tools[action];
    }));

    async function analyze(rootID) {
      const root = await get(rootID);
      if (disposed || root.parentID || root.fork || root.location.directory !== work || !root.model) return;
      await ctx.session.wait({ sessionID: rootID });
      const completed = await get(rootID);
      if (disposed || completed.outcome !== 'succeeded' || completed.location.directory !== work ||
          completed.time.created !== root.time.created) return;
      const worker = await ctx.session.create({ parentID: rootID, agent, model: completed.model, permissions });
      const source = { rootID, workerID: worker.id, rootCreated: root.time.created, workerCreated: worker.time.created };
      await verify(source);
      workers.set(worker.id, source);
      await writeFile(receipt, JSON.stringify(source), { mode: 0o600, flag: 'wx' });
      await ctx.session.prompt({ sessionID: worker.id, text: 'FICTIONAL_NORMAL_MEMORY_ANALYSIS' });
    }

    registrations.push(await ctx.session.hook('experimental.idle', (event) => {
      if (scheduled.has(event.sessionID) || workers.has(event.sessionID)) return;
      scheduled.add(event.sessionID);
      // A native idle hook must not wait for a worker or for storage I/O.
      void analyze(event.sessionID).catch((error) => console.warn('Synthetic analysis failed:', error.message));
    }));

    return async () => {
      disposed = true;
      await Promise.allSettled(registrations.map((registration) => registration.dispose()));
    };
  },
};
