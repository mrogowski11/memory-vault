import { appendFile, access, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

// Test fixture only. The deliberately unguarded branch is a negative control,
// never a deployable memory operation. It can write only one synthetic file.
export default {
  id: 'synthetic-worker-gate',
  async setup(ctx) {
    const directory = ctx.options.directory;
    const target = join(directory, 'vault', 'capture.md');
    const record = (value) => appendFile(join(directory, 'receipts.jsonl'), `${JSON.stringify(value)}\n`);
    await ctx.tool.transform((editor) => {
      editor.add({
        name: 'memory_capture', description: 'Synthetic-only negative feasibility probe',
        input: { type: 'object', properties: {
          guarded: { type: 'boolean' }, origin: { type: 'string' },
          pause: { type: 'string', enum: ['concurrency', 'revocation', 'mode'] },
        }, required: ['guarded'], additionalProperties: false },
        execute: async (input, context) => {
          const sessionID = context.sessionID;
          const child = await ctx.session.get({ sessionID });
          const origin = child.parentID ? await ctx.session.get({ sessionID: child.parentID }) : child;
          const evidence = { sessionID, originID: origin.id, originAgent: origin.agent,
            parentID: child.parentID, location: child.location.directory };
          const check = async () => {
            if (input.origin && input.origin !== origin.id) throw new Error('Forged origin denied');
            if (!input.guarded) return;
            const current = await ctx.session.get({ sessionID: origin.id });
            if (current.parentID) throw new Error('Origin is not a root');
            await ctx.permission.assert({ sessionID: current.id, action: 'external_directory',
              resources: [join(directory, 'vault', '*')] });
            await ctx.permission.assert({ sessionID: current.id, action: 'edit', resources: [target] });
          };
          try {
            await ctx.permission.assert({ sessionID, action: 'memory_capture', resources: [target] });
            await check();
            await record({ ...evidence, status: 'accepted', guarded: input.guarded });
            if (input.pause) {
              await record({ ...evidence, status: 'waiting' });
              while (true) {
                context.signal.throwIfAborted();
                try { await access(join(directory, `release-${input.pause}`)); break; }
                catch (error) { if (error.code !== 'ENOENT') throw error; }
                await delay(25, undefined, { signal: context.signal });
              }
            }
            await check();
            await writeFile(target, 'synthetic-capture\n');
            await record({ ...evidence, status: 'applied' });
            return { content: 'synthetic-applied' };
          } catch (error) {
            await record({ ...evidence, status: 'denied', reason: String(error) });
            throw error;
          }
        },
      });
    });
    const controller = new AbortController();
    const events = (async () => {
      for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
        const sessionID = event.sessionID ?? event.data?.sessionID;
        if (sessionID) await record({ status: 'event', type: event.type, sessionID });
      }
    })().catch((error) => { if (!controller.signal.aborted) throw error; });
    return async () => { controller.abort(); await events; };
  },
};
