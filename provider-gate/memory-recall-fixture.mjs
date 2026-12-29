import { appendFile } from 'node:fs/promises';
import { join } from 'node:path';

// Synthetic read-only recall, not a production memory implementation.
export default {
  id: 'synthetic-memory-recall',
  async setup(ctx) {
    const ledger = join(ctx.options.directory, 'recall-lifecycle.jsonl');
    const record = (value) => appendFile(ledger, `${JSON.stringify(value)}\n`, { mode: 0o600 });
    await ctx.tool.transform((editor) => {
      editor.add({
        name: 'memory_recall', description: 'Recall synthetic read-only fixture memory',
        options: { codemode: false },
        input: { type: 'object', properties: {}, additionalProperties: false },
        execute: async (_input, context) => {
          await ctx.permission.assert({ sessionID: context.sessionID,
            action: 'memory_recall', resources: ['synthetic'] });
          const session = await ctx.session.get({ sessionID: context.sessionID });
          await record({ status: 'recalled', sessionID: session.id,
            parentID: session.parentID, location: session.location.directory });
          return { content: 'SYNTHETIC_WORK_MEMORY_RECALLED_FROM_TOOL' };
        },
      });
    });
    await record({ status: 'loaded', location: ctx.location.directory });
    return async () => { await record({ status: 'unloaded', location: ctx.location.directory }); };
  },
};
