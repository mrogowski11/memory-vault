// Synthetic fixture glue only. No controller/admin operation is a model tool.
import { readFile } from 'node:fs/promises';

export default {
  id: 'synthetic-capture-authority',
  async setup(ctx) {
    const operation = ctx.options.operation ?? 'memory_propose';
    if (!['memory_propose', 'memory_capture'].includes(operation)) throw new Error('Invalid fixture operation');
    // Coupled legacy mode exists ONLY to reproduce the 2026-11-04 negative controls.
    const endpoint = operation === 'memory_capture' ? new URL(ctx.options.brokerURL) : undefined;
    if (endpoint && (endpoint.protocol !== 'http:' || endpoint.hostname !== '127.0.0.1' ||
        !endpoint.port || endpoint.pathname !== '/' || endpoint.search || endpoint.hash ||
        endpoint.username || endpoint.password)) throw new Error('Invalid loopback broker');
    const credential = ctx.options.brokerCredential;
    if (endpoint && (typeof credential !== 'string' || credential.length < 32)) throw new Error('Invalid fixture credential');
    const inputSchema = { type: 'object', properties: {
      destination: { type: 'string' }, content: { type: 'string' },
    }, required: ['destination', 'content'], additionalProperties: false };
    const registered = ctx.options.originRegistry === true;
    await ctx.tool.transform((editor) => {
      editor.add({
        name: operation, description: operation === 'memory_propose'
          ? 'Return one synthetic memory proposal without saving a note'
          : 'Legacy coupled capture negative control',
        input: inputSchema,
        ...(operation === 'memory_propose' ? { output: { type: 'object', properties: {
          status: { type: 'string', enum: ['proposed'] }, sessionID: { type: 'string' },
          parentID: { type: 'string' }, location: { type: 'string' }, proposal: inputSchema,
          ...(registered ? { incarnation: { type: 'string' } } : {}),
        }, required: ['status', 'sessionID', 'parentID', 'location', 'proposal',
          ...(registered ? ['incarnation'] : [])],
        additionalProperties: false } } : {}),
        execute: async (input, context) => {
          // Defense in depth: model fields cannot inject administrative envelope data.
          if (!input || Object.keys(input).sort().join(',') !== 'content,destination' ||
              typeof input.destination !== 'string' || typeof input.content !== 'string') {
            throw new Error('Invalid proposal fields');
          }
          const child = await ctx.session.get({ sessionID: context.sessionID });
          if (!child.parentID || child.id !== context.sessionID || child.agent !== 'writer') {
            throw new Error('Not a registered runtime worker');
          }
          const root = await ctx.session.get({ sessionID: child.parentID });
          if (root.parentID || child.location.directory !== root.location.directory) {
            throw new Error('Invalid runtime ancestry or Location');
          }
          let incarnation;
          if (registered) {
            // Private trusted fixture registration, not model or imported metadata.
            const registry = JSON.parse(await readFile(ctx.options.originRegistryPath, 'utf8'));
            const source = registry[context.sessionID];
            if (!source || source.parentID !== root.id || source.location !== child.location.directory ||
                source.rootCreated !== root.time.created || source.workerCreated !== child.time.created ||
                typeof source.incarnation !== 'string' || source.incarnation.length < 32) {
              throw new Error('Unregistered or changed source incarnation');
            }
            incarnation = source.incarnation;
          }
          await ctx.permission.assert({ sessionID: context.sessionID,
            action: operation, resources: [input.destination] });
          // Native proposal permissions govern SUBMISSION, never broker application.
          await ctx.permission.assert({ sessionID: root.id,
            action: operation, resources: [input.destination] });
          if (!endpoint) {
            if (!input.destination || input.destination.length > 512 ||
                Buffer.byteLength(input.content, 'utf8') > 8192) throw new Error('Invalid proposal size');
            const proposal = { status: 'proposed', sessionID: context.sessionID,
              parentID: root.id, location: child.location.directory,
              ...(registered ? { incarnation } : {}),
              proposal: { destination: input.destination, content: input.content } };
            // No filesystem commit, controller call, grant or binding token here.
            return { output: proposal, content: JSON.stringify(proposal) };
          }
          const response = await fetch(new URL('/apply', endpoint), {
            method: 'POST', headers: { 'Content-Type': 'application/json',
              Authorization: `Bearer ${credential}` },
            body: JSON.stringify({ sessionID: context.sessionID, parentID: root.id,
              location: child.location.directory, proposal: input }),
            signal: AbortSignal.any([context.signal, AbortSignal.timeout(15000)]),
          });
          if (!response.ok) throw new Error(`Capture broker denied: ${response.status}`);
          const result = await response.json();
          if (result.status !== 'applied') throw new Error('Capture remains pending');
          return { content: 'synthetic-applied' };
        },
      });
    });
  },
};
