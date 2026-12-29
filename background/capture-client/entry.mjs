// Private startup rendezvous only. No project options, credentials, controls or grants.
import { createReadStream, writeSync } from 'node:fs';
import client, { supportsRuntime } from './tui.tsx';

function descriptor(name) {
  const value = process.env[name];
  if (!/^[0-9]{1,6}$/.test(value ?? '') || Number(value) < 3) {
    throw new Error('Protected memory startup unavailable');
  }
  return Number(value);
}

export default {
  id: 'work-memory-pilot-client',
  async setup(ctx) {
    if (!supportsRuntime(ctx.app.version)) throw new Error('Protected memory startup unavailable');
    const ready = descriptor('WORK_MEMORY_READY_FD');
    const gate = descriptor('WORK_MEMORY_GATE_FD');
    if (ready === gate) throw new Error('Protected memory startup unavailable');
    await new Promise((resolve, reject) => {
      const stream = createReadStream('', { fd: gate, autoClose: false });
      let settled = false;
      const finish = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        stream.destroy();
        if (error) reject(new Error('Protected memory startup unavailable'));
        else resolve();
      };
      const timer = setTimeout(() => finish(true), 25000);
      stream.on('error', () => finish(true));
      stream.on('end', () => finish(true));
      stream.on('data', (chunk) => finish(chunk.length !== 1 || chunk[0] !== 71));
      try { writeSync(ready, Buffer.from('R')); }
      catch { finish(true); }
    });
    return client.setup(ctx);
  },
};
