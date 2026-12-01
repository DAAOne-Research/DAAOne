import { fork } from 'node:child_process';
import { performance } from 'node:perf_hooks';

export async function createDemandClientPool(size, init, handleRpc) {
  const workers = [];
  let nextRequestId = 1;
  function call(worker, kind, payload) {
    const id = nextRequestId++;
    return new Promise((resolve, reject) => {
      worker.pending.set(id, { resolve, reject });
      worker.child.send({ id, kind, ...payload }, error => {
        if (!error) return;
        worker.pending.delete(id);
        reject(error);
      });
    });
  }
  try {
    for (let index = 0; index < size; index += 1) {
      const child = fork(new URL('./demand-client-worker.mjs', import.meta.url), [], {
        serialization: 'advanced', stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
      });
      const worker = { child, pending: new Map(), task: null };
      workers.push(worker);
      child.on('error', error => {
        for (const waiter of worker.pending.values()) waiter.reject(error);
        worker.pending.clear();
      });
      child.on('exit', (code, signal) => {
        for (const waiter of worker.pending.values()) {
          waiter.reject(new Error('Client worker exited: code=' + code + ', signal=' + signal));
        }
        worker.pending.clear();
      });
      child.on('message', message => {
        if (message.kind === 'rpc') {
          try {
            const value = handleRpc(message, worker.task);
            child.send({ kind: 'rpc-result', id: message.id, value });
          } catch (error) {
            child.send({ kind: 'rpc-result', id: message.id, error: error.message });
          }
          return;
        }
        if (message.kind !== 'result') return;
        const waiter = worker.pending.get(message.id);
        if (!waiter) return;
        worker.pending.delete(message.id);
        if (message.error) waiter.reject(new Error(message.error));
        else waiter.resolve(message.value);
      });
    }
    await Promise.all(workers.map(worker => call(worker, 'init', init)));
    return {
      async run(count, taskFor, origin, progress) {
        const observations = new Array(count);
        let next = 0;
        let completed = 0;
        await Promise.all(workers.map(async worker => {
          while (next < count) {
            const index = next++;
            worker.task = taskFor(index);
            const serviceStart = performance.now() - origin;
            const value = await call(worker, 'request', worker.task);
            const completion = performance.now() - origin;
            observations[index] = {
              user_index: worker.task.userIndex, arrival_ms: 0,
              service_start_ms: serviceStart, completion_ms: completion,
              arrival_latency_ms: completion, service_ms: value.elapsed_ms, ...value,
            };
            worker.task = null;
            completed += 1;
            if (completed % 100 === 0) progress(completed);
          }
        }));
        return observations;
      },
      async close() {
        await Promise.all(workers.map(worker => new Promise(resolve => {
          if (worker.child.exitCode !== null) { resolve(); return; }
          worker.child.once('exit', resolve);
          worker.child.kill();
        })));
      },
    };
  } catch (error) {
    for (const worker of workers) worker.child.kill();
    throw error;
  }
}
