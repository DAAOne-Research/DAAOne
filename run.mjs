import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const task = process.argv[2] ?? 'help';
const env = {
  ...process.env,
  DA2ONE_PAIRING_WASM: '1',
  DA2ONE_MILLER_VEC: '1',
  DA2ONE_POINT_WASM: '1',
  DA2ONE_EPOCH_WASM: '1',
  DA2ONE_RECONSTRUCT_BATCH: '1',
  DA2ONE_PBB_PRECOMPUTE: '1',
};
delete env.DA2ONE_ALGEBRA_TEST;
const counts = '1,20,40,60,80,100';
const jobs = {
  tokens: ['bench-standard-at.mjs', '--samples', '100', '--warmup', '5',
    '--batch-runs', '5', '--batches', counts, '--schemes', 'da2one,gvrf',
    '--output', 'results/generation.json'],
  issuer: ['bench-issuer-stability.mjs', '--samples', '100', '--warmup', '20',
    '--counts', counts, '--output', 'results/issuer.json'],
  updates: ['bench-control.mjs', '--registered', '50,100,200,400,800,1600',
    '--changes', '1', '--verifiers', '2', '--runs', '3', '--reuse-registered',
    '--output', 'results/updates.json'],
  client: ['bench-client-epoch.mjs', '--runs', '5', '--counts', counts,
    '--warmup-requests', '5', '--output', 'results/client.json'],
  demand: ['bench-control-demand.mjs', '--registered', '1600', '--active', '0.01,0.1,1',
    '--runs', '3', '--verifiers', '2', '--client-workers', '8',
    '--output', 'results/demand.json'],
  opening: ['bench-opening.mjs', '--runs', '10', '--warmup', '1',
    '--output', 'results/opening.json'],
};
const tests = ['baseline.test.mjs', 'crs.test.mjs', 'epoch-authorization.test.mjs',
  'gvrf-control-baseline.test.mjs', 'pairing-wasm.test.mjs'];

function run(args) {
  console.error(`node ${args.join(' ')}`);
  const result = spawnSync(process.execPath, args, {
    cwd: root, env, stdio: 'inherit', windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

if (task === 'test') {
  run(['--test', '--test-concurrency=1', ...tests]);
} else if (task === 'check') {
  mkdirSync(resolve(root, 'results/check'), { recursive: true });
  run(['bench-standard-at.mjs', '--samples', '1', '--warmup', '0',
    '--batch-runs', '1', '--batches', '1', '--schemes', 'da2one,gvrf',
    '--output', 'results/check/tokens.json']);
  run(['bench-control.mjs', '--registered', '3', '--changes', '1', '--verifiers', '2',
    '--runs', '1', '--reuse-registered', '--output', 'results/check/updates.json']);
  run(['bench-client-epoch.mjs', '--runs', '1', '--counts', '1',
    '--warmup-requests', '1', '--output', 'results/check/client.json']);
  run(['bench-control-demand.mjs', '--registered', '3', '--active', '1', '--runs', '1',
    '--verifiers', '2', '--client-workers', '2', '--output', 'results/check/demand.json']);
  run(['bench-issuer-stability.mjs', '--samples', '1', '--warmup', '1',
    '--counts', '1', '--output', 'results/check/issuer.json']);
  run(['bench-opening.mjs', '--runs', '1', '--warmup', '0',
    '--output', 'results/check/opening.json']);
} else if (task === 'all' || Object.hasOwn(jobs, task)) {
  mkdirSync(resolve(root, 'results'), { recursive: true });
  for (const name of task === 'all' ? Object.keys(jobs) : [task]) run(jobs[name]);
} else {
  console.log('Usage: npm run bench -- <tokens|issuer|updates|client|demand|opening|all>');
  console.log('npm test runs correctness tests; npm run check checks each benchmark at a small scale.');
  if (task !== 'help') process.exitCode = 1;
}
