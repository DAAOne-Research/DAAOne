import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { summarizeTransition } from './control-statistics.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const task = process.argv[2] ?? 'help';
const check = task === 'check';
const out = check ? 'results/check' : 'results';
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
const counts = check ? '1' : '1,20,40,60,80,100';

function run(args) {
  console.error(`node ${args.join(' ')}`);
  const result = spawnSync(process.execPath, args, {
    cwd: root, env, stdio: 'inherit', windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

function readJson(path) {
  return JSON.parse(readFileSync(resolve(root, path), 'utf8'));
}

function writeCombined(name, report) {
  const path = resolve(root, out, name);
  writeFileSync(path + '.tmp', JSON.stringify(report, null, 2) + '\n');
  renameSync(path + '.tmp', path);
}

function collectUpdates() {
  const plan = readJson('measurements/eager/plan.json');
  const blocks = check ? [0, 1].map(start => ({
    m: 3, start, count: 1, order: plan.blocks[0].order, filename: `eager-m3-r${start + 1}.json`,
  })) : plan.blocks;
  mkdirSync(resolve(root, out, 'eager'), { recursive: true });
  const bySize = new Map();
  let header;
  for (const { m, start, count, order, filename } of blocks) {
    const file = `${out}/eager/${filename}`;
    run(['bench-control.mjs', '--registered', String(m), '--changes', '1', '--verifiers', '2',
      '--runs', String(count), '--policy-rounds', '3', '--schemes', order.join(','),
      '--reuse-registered', '--output', file]);
    const { cases, ...metadata } = readJson(file);
    assert.equal(metadata.config.policy_tags, 24);
    assert.equal(cases.length, 1);
    assert.equal(cases[0].registered, m);
    header ??= metadata;
    const schemes = bySize.get(m) ?? Object.fromEntries(order.map(name => [name, []]));
    for (const name of order) {
      const { samples } = cases[0].schemes[name];
      assert.equal(samples.length, count);
      assert.equal(schemes[name].length, start);
      schemes[name].push(...samples);
    }
    bySize.set(m, schemes);
  }
  const cases = [...bySize].map(([registered, schemeSamples]) => ({
    registered, changed: 1, schemes: Object.fromEntries(Object.entries(schemeSamples).map(([scheme, samples]) => {
      const target = check ? 2 : plan.independent_runs_per_scheme_by_population[registered];
      assert.equal(samples.length, target);
      return [scheme, { suspend: summarizeTransition(samples, 'suspend'),
        restore: summarizeTransition(samples, 'restore'), samples }];
    })),
  }));
  const { runs_per_scheme, ...config } = header.config;
  writeCombined('updates.json', { ...header,
    command: ['node', 'run.mjs', task],
    config: { ...config, runs_per_scheme_by_population: check ? { 3: 2 } : plan.independent_runs_per_scheme_by_population },
    scope: { ...header.scope, order: 'Each block uses a fresh roster per scheme and a fixed 24-tag policy. Rounds within a block reuse that roster and rotate the starting scheme. The block plan records the initial order.' },
    blocks, cases,
  });
}

function collectDemand() {
  const sessionRuns = check ? [1, 1] : [3, 2];
  const trials = [];
  let header;
  let priorRuns = 0;
  for (const [index, runs] of sessionRuns.entries()) {
    const file = `${out}/demand-session-${index + 1}.json`;
    run(['bench-control-demand.mjs', '--registered', check ? '3' : '1600',
      '--active', check ? '1' : '0.01,0.1,1', '--runs', String(runs), '--policy-rounds', '3',
      '--verifiers', '2', '--client-workers', check ? '2' : '8', '--output', file]);
    const { trials: session, ...metadata } = readJson(file);
    assert.equal(metadata.completed, true);
    assert.equal(metadata.config.policy_tags, check ? 12 : 36);
    assert.equal(session.length, 3 * metadata.config.active_fractions.length * runs);
    header ??= metadata;
    for (const trial of session) {
      trials.push({ ...trial, session: index + 1, session_run: trial.run, run: priorRuns + trial.run });
    }
    priorRuns += runs;
  }
  writeCombined('demand.json', { ...header, command: ['node', 'run.mjs', task],
    config: { ...header.config, runs: priorRuns, runs_per_session: sessionRuns }, trials });
}

const jobs = {
  tokens: () => run(['bench-standard-at.mjs', '--samples', check ? '1' : '1000',
    '--warmup', check ? '0' : '5', '--batch-runs', check ? '1' : '30', '--batches', counts,
    '--schemes', 'da2one,gvrf', '--output', check ? `${out}/tokens.json` : `${out}/generation.json`]),
  issuer: () => run(['bench-issuer-stability.mjs', '--samples', check ? '1' : '100', '--warmup', check ? '1' : '20',
    '--counts', counts, '--output', `${out}/issuer.json`]),
  updates: collectUpdates,
  client: () => run(['bench-client-epoch.mjs', '--runs', check ? '1' : '10', '--counts', counts,
    '--warmup-requests', check ? '1' : '5', '--output', `${out}/client.json`]),
  demand: collectDemand,
  opening: () => run(['bench-opening.mjs', '--records', check ? '2' : '10', '--runs', check ? '2' : '100',
    '--warmup', '1', '--output', `${out}/opening.json`]),
};
const tests = ['baseline.test.mjs', 'crs.test.mjs', 'epoch-authorization.test.mjs',
  'gvrf-control-baseline.test.mjs', 'pairing-wasm.test.mjs'];

if (task === 'test') {
  run(['--test', '--test-concurrency=1', ...tests]);
} else if (check || task === 'all' || Object.hasOwn(jobs, task)) {
  mkdirSync(resolve(root, out), { recursive: true });
  for (const name of check || task === 'all' ? Object.keys(jobs) : [task]) jobs[name]();
} else {
  console.log('Usage: npm run bench -- <tokens|issuer|updates|client|demand|opening|all>');
  console.log('npm test runs correctness tests; npm run check checks each benchmark at a small scale.');
  if (task !== 'help') process.exitCode = 1;
}
