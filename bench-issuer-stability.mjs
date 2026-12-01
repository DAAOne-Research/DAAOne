// Measure one pre-token issuance, with client acceptance outside the timer.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { arch, cpus, platform, release } from 'node:os';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { acceptBaselinePreToken, keygenBaselineUser, setupBaseline, verifyBaselineIssuer } from './baseline.mjs';
import { BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED } from './crypto.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import { PBB_UPDATE_WINDOW, acceptPreToken, keygenUser, policyFor, setup, verifySnapshot } from './protocol.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const { values: args } = parseArgs({ options: {
  counts: { type: 'string', default: '1,20,40,60,80,100' },
  samples: { type: 'string', default: '100' },
  warmup: { type: 'string', default: '20' },
  output: { type: 'string', default: 'results/issuer.json' },
} });
const positive = value => {
  const n = Number(value);
  assert.ok(Number.isSafeInteger(n) && n > 0);
  return n;
};
const counts = args.counts.split(',').map(positive);
const samples = positive(args.samples), warmup = positive(args.warmup);
assert.equal(new Set(counts).size, counts.length);
assert.equal(BACKEND, 'bls12-381');
const names = ['da2one', 'gvrf'];
const sourceFiles = ['bench-issuer-stability.mjs', 'protocol.mjs', 'baseline.mjs', 'proofs.mjs',
  'sps-eq.mjs', 'wire.mjs', 'crypto.mjs', 'epoch-wasm.mjs', 'crs.mjs', 'package-lock.json'];
const sourceHashes = Object.fromEntries(sourceFiles.map(name => [name,
  createHash('sha256').update(readFileSync(resolve(root, name))).digest('hex')]));
const output = resolve(root, args.output);
mkdirSync(dirname(output), { recursive: true });
const report = {
  benchmark: 'issuer-issuance-stability', backend: BACKEND,
  usable_for_performance: true, completed: false,
  environment: {
    node: process.version, platform: platform(), release: release(), architecture: arch(),
    cpu: cpus()[0]?.model, pairing_backend: PAIRING_BACKEND,
    vector_miller: VECTOR_MILLER_ENABLED, point_wasm: POINT_WASM_ENABLED,
    epoch_wasm: EPOCH_WASM_ENABLED, proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED,
    pbb_update_window: PBB_UPDATE_WINDOW, benchmark_threads: 1,
    timestamp_utc: new Date().toISOString(),
  },
  config: { token_counts: counts, samples, warmup, schemes: names },
  command: process.argv.slice(2), source_sha256: sourceHashes,
  scope: {
    issuer: 'Exactly one issuer.issue call under the same prepared context as the generation experiment. N denotes subsequent local derivations and does not change the issuance operation.',
    checks: 'Every warmup and measured signature is accepted and verified outside the issuer timer.',
    excluded: 'Setup, public-key and epoch authentication, client acceptance, token derivation, serialization, network and database work.',
    statistics: 'All measured observations are retained without outlier filtering. Arithmetic mean, population standard deviation, median and observed extrema are reported. Scheme order alternates within each count.',
  },
  cases: [], correctness: { validated_issuances: 0 },
};
const checkpoint = () => writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
checkpoint();
const tag = Buffer.from('issuer-stability/prepared-context');
const policy = policyFor(tag);
const board = setup(), boardUser = keygenUser();
board.issuer.advanceEpoch(1);
board.issuer.publishPolicy(policy);
acceptPreToken(board.issuerPublic, boardUser, board.issuer.issue(boardUser.publicKey, boardUser.proof));
board.issuer.advanceEpoch(2);
board.issuer.publishAuth();
verifySnapshot(board, 2);
const baseline = setupBaseline(), baselineUser = keygenBaselineUser();
assert.ok(verifyBaselineIssuer(baseline.issuerPublic));
baseline.issuer.publishPolicy(policy);
acceptBaselinePreToken(baseline.issuerPublic, baselineUser, baseline.issuer.issue(baselineUser.publicKey));
const fixtures = {
  da2one: {
    issue: () => board.issuer.issue(boardUser.publicKey, boardUser.proof),
    accept: signature => acceptPreToken(board.issuerPublic, boardUser, signature),
  },
  gvrf: {
    issue: () => baseline.issuer.issue(baselineUser.publicKey),
    accept: signature => acceptBaselinePreToken(baseline.issuerPublic, baselineUser, signature),
  },
};
for (const [point, tokens] of counts.entries()) {
  const observations = Object.fromEntries(names.map(name => [name, []]));
  for (let index = 0; index < warmup + samples; index += 1) {
    const order = (point + index) % 2 ? [...names].reverse() : names;
    for (const name of order) {
      const begin = performance.now();
      const signature = fixtures[name].issue();
      const elapsed = performance.now() - begin;
      assert.ok(fixtures[name].accept(signature));
      report.correctness.validated_issuances += 1;
      if (index >= warmup) observations[name].push(elapsed);
    }
  }
  const schemes = Object.fromEntries(names.map(name => {
    const values = observations[name], sorted = [...values].sort((a, b) => a - b);
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    return [name, {
      samples: values.length, samples_ms: values, mean_ms: mean,
      stddev_ms: Math.sqrt(values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length),
      median_ms: (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2,
      min_ms: sorted[0], max_ms: sorted.at(-1),
    }];
  }));
  report.cases.push({ tokens, schemes });
  checkpoint();
  console.error(`Measured issuance N=${tokens}: ${samples} samples after ${warmup} warmups per scheme`);
}
assert.equal(report.correctness.validated_issuances, counts.length * names.length * (samples + warmup));
assert.ok(sourceFiles.every(name => createHash('sha256').update(readFileSync(resolve(root, name))).digest('hex') === sourceHashes[name]));
report.completed = true;
report.finished_utc = new Date().toISOString();
checkpoint();
console.error(`Completed issuer stability measurements: ${output}`);
