import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import {
  BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED,
} from './crypto.mjs';
import { PGen } from './crs.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import {
  PBB_UPDATE_WINDOW, acceptPreToken, createVerifier, expand, keygenUser,
  policyFor, setup, startRedemption, verifyOpen, verifySnapshot,
} from './protocol.mjs';
import { wire } from './wire.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const { values: args } = parseArgs({ options: {
  runs: { type: 'string', default: '10' },
  warmup: { type: 'string', default: '1' },
  output: { type: 'string', default: 'results/opening.json' },
} });

function integer(name, value, minimum) {
  assert.match(value, /^(0|[1-9][0-9]*)$/, `invalid ${name}`);
  const n = Number(value);
  assert.ok(Number.isSafeInteger(n) && n >= minimum, `invalid ${name}`);
  return n;
}

const runs = integer('runs', args.runs, 1);
const warmup = integer('warmup', args.warmup, 0);
assert.equal(BACKEND, 'bls12-381', 'Collect performance data only on real BLS12-381.');

function timed(operation) {
  const start = performance.now();
  const value = operation();
  return { value, ms: performance.now() - start };
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const mean = samples.reduce((total, n) => total + n, 0) / samples.length;
  const middle = Math.floor(sorted.length / 2);
  return {
    samples: samples.length,
    mean_ms: mean,
    median_ms: sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2,
    p95_ms: sorted[Math.ceil(0.95 * sorted.length) - 1],
    stddev_ms: Math.sqrt(samples.reduce((total, n) => total + (n - mean) ** 2, 0) / samples.length),
    min_ms: sorted[0],
    max_ms: sorted.at(-1),
    samples_ms: samples,
  };
}

function acceptedRecord() {
  const tag = Buffer.from('document:read');
  const policy = policyFor(tag);
  const deployment = setup({ crs: {
    authorization: PGen('authorization'), opening: PGen('opening'),
  } });
  const { issuer, issuerPublic, opener } = deployment;
  issuer.advanceEpoch(1);
  issuer.publishPolicy(policy);
  const user = keygenUser();
  const signature = issuer.issue(user.publicKey, user.proof);
  const pre = acceptPreToken(issuerPublic, user, signature);
  issuer.control(user.publicKey, 2);
  issuer.advanceEpoch(2);
  issuer.publishAuth();
  assert.ok(verifySnapshot(deployment, 2));
  const expanded = expand(deployment, pre, tag, 2);
  const client = startRedemption(deployment, expanded, tag, policy, 2);
  const server = createVerifier(deployment).begin(client.first);
  const response = client.respond(server.nonce);
  const record = server.finish(response);
  const opened = opener.open(record);
  assert.ok(verifyOpen(deployment, record, opened.userKey, opened.proof));
  return { deployment, recordBytes: wire.record.encode(record) };
}

function measureOpeningWire(deployment, recordBytes) {
  function run() {
    const opening = timed(() => {
      const record = timed(() => wire.record.decode(recordBytes, deployment));
      const open = timed(() => deployment.opener.open(record.value));
      const evidence = timed(() => wire.opened.encode(open.value));
      return { record_decode: record.ms, open: open.ms, evidence_encode: evidence.ms, bytes: evidence.value };
    });
    const verification = timed(() => {
      const record = timed(() => wire.record.decode(recordBytes, deployment));
      const evidence = timed(() => wire.opened.decode(opening.value.bytes));
      const { userKey, proof } = evidence.value;
      const verify = timed(() => verifyOpen(deployment, record.value, userKey, proof));
      assert.ok(verify.value, 'fresh opening evidence must verify');
      return { record_decode: record.ms, evidence_decode: evidence.ms, verify_open: verify.ms };
    });
    const { bytes, ...openingPhases } = opening.value;
    return {
      open: { ...openingPhases, total: opening.ms },
      verify_open: { ...verification.value, total: verification.ms },
    };
  }
  for (let i = 0; i < warmup; i += 1) run();
  const samples = Array.from({ length: runs }, run);
  return Object.fromEntries(Object.entries(samples[0]).map(([operation, phases]) => [operation,
    Object.fromEntries(Object.keys(phases).map((phase) => [phase,
      summarize(samples.map((sample) => sample[operation][phase]))])),
  ]));
}

const sourceFiles = [
  'bench-opening.mjs', 'protocol.mjs', 'proofs.mjs', 'sps-eq.mjs', 'wire.mjs',
  'crypto.mjs', 'crs.mjs', 'epoch-chunk-proof.mjs', 'epoch-wasm.mjs',
  'mcl-wasm-context.mjs', 'pairing-wasm.mjs', 'algebra-test.mjs', 'package-lock.json',
];
const sourceHashes = Object.fromEntries(sourceFiles.map(name => [name,
  createHash('sha256').update(readFileSync(resolve(root, name))).digest('hex'),
]));
const { deployment, recordBytes } = acceptedRecord();
const openingWire = measureOpeningWire(deployment, recordBytes);
const report = {
  benchmark: 'opening-wire-phases', backend: BACKEND,
  usable_for_performance: true, completed: true,
  environment: {
    node: process.version, platform: platform(), release: release(), architecture: arch(),
    cpu: cpus()[0]?.model ?? 'unknown', logical_cpus: cpus().length, ram_bytes: totalmem(),
    pairing_backend: PAIRING_BACKEND, vector_miller: VECTOR_MILLER_ENABLED,
    point_wasm: POINT_WASM_ENABLED, epoch_wasm: EPOCH_WASM_ENABLED,
    proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED, pbb_update_window: PBB_UPDATE_WINDOW,
    benchmark_threads: 1, timestamp_utc: new Date().toISOString(),
  },
  config: { runs, warmup },
  command: process.argv.slice(2),
  source_sha256: sourceHashes,
  scope: {
    setup: 'CRS, issuer/opener keys, registration, publication, epoch authentication, accepted-record creation and its initial opening validation precede timing.',
    opening: 'One accepted historical record under authenticated epoch material. Each Open decodes the record, generates a fresh opening proof and encodes the evidence. Each VerOpen decodes the record and that fresh evidence, then verifies it. No extractor is invoked.',
    timing: 'Each operation has its own total wall time. Nested stage samples retain matching run order. Warmup repetitions are excluded. Network transport and persistent storage are outside these measurements.',
    statistics: 'Arithmetic mean, population standard deviation and raw samples. p95 is retained as a descriptive summary of the measured runs.',
  },
  micro: { opening_wire_phases: openingWire },
};
assert.ok(sourceFiles.every(name => createHash('sha256')
  .update(readFileSync(resolve(root, name))).digest('hex') === sourceHashes[name]));
const output = resolve(root, args.output);
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.error(`Measured ${runs} opening and verification runs. Results: ${args.output}`);
