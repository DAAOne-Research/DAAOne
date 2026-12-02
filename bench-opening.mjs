import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import {
  BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED, g1ToBytes,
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
  records: { type: 'string', default: '1' },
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
const records = integer('records', args.records, 1);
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

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function acceptedRecords() {
  const tag = Buffer.from('document:read');
  const policy = policyFor(tag);
  const deployment = setup({ crs: {
    authorization: PGen('authorization'), opening: PGen('opening'),
  } });
  const { issuer, issuerPublic } = deployment;
  issuer.advanceEpoch(1);
  issuer.publishPolicy(policy);
  const holders = Array.from({ length: records }, () => {
    const user = keygenUser();
    const pre = acceptPreToken(issuerPublic, user, issuer.issue(user.publicKey, user.proof));
    issuer.control(user.publicKey, 2);
    return { pre, clientHash: sha256(Buffer.concat(user.publicKey.map(p => g1ToBytes(p)))) };
  });
  issuer.advanceEpoch(2);
  issuer.publishAuth();
  assert.ok(verifySnapshot(deployment, 2));
  const inputs = holders.map(({ pre, clientHash }) => {
    const expanded = expand(deployment, pre, tag, 2);
    const client = startRedemption(deployment, expanded, tag, policy, 2);
    const server = createVerifier(deployment).begin(client.first);
    const recordBytes = wire.record.encode(server.finish(client.respond(server.nonce)));
    return { recordBytes, recordHash: sha256(recordBytes), clientHash };
  });
  assert.equal(new Set(inputs.map(input => input.clientHash)).size, records);
  assert.equal(new Set(inputs.map(input => input.recordHash)).size, records);
  return { deployment, inputs };
}

function measurePair(deployment, { recordBytes, clientHash }) {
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
  // The wire evidence starts with three compressed G1 points, followed by a length-prefixed proof.
  assert.equal(sha256(bytes.subarray(0, 144)), clientHash, 'opening must identify the registered client');
  const proofBytes = bytes.readUInt32BE(144);
  assert.equal(bytes.length, 148 + proofBytes);
  return {
    open: { ...openingPhases, total: opening.ms },
    verify_open: { ...verification.value, total: verification.ms },
    verified: true, evidence_sha256: sha256(bytes), evidence_bytes: bytes.length, proof_bytes: proofBytes,
  };
}

function summarizePairs(samples) {
  return Object.fromEntries(['open', 'verify_open'].map(operation => [operation,
    Object.fromEntries(Object.keys(samples[0][operation]).map((phase) => [phase,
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
const { deployment, inputs } = acceptedRecords();
for (let round = 0; round < warmup; round += 1) {
  for (const input of inputs) measurePair(deployment, input);
}
const samples = [];
const proofs = new Set();
for (let round = 1; round <= runs; round += 1) {
  for (const [index, input] of inputs.entries()) {
    const pair = measurePair(deployment, input);
    assert.ok(!proofs.has(pair.evidence_sha256), 'each measured opening must generate fresh evidence');
    proofs.add(pair.evidence_sha256);
    samples.push({ sequence: samples.length + 1, record_index: index + 1, within_record: round,
      record_sha256: input.recordHash, client_sha256: input.clientHash, ...pair });
  }
}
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
  config: { records, runs, warmup, repetitions_per_record: runs, warmups_per_record: warmup },
  command: process.argv.slice(2),
  source_sha256: sourceHashes,
  scope: {
    setup: 'CRS, issuer/opener keys, registration, publication, epoch authentication and one accepted redemption per registered client precede timing.',
    opening: 'Each round visits every record sequentially. Open decodes the record, generates a fresh proof and encodes the evidence. VerOpen decodes the same record and its fresh evidence, then verifies it. The opened key is checked against the registered client outside the timers.',
    timing: 'Each operation has its own total wall time. Nested stage samples retain matching run order. Warmup repetitions are excluded. Network transport and persistent storage are outside these measurements.',
    statistics: 'Arithmetic mean, population standard deviation and raw samples. p95 is retained as a descriptive summary of the measured runs.',
  },
  verified_pairs: samples.length, fresh_evidence_hashes: proofs.size,
  per_record: inputs.map((input, i) => ({ record_index: i + 1, record_bytes: input.recordBytes.length,
    record_sha256: input.recordHash, client_sha256: input.clientHash,
    ...summarizePairs(samples.filter(sample => sample.record_index === i + 1)) })),
  micro: { opening_wire_phases: summarizePairs(samples) }, samples,
};
assert.ok(sourceFiles.every(name => createHash('sha256')
  .update(readFileSync(resolve(root, name))).digest('hex') === sourceHashes[name]));
const output = resolve(root, args.output);
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.error(`Verified ${samples.length} opening pairs across ${records} accepted records. Results: ${args.output}`);
