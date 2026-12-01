// Individual token operations and local generation under authenticated public state.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import {
  acceptBaselinePreToken, baselineInputScalar, createBaselineVerifier, expandBaseline,
  keygenBaselineUser, setupBaseline, verifyBaselineIssuer, verifyBaselineToken,
} from './baseline.mjs';
import {
  BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED,
} from './crypto.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import {
  PBB_UPDATE_WINDOW, acceptPreToken, createVerifier, expand, keygenUser, policyFor,
  setup, startRedemption, verifyRedemptionTranscript, verifySnapshot,
} from './protocol.mjs';
import { wire } from './wire.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const { values: args } = parseArgs({ options: {
  samples: { type: 'string', default: '100' },
  warmup: { type: 'string', default: '5' },
  'batch-runs': { type: 'string', default: '5' },
  batches: { type: 'string', default: '1,20,40,60,80,100' },
  schemes: { type: 'string', default: 'da2one,gvrf' },
  output: { type: 'string', default: 'results/generation.json' },
} });

function positive(name, input, zero = false) {
  assert.match(input, zero ? /^(0|[1-9][0-9]*)$/ : /^[1-9][0-9]*$/, `invalid ${name}`);
  const value = Number(input);
  assert.ok(Number.isSafeInteger(value), `invalid ${name}`);
  return value;
}
const samples = positive('samples', args.samples);
const warmup = positive('warmup', args.warmup, true);
const batchRuns = positive('batch-runs', args['batch-runs']);
const batchSizes = [...new Set(args.batches.split(',').map(x => positive('batch size', x)))];
const names = [...new Set(args.schemes.split(','))];
assert.ok(names.length > 0 && names.every(n => ['da2one', 'epoch_signature', 'gvrf'].includes(n)));
assert.equal(BACKEND, 'bls12-381', 'Collect performance data only on real BLS12-381.');
const epoch = 2;
const verificationTag = Buffer.from('standard/verification');
const verificationPolicy = policyFor(verificationTag);
const nonceForClientMeasurement = randomBytes(16);
const outputPath = resolve(root, args.output);
mkdirSync(dirname(outputPath), { recursive: true });

function timed(operation) {
  const begin = performance.now();
  const value = operation();
  return { value, ms: performance.now() - begin };
}
function summarize(input) {
  const sorted = [...input].sort((a, b) => a - b);
  const mean = input.reduce((a, b) => a + b, 0) / input.length;
  const mid = Math.floor(input.length / 2);
  return {
    samples: input.length, mean_ms: mean,
    stddev_ms: Math.sqrt(input.reduce((a, b) => a + (b - mean) ** 2, 0) / input.length),
    median_ms: sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2,
    min_ms: sorted[0], max_ms: sorted.at(-1),
    p95_ms: sorted[Math.ceil(input.length * 0.95) - 1], samples_ms: [...input],
  };
}
function rotated(index) {
  const start = index % names.length;
  return [...names.slice(start), ...names.slice(0, start)];
}

function boardFixture(signedAuthorization) {
  const deployment = setup({ signedAuthorization });
  const { issuer, issuerPublic } = deployment;
  const user = keygenUser();
  issuer.advanceEpoch(1);
  issuer.publishPolicy(verificationPolicy);
  const signature = issuer.issue(user.publicKey, user.proof);
  const preToken = acceptPreToken(issuerPublic, user, signature);
  issuer.advanceEpoch(epoch);
  const header = issuer.publishAuth();
  verifySnapshot(deployment, epoch);
  const expanded = expand(deployment, preToken, verificationTag, epoch);
  const verifier = createVerifier(deployment);
  function redeem(value, tag, policy) {
    const client = startRedemption(deployment, value, tag, policy, epoch);
    const session = verifier.begin(client.first);
    const response = client.respond(session.nonce);
    const record = session.finish(response);
    assert.ok(record);
    return { client, session, response, record };
  }
  // Only this initial record is used for pure verification. It is accepted
  // once outside timing, then checked without calling a spent-token claim.
  const accepted = redeem(expanded, verificationTag, verificationPolicy);
  const firstCodec = signedAuthorization ? wire.signedRedeemFirst : wire.redeemFirst;
  const tokenCodec = signedAuthorization ? wire.signedToken : wire.token;
  const headerCodec = signedAuthorization ? wire.signedEpochHeader : wire.epochHeader;
  const recordCodec = signedAuthorization ? wire.signedRecord : wire.record;
  const decodedRecord = recordCodec.decode(recordCodec.encode(accepted.record), deployment);
  assert.ok(verifyRedemptionTranscript(deployment, decodedRecord));
  const firstBytes = firstCodec.encode(accepted.client.first).length;
  const challengeBytes = wire.redeemChallenge.encode(accepted.session.nonce).length;
  const responseBytes = wire.redeemResponse.encode(accepted.response).length;
  const requestBytes = wire.issueRequest.encode({ publicKey: user.publicKey, proof: user.proof }).length;
  const replyBytes = wire.issueResponse.encode(signature).length;
  return {
    payload: {
      issue_request: requestBytes, issue_response: replyBytes,
      token: tokenCodec.encode(expanded.token).length,
      token_definition: signedAuthorization
        ? 'wire.signedToken: complete token fields including full epoch authorization signature; excludes policy, tag and interactive commitment/response.'
        : 'wire.token: complete token fields including epoch authorization point; excludes policy, tag and interactive commitment/response.',
      redemption_first: firstBytes, redemption_challenge: challengeBytes,
      redemption_response: responseBytes, redemption_total: firstBytes + challengeBytes + responseBytes,
      policy_broadcast: wire.policy.encode(verificationPolicy).length,
      epoch_header: headerCodec.encode(header).length,
    },
    operations: {
      user_keygen: keygenUser,
      issue_server: () => issuer.issue(user.publicKey, user.proof),
      issue_client_accept: () => acceptPreToken(issuerPublic, user, signature),
      expand: () => expand(deployment, preToken, verificationTag, epoch),
      verify_crypto: () => assert.ok(verifyRedemptionTranscript(deployment, decodedRecord)),
      // No verifier work or encoding is included here; this extra phase makes
      // the online client proof cost explicit for the interactive protocols.
      redemption_client_proof: () => {
        const client = startRedemption(deployment, expanded, verificationTag, verificationPolicy, epoch);
        return client.respond(nonceForClientMeasurement);
      },
    },
    setPolicy(tags) {
      const policy = policyFor(...tags);
      issuer.publishPolicy(policy);
      return policy;
    },
    batch(tags, policy) {
      const issue = timed(() => issuer.issue(user.publicKey, user.proof));
      const accept = timed(() => acceptPreToken(issuerPublic, user, issue.value));
      const derived = timed(() => tags.map(tag => expand(deployment, accept.value, tag, epoch)));
      assert.equal(derived.value.length, tags.length);
      // Use a unique tag for every batch and run. A complete true-protocol
      // acceptance of the last token is checked outside all batch timers.
      redeem(derived.value.at(-1), tags.at(-1), policy);
      return { issuer: issue.ms, client_accept: accept.ms, client_expand: derived.ms,
        client_total: accept.ms + derived.ms };
    },
  };
}

function gvrfFixture() {
  const deployment = setupBaseline();
  const { issuer, issuerPublic } = deployment;
  assert.ok(verifyBaselineIssuer(issuerPublic));
  const user = keygenBaselineUser();
  const signature = issuer.issue(user.publicKey);
  const preToken = acceptBaselinePreToken(issuerPublic, user, signature);
  const scalar = baselineInputScalar(issuerPublic, verificationTag);
  const allowed = new Set(issuer.publishPolicy(verificationPolicy));
  const expanded = expandBaseline(issuerPublic, preToken, scalar);
  const verifier = createBaselineVerifier(deployment);
  assert.equal(verifier.redeem(scalar, expanded.token), true);
  const redemptionWire = wire.baselineRedeem.encode({ x: scalar, token: expanded.token });
  const decodedRedemption = wire.baselineRedeem.decode(redemptionWire);
  assert.ok(verifyBaselineToken(issuerPublic, decodedRedemption.x, decodedRedemption.token));
  const redemptionBytes = redemptionWire.length;
  return {
    payload: {
      issue_request: wire.baselineIssueRequest.encode(user.publicKey).length,
      issue_response: wire.baselineIssueResponse.encode(signature).length,
      // baselineRedeem is a fixed 32-byte scalar followed by the token.
      token: redemptionBytes - 32,
      token_definition: 'Fixed token fields in wire.baselineRedeem after removing its 32-byte input scalar; this is a field-payload length, not the same codec object as DA2One wire.token.',
      redemption_first: redemptionBytes, redemption_challenge: 0,
      redemption_response: 0, redemption_total: redemptionBytes,
      policy_broadcast: wire.policy.encode(verificationPolicy).length,
      epoch_header: null,
    },
    operations: {
      user_keygen: keygenBaselineUser,
      issue_server: () => issuer.issue(user.publicKey),
      issue_client_accept: () => acceptBaselinePreToken(issuerPublic, user, signature),
      expand: () => expandBaseline(issuerPublic, preToken, scalar),
      verify_crypto: () => assert.ok(allowed.has(decodedRedemption.x) &&
        verifyBaselineToken(issuerPublic, decodedRedemption.x, decodedRedemption.token)),
      redemption_client_proof: null, // GVRF's proof was already built in Expand.
    },
    setPolicy(tags) {
      const policy = policyFor(...tags);
      issuer.publishPolicy(policy);
      return policy;
    },
    batch(tags) {
      const issue = timed(() => issuer.issue(user.publicKey));
      const accept = timed(() => acceptBaselinePreToken(issuerPublic, user, issue.value));
      const derived = timed(() => tags.map(tag => expandBaseline(issuerPublic, accept.value, tag)));
      assert.equal(derived.value.length, tags.length);
      assert.equal(verifier.redeem(tags.at(-1), derived.value.at(-1).token), true);
      return { issuer: issue.ms, client_accept: accept.ms, client_expand: derived.ms,
        client_total: accept.ms + derived.ms };
    },
  };
}

const sourceFiles = ['bench-standard-at.mjs', 'protocol.mjs', 'baseline.mjs', 'proofs.mjs', 'sps-eq.mjs',
  'wire.mjs', 'crypto.mjs', 'epoch-wasm.mjs', 'crs.mjs', 'package-lock.json'];
const sourceSha = Object.fromEntries(sourceFiles.map(file => [file,
  createHash('sha256').update(readFileSync(resolve(root, file))).digest('hex')]));
const report = {
  benchmark: 'standard-anonymous-token-metrics', backend: BACKEND,
  usable_for_performance: true, completed: false,
  environment: {
    node: process.version, platform: platform(), release: release(), architecture: arch(),
    cpu: cpus()[0]?.model ?? 'unknown', logical_cpus: cpus().length, ram_bytes: totalmem(),
    pairing_backend: PAIRING_BACKEND, vector_miller: VECTOR_MILLER_ENABLED,
    point_wasm: POINT_WASM_ENABLED, epoch_wasm: EPOCH_WASM_ENABLED,
    proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED, pbb_update_window: PBB_UPDATE_WINDOW,
    benchmark_threads: 1, timestamp_utc: new Date().toISOString(),
  },
  config: { ordinary_samples: samples, ordinary_warmup: warmup, batch_sizes: batchSizes,
    batch_runs: batchRuns, batch_warmup: 1, schemes: names },
  command: process.argv.slice(2),
  source_sha256: sourceSha,
  scope: {
    correspondence: 'Table 1: issuer issue, client acceptance, sequential Expand(k), canonical issuance payload, crypto issuance rate. Table 2: full decoded cryptographic verification and canonical token/redemption payload.',
    implementation: 'Same host, software stack and BLS12-381 encoding; this is not a C++/RELIC reproduction and published native absolute times cannot be divided into these timings for a speedup.',
    setup: 'CRS, issuer/opener keys, registration key generation, publication, epoch header authentication and initial example-token acceptance precede all timed phases. Their costs are NOT claimed to be zero.',
    issuance: 'One registered user per construction. Repeated randomized issuance and local acceptance use in-memory protocol objects. Initial user_keygen is measured independently (DA2One/Epoch-Sig include proof of possession; GVRF creates its original two-coordinate user key). Policies are broadcast separately, outside issuance timers and request/reply bytes.',
    batch: 'One issuance and acceptance, then k sequential expansions for distinct approved application tags; epoch context is warm. client_total is exactly client_accept + client_expand per run: it excludes initial user-key generation, issuance-request serialization and transport, and is not complete end-to-end Generate latency. Every size/run has new tags, shared across constructions. One last-token full acceptance per batch checks correctness outside timers. Timers do not include policy publication, validation probes, encoding, network, database I/O, or cold-context verification.',
    verify_crypto: 'DA2One and Epoch-Sig call verifyRedemptionTranscript, which checks the decoded token and full challenge/response proof under authenticated epoch material. GVRF checks policy membership and verifyBaselineToken under an installed issuer key. Each scheme reuses one valid input decoded once before all timing and a warm authenticated context; no transcript-verification result cache is used. No actual claim, SQL, encoding/decoding, HTTP, TCP or queueing is timed.',
    redemption_client_proof: 'For interactive variants, client commitment construction plus response generation for a prepared nonce and pre-expanded token. GVRF is null, because its noninteractive proof is part of Expand, not a separately timed online phase.',
    communication: 'Canonical logical payload in bytes. Token-only and complete protocol first/challenge/response payloads are reported separately, without transport framing, receipt or TLS. The same single-tag verification policy is used for every construction. A GVRF token excludes its 32-byte input scalar, but redemption_total includes it. Policy broadcast is separately encoded per batch.',
    throughput: 'issuer_rate_per_s = 1000 / mean issuer issue milliseconds. verification_rate_per_s = 1000 / mean verify_crypto milliseconds. These are reciprocal sequential cryptographic rates, not measured concurrent system/network throughput.',
    statistics: 'Mean and population standard deviation, median, observed min/max and raw samples. p95 is retained only as a raw-summary field, not as a claim of tail estimation from five batches. Scheme order rotates within each phase/sample and each batch run.',
    omissions: 'This driver does not benchmark CRS setup, cold epoch/key authentication, control, Open or VerOpen. Use their explicitly labelled dedicated measurements; do not fill unmeasured table entries with zero.',
  },
  phases: Object.fromEntries(names.map(n => [n, {}])),
  batches: [], payload_bytes: {}, correctness: { initial_acceptances: 0, batch_last_token_acceptances: 0 },
};
function checkpoint() {
  writeFileSync(outputPath, JSON.stringify(report, null, 2) + '\n');
}
checkpoint();
const fixtures = {};
for (const name of names) {
  fixtures[name] = name === 'gvrf' ? gvrfFixture() : boardFixture(name === 'epoch_signature');
  report.payload_bytes[name] = fixtures[name].payload;
  report.correctness.initial_acceptances += 1;
  console.error(`Prepared ${name}: installed context and one accepted example token`);
}

const phaseNames = ['user_keygen', 'issue_server', 'issue_client_accept', 'expand', 'verify_crypto', 'redemption_client_proof'];
for (const [phaseIndex, phase] of phaseNames.entries()) {
  const measured = Object.fromEntries(names.map(n => [n, []]));
  for (let index = 0; index < warmup + samples; index += 1) {
    for (const name of rotated(index + phaseIndex)) {
      const operation = fixtures[name].operations[phase];
      if (operation === null) continue;
      const result = timed(operation);
      if (index >= warmup) measured[name].push(result.ms);
    }
  }
  for (const name of names) {
    report.phases[name][phase] = measured[name].length ? summarize(measured[name]) : null;
    if (phase === 'verify_crypto') {
      report.phases[name].verification_rate_per_s = 1000 / report.phases[name][phase].mean_ms;
    }
    if (phase === 'issue_server') {
      report.phases[name].issuer_rate_per_s = 1000 / report.phases[name][phase].mean_ms;
    }
  }
  checkpoint();
  console.error(`Measured ${phase}: ${samples} samples per applicable scheme`);
}

for (const [sizeIndex, size] of batchSizes.entries()) {
  const observations = Object.fromEntries(names.map(n => [n, []]));
  let policyBytes;
  for (let run = 0; run <= batchRuns; run += 1) {
    const tags = Array.from({ length: size }, (_, i) => Buffer.from(`standard/batch/${size}/${run}/${i}`));
    const policies = Object.fromEntries(names.map(n => [n, fixtures[n].setPolicy(tags)]));
    assert.ok(names.every(n => JSON.stringify(policies[n]) === JSON.stringify(policies[names[0]])));
    const bytes = wire.policy.encode(policies[names[0]]).length;
    if (policyBytes === undefined) policyBytes = bytes;
    // Index strings have the same encoded length for all ordinary run counts
    // until run 10; if not, store the exact per-run sizes below as well.
    for (const name of rotated(run + sizeIndex)) {
      const observation = fixtures[name].batch(tags, policies[name]);
      report.correctness.batch_last_token_acceptances += 1;
      if (run > 0) observations[name].push({ ...observation, policy_broadcast_bytes: bytes });
    }
  }
  const schemes = Object.fromEntries(names.map(name => {
    const data = observations[name];
    const summarizeField = key => summarize(data.map(x => x[key]));
    const issuer = summarizeField('issuer');
    return [name, {
      issuer, client_accept: summarizeField('client_accept'), client_expand: summarizeField('client_expand'),
      client_total: summarizeField('client_total'), issuer_rate_per_s: 1000 / issuer.mean_ms,
      issue_request_bytes: report.payload_bytes[name].issue_request,
      issue_response_bytes: report.payload_bytes[name].issue_response,
      policy_broadcast_bytes: new Set(data.map(x => x.policy_broadcast_bytes)).size === 1
        ? data[0].policy_broadcast_bytes : null,
      policy_broadcast_bytes_per_run: data.map(x => x.policy_broadcast_bytes),
    }];
  }));
  report.batches.push({ tokens: size, schemes });
  checkpoint();
  console.error(`Measured k=${size}: ${batchRuns} batches per scheme, each from one pre-token`);
}
assert.equal(report.correctness.batch_last_token_acceptances, names.length * batchSizes.length * (batchRuns + 1));
report.completed = true;
report.finished_utc = new Date().toISOString();
assert.ok(sourceFiles.every(file => createHash('sha256').update(readFileSync(resolve(root, file))).digest('hex') === sourceSha[file]),
  'Benchmark sources changed during collection.');
checkpoint();
console.error(`Completed standard AT metrics: ${outputPath}`);
