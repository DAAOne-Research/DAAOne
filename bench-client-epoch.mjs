import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { cpus, release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { parseArgs } from 'node:util';

import {
  acceptBaselinePreToken, expandBaseline, keygenBaselineUser, setupBaseline,
  setupBaselineParameters, verifyBaselineIssuer, verifyBaselineToken,
} from './baseline.mjs';
import {
  BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED,
  g1FromBytes, hashScalar,
} from './crypto.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import {
  PBB_UPDATE_WINDOW, acceptPreToken, createPublicDeployment, createVerifier, expand,
  keygenUser, policyFor, setup, startRedemption, verifySnapshot,
} from './protocol.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

const { values: args } = parseArgs({
  options: {
    runs: { type: 'string', default: '5' },
    counts: { type: 'string', default: '1,20,40,60,80,100' },
    'warmup-requests': { type: 'string', default: '5' },
    output: { type: 'string' },
    'allow-algebra-test': { type: 'boolean', default: false },
  },
});

function positive(value, label) {
  const number = Number(value);
  assert.ok(Number.isSafeInteger(number) && number > 0, label + ' must be a positive integer');
  return number;
}

const runs = positive(args.runs, 'runs');
const counts = [...new Set(args.counts.split(',').map(value => positive(value, 'count')))].sort((a, b) => a - b);
const warmupRequests = positive(args['warmup-requests'], 'warmup-requests');
const requests = counts.at(-1);
const names = ['da2one', 'epoch_signature', 'gvrf'];
assert.ok(BACKEND === 'bls12-381' || args['allow-algebra-test'], 'Use real BLS12-381 for performance measurements');

function timed(operation) {
  const start = performance.now();
  const value = operation();
  return { value, ms: performance.now() - start };
}

function distribution(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return {
    samples: [...values],
    mean: values.reduce((sum, value) => sum + value, 0) / values.length,
    median: sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2,
    p95: sorted[Math.ceil(sorted.length * 0.95) - 1],
    min: sorted[0], max: sorted.at(-1),
  };
}

function newPhases() {
  return {
    header_sql_ms: 0, header_decode_ms: 0, header_reads: 0, header_payload_bytes: 0,
    entry_sql_ms: 0, entry_decode_ms: 0, entry_reads: 0, entry_value_bytes: 0,
    index_query_bytes: 0,
  };
}

// This reader uses the same SQLite schema, codecs, per-epoch snapshot cache,
// and uncached per-Expand entry read as createSqliteStore. A dedicated read-only
// connection lets the benchmark time actual SQL and decoding independently.
function measuredBoardReader(path, signedAuthorization) {
  const db = new DatabaseSync(path, { readOnly: true, timeout: 5000 });
  const headerQuery = db.prepare('SELECT header, update_count FROM pbb_header WHERE epoch = ?');
  const entryQuery = db.prepare('SELECT update_point FROM pbb_update WHERE epoch = ? AND idx = ?');
  const headerCodec = signedAuthorization ? wire.signedEpochHeader : wire.epochHeader;
  const decodeUpdate = signedAuthorization ? wire.issueResponse.decode : g1FromBytes;
  const cache = new Map();
  let phases = newPhases();

  function getUpdate(epoch, index) {
    const indexBytes = typeof index === 'string' ? Buffer.from(index, 'hex') : index;
    const sql = timed(() => entryQuery.get(epoch, indexBytes));
    phases.entry_sql_ms += sql.ms;
    phases.entry_reads += 1;
    phases.index_query_bytes += indexBytes.length;
    if (!sql.value) return undefined;
    phases.entry_value_bytes += sql.value.update_point.length;
    const decoded = timed(() => decodeUpdate(sql.value.update_point));
    phases.entry_decode_ms += decoded.ms;
    return decoded.value;
  }

  return {
    beginRequest() { phases = newPhases(); },
    phases() { return { ...phases }; },
    read(epoch) {
      if (cache.has(epoch)) return cache.get(epoch);
      const sql = timed(() => headerQuery.get(epoch));
      phases.header_sql_ms += sql.ms;
      phases.header_reads += 1;
      if (!sql.value) return undefined;
      const decoded = timed(() => headerCodec.decode(sql.value.header));
      phases.header_decode_ms += decoded.ms;
      phases.header_payload_bytes += sql.value.header.length;
      const snapshot = Object.freeze({
        ...decoded.value,
        entries: Object.freeze({
          size: sql.value.update_count,
          get: index => getUpdate(epoch, index),
        }),
      });
      cache.set(epoch, snapshot);
      return snapshot;
    },
    close() { db.close(); },
  };
}

function publicBoardContext(deployment) {
  const { issuerPublic, openerPublic, authorizationCrs, openingCrs, epochAuthorizationKey } = deployment;
  return wire.publicContext.encode({
    issuerPublic, openerPublic, authorizationCrs, openingCrs,
    ...(epochAuthorizationKey && { epochAuthorizationKey }),
  });
}

function boardFixture(path, signedAuthorization) {
  const storage = createSqliteStore(path, { signedAuthorization });
  const deployment = setup({ storage, signedAuthorization });
  const user = keygenUser();
  deployment.issuer.advanceEpoch(1);
  const originalPreToken = acceptPreToken(
    deployment.issuerPublic, user, deployment.issuer.issue(user.publicKey, user.proof),
  );
  const contextBytes = publicBoardContext(deployment);
  const verifierStore = createSqliteStore(path, { signedAuthorization });
  let claimMs;
  const verifierContext = createPublicDeployment(wire.publicContext.decode(contextBytes), {
    ...verifierStore,
    claim(request) {
      const result = timed(() => verifierStore.claim(request));
      claimMs = result.ms;
      return result.value;
    },
  });
  const verifier = createVerifier(verifierContext);
  const firstCodec = signedAuthorization ? wire.signedRedeemFirst : wire.redeemFirst;
  let epoch = 1;

  return {
    run(tags) {
      epoch += 1;
      const policy = policyFor(...tags);
      deployment.issuer.advanceEpoch(epoch);
      deployment.issuer.publishPolicy(policy);
      deployment.issuer.publishAuth();
      verifySnapshot(verifierContext, epoch);

      const reader = measuredBoardReader(path, signedAuthorization);
      // The long-term issuer and opener were pinned before this epoch. Their
      // authentication is repeated here solely to construct an independent
      // local context, outside first-epoch-use timing.
      const client = createPublicDeployment(wire.publicContext.decode(contextBytes), reader);
      const before = storage.counts().spent;
      const observations = [];
      try {
        for (const [index, tag] of tags.entries()) {
          reader.beginRequest();
          claimMs = undefined;
          const started = performance.now();
          const header = timed(() => verifySnapshot(client, epoch));
          const expanded = timed(() => expand(client, originalPreToken, tag, epoch));
          const commitment = timed(() => startRedemption(client, expanded.value, tag, policy, epoch));
          const firstBytes = timed(() => firstCodec.encode(commitment.value.first));
          const decodedFirst = timed(() => firstCodec.decode(firstBytes.value));
          const begin = timed(() => verifier.begin(decodedFirst.value));
          const challengeBytes = timed(() => wire.redeemChallenge.encode(begin.value.nonce));
          const challenge = timed(() => wire.redeemChallenge.decode(challengeBytes.value));
          const response = timed(() => commitment.value.respond(challenge.value));
          const responseBytes = timed(() => wire.redeemResponse.encode(response.value));
          const decodedResponse = timed(() => wire.redeemResponse.decode(responseBytes.value));
          const finish = timed(() => begin.value.finish(decodedResponse.value));
          const totalMs = performance.now() - started;
          assert.ok(finish.value && claimMs !== undefined);
          const p = reader.phases();
          assert.equal(p.header_reads, index === 0 ? 1 : 0);
          assert.equal(p.entry_reads, 1);
          observations.push({
            index, tag: tag.toString('hex'), accepted: true, cold_epoch: index === 0,
            total_ms: totalMs,
            client_ms: header.ms + expanded.ms + commitment.ms + challenge.ms + response.ms +
              firstBytes.ms + responseBytes.ms,
            header_sql_ms: p.header_sql_ms,
            header_decode_ms: p.header_decode_ms,
            epoch_proof_and_context_check_ms: header.ms - p.header_sql_ms - p.header_decode_ms,
            entry_sql_ms: p.entry_sql_ms, entry_decode_ms: p.entry_decode_ms,
            authorization_and_derivation_ms: expanded.ms - p.entry_sql_ms - p.entry_decode_ms,
            client_commitment_ms: commitment.ms,
            client_response_ms: response.ms,
            client_wire_ms: firstBytes.ms + challenge.ms + responseBytes.ms,
            verifier_and_server_wire_ms: decodedFirst.ms + begin.ms + challengeBytes.ms +
              decodedResponse.ms + finish.ms - claimMs,
            storage_claim_ms: claimMs,
            issuer_reissue_ms: 0, client_reissue_ms: 0, context_decode_and_verify_ms: 0,
            header_reads: p.header_reads, entry_reads: p.entry_reads, reissue_count: 0,
            header_payload_bytes: p.header_payload_bytes,
            authorization_value_bytes: p.entry_value_bytes,
            authorization_index_bytes: p.index_query_bytes,
            redemption_payload_bytes: firstBytes.value.length + challengeBytes.value.length + responseBytes.value.length,
            reissue_request_bytes: 0, reissue_reply_bytes: 0, new_context_payload_bytes: 0,
          });
        }
        assert.equal(storage.counts().spent - before, tags.length);
        assert.equal(observations.reduce((sum, sample) => sum + sample.header_reads, 0), 1);
        assert.equal(observations.reduce((sum, sample) => sum + sample.entry_reads, 0), tags.length);
        return { epoch, observations, retained_original_pre_token: true, storage_spent_delta: tags.length };
      } finally {
        reader.close();
      }
    },
    close() { verifierStore.close(); storage.close(); },
  };
}

function gvrfFixture(path) {
  const storage = createSqliteStore(path);
  const crs = setupBaselineParameters();
  const user = keygenBaselineUser();
  const initial = setupBaseline({ crs });
  const originalPreToken = acceptBaselinePreToken(initial.issuerPublic, user, initial.issuer.issue(user.publicKey));
  let epoch = 1;
  storage.setEpoch(epoch);

  return {
    run(tags) {
      epoch += 1;
      const policy = policyFor(...tags);
      const allowed = new Set(tags.map(tag => hashScalar('GVRF-Control/tag', tag)));
      // Issuer key creation and verifier installation are measured by the
      // control benchmark. This client benchmark begins at first access to an
      // already activated new context, before any client reissuance.
      const next = setupBaseline({ crs });
      const contextBytes = wire.publicContext.encode({ epoch, issuerPublic: next.issuerPublic });
      const verifierContext = wire.publicContext.decode(contextBytes);
      assert.equal(verifyBaselineIssuer(verifierContext.issuerPublic, { crs }), true);
      storage.setEpoch(epoch);
      storage.setPolicy(policy);
      const before = storage.counts().spent;
      let preToken = originalPreToken;
      let clientIssuer;
      const observations = [];
      for (const [index, tag] of tags.entries()) {
        let contextMs = 0;
        let clientReissueMs = 0;
        let issuerReissueMs = 0;
        let requestBytes = 0;
        let replyBytes = 0;
        const started = performance.now();
        if (index === 0) {
          const pinned = timed(() => {
            const context = wire.publicContext.decode(contextBytes);
            assert.equal(context.epoch, epoch);
            assert.equal(verifyBaselineIssuer(context.issuerPublic, { crs }), true);
            return context.issuerPublic;
          });
          clientIssuer = pinned.value;
          contextMs = pinned.ms;
          const request = timed(() => wire.baselineIssueRequest.encode(user.publicKey));
          const issue = timed(() => {
            const requestedKey = wire.baselineIssueRequest.decode(request.value);
            assert(requestedKey.every((point, coordinate) => point.equals(user.publicKey[coordinate])));
            return wire.baselineIssueResponse.encode(next.issuer.issue(requestedKey));
          });
          const accept = timed(() => acceptBaselinePreToken(
            clientIssuer, user, wire.baselineIssueResponse.decode(issue.value),
          ));
          preToken = accept.value;
          requestBytes = request.value.length;
          replyBytes = issue.value.length;
          issuerReissueMs = issue.ms;
          clientReissueMs = request.ms + accept.ms;
        }
        const expansion = timed(() => expandBaseline(clientIssuer, preToken, hashScalar('GVRF-Control/tag', tag)));
        const encoded = timed(() => wire.baselineRedeem.encode({
          x: hashScalar('GVRF-Control/tag', tag), token: expansion.value.token,
        }));
        const decoded = timed(() => wire.baselineRedeem.decode(encoded.value));
        const verify = timed(() => {
          assert.equal(allowed.has(decoded.value.x), true);
          assert.equal(verifyBaselineToken(verifierContext.issuerPublic, decoded.value.x, decoded.value.token), true);
        });
        const claim = timed(() => storage.claim({
          epoch, policy, tag, serial: decoded.value.token.serial,
        }));
        const totalMs = performance.now() - started;
        assert.equal(claim.value, 'accepted');
        assert.notEqual(preToken, originalPreToken);
        observations.push({
          index, tag: tag.toString('hex'), accepted: true, cold_epoch: index === 0,
          total_ms: totalMs,
          client_ms: contextMs + clientReissueMs + expansion.ms + encoded.ms,
          header_sql_ms: 0, header_decode_ms: 0, epoch_proof_and_context_check_ms: 0,
          entry_sql_ms: 0, entry_decode_ms: 0,
          authorization_and_derivation_ms: expansion.ms,
          client_commitment_ms: 0, client_response_ms: 0, client_wire_ms: encoded.ms,
          verifier_and_server_wire_ms: decoded.ms + verify.ms,
          storage_claim_ms: claim.ms,
          issuer_reissue_ms: issuerReissueMs, client_reissue_ms: clientReissueMs,
          context_decode_and_verify_ms: contextMs,
          header_reads: 0, entry_reads: 0, reissue_count: Number(index === 0),
          header_payload_bytes: 0, authorization_value_bytes: 0, authorization_index_bytes: 0,
          redemption_payload_bytes: encoded.value.length,
          reissue_request_bytes: requestBytes, reissue_reply_bytes: replyBytes,
          new_context_payload_bytes: index === 0 ? contextBytes.length : 0,
        });
      }
      assert.equal(storage.counts().spent - before, tags.length);
      assert.equal(observations.reduce((sum, sample) => sum + sample.reissue_count, 0), 1);
      return { epoch, observations, retained_original_pre_token: false, retained_user_key: true, storage_spent_delta: tags.length };
    },
    close() { storage.close(); },
  };
}

function summarizeTrial(trial) {
  return counts.map(count => {
    const observations = trial.observations.slice(0, count);
    const sums = Object.fromEntries(Object.keys(observations[0])
      .filter(key => key.endsWith('_ms') || key.endsWith('_bytes') || key.endsWith('_reads') || key === 'reissue_count')
      .map(key => [key, observations.reduce((sum, sample) => sum + sample[key], 0)]));
    return {
      count, first_total_ms: observations[0].total_ms, first_client_ms: observations[0].client_ms,
      subsequent_total_ms: observations.length > 1 ? distribution(observations.slice(1).map(sample => sample.total_ms)) : null,
      subsequent_client_ms: observations.length > 1 ? distribution(observations.slice(1).map(sample => sample.client_ms)) : null,
      cumulative_total_ms: sums.total_ms, amortized_total_ms: sums.total_ms / count,
      cumulative_client_ms: sums.client_ms, amortized_client_ms: sums.client_ms / count,
      totals: sums,
    };
  });
}

const folder = mkdtempSync(join(tmpdir(), 'da2one-client-epoch-'));
const paths = Object.fromEntries(names.map(name => [name, join(folder, name + '.sqlite')]));
const fixtures = {};
const trials = [];
try {
  for (const name of names) {
    fixtures[name] = name === 'gvrf' ? gvrfFixture(paths[name]) : boardFixture(paths[name], name === 'epoch_signature');
  }
  for (const name of names) {
    fixtures[name].run(Array.from({ length: warmupRequests }, (_, index) => Buffer.from('warmup/' + index)));
    process.stderr.write(name + ' runtime warmup completed in an excluded epoch\n');
  }
  for (let run = 0; run < runs; run += 1) {
    const order = names.map((_, offset) => names[(run + offset) % names.length]);
    const tags = Array.from({ length: requests }, (_, index) => Buffer.from('epoch/' + run + '/tag/' + index));
    const schemes = {};
    for (const name of order) {
      const trial = fixtures[name].run(tags);
      schemes[name] = { ...trial, prefixes: summarizeTrial(trial) };
      process.stderr.write(name + ' cold epoch ' + (run + 1) + '/' + runs + ' completed\n');
    }
    trials.push({ run: run + 1, order, schemes });
  }
} finally {
  for (const fixture of Object.values(fixtures)) fixture.close();
  for (const path of Object.values(paths)) for (const suffix of ['', '-wal', '-shm']) rmSync(path + suffix, { force: true });
  rmdirSync(folder);
}

const report = {
  benchmark: 'cold-epoch-client-complete-redemption',
  backend: BACKEND, usable_for_performance: BACKEND === 'bls12-381',
  environment: {
    node: process.version, platform: process.platform, release: release(), arch: process.arch,
    cpu: cpus()[0]?.model ?? 'unknown',
    pairing_backend: PAIRING_BACKEND, vector_miller: VECTOR_MILLER_ENABLED,
    point_wasm: POINT_WASM_ENABLED, epoch_wasm: EPOCH_WASM_ENABLED,
    proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED, pbb_update_window: PBB_UPDATE_WINDOW,
    timestamp_utc: new Date().toISOString(),
  },
    command: ['node', 'bench-client-epoch.mjs', ...process.argv.slice(2)],
  config: { runs_per_scheme: runs, prefix_counts: counts, requests_per_epoch: requests, registered_users: 1, runtime_warmup_requests: warmupRequests },
  scope: {
    request: 'One retained user makes sequential redemptions with distinct policy-approved tags in a newly activated epoch.',
    cold: 'An independent client SQLite connection and public deployment have no cached epoch header or proof. Runtime warmup occurs in a separate excluded epoch. Long-term client key, pre-token and pinned issuer setup precede the epoch.',
    board: 'Client SQL and canonical header/entry decoding are measured through an independent read-only connection over the same SQLite schema. Header proof is checked once per client epoch; each Expand reads and validates its own authorization entry.',
    expansion: 'authorization_and_derivation_ms includes original pre-token validation, authorization entry verification, randomization and token derivation. SQL entry fetch and decode are removed from this nested phase. The unchanged core Expand API exposes these cryptographic operations together.',
    gvrf: 'First access includes independently decoding and verifying the new issuer context against the pinned CRS, the authenticated-key-matched reissue request, issuer signing/serialization, client acceptance, token derivation and redemption. Later accesses reuse the accepted new pre-token.',
    deployment: 'New epoch publication, issuer key creation and verifier installation occur before client request timing and are reported by control benchmarks. Every public deployment verifies its own decoded issuer context.',
    totals: 'total_ms is synchronous local wall-clock request-to-accept latency, including issuer work when reissuing, verifier validation, canonical message round-trips and SQLite WAL synchronous=FULL claim. client_ms sums only operations performed by the client, including local SQL reads for bulletin-board retrieval.',
    network: 'No sockets, RTT, TLS, server queueing or acceptance-receipt framing. SQL reads model a local bulletin-board replica. Byte counts are canonical logical payloads, with lookup indexes and header responses explicit.',
    prefixes: `Counts ${counts.join(',')} are nested prefixes of each same measured epoch. Raw timings are retained. Mean per-redemption cost is cumulative time divided by prefix count.`,
  },
  trials,
  summary: Object.fromEntries(names.map(name => [name, counts.map((count, position) => {
    const prefixes = trials.map(trial => trial.schemes[name].prefixes[position]);
    const keys = ['first_total_ms', 'first_client_ms', 'cumulative_total_ms', 'amortized_total_ms', 'cumulative_client_ms', 'amortized_client_ms'];
    return { count, ...Object.fromEntries(keys.map(key => [key, distribution(prefixes.map(prefix => prefix[key]))])) };
  })])),
};
const serialized = JSON.stringify(report, null, 2) + '\n';
if (args.output) writeFileSync(args.output, serialized);
else process.stdout.write(serialized);
