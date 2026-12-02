import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, renameSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { availableParallelism, cpus, release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { parseArgs } from 'node:util';

import { keygenBaselineUser } from './baseline.mjs';
import { BACKEND, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED, hashScalar } from './crypto.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import { createGvrfControlBaseline } from './gvrf-control-baseline.mjs';
import { createDemandClientPool } from './demand-client-pool.mjs';
import {
  PBB_UPDATE_WINDOW, acceptPreToken, createPublicDeployment, createVerifier, expand,
  keygenUser, policyFor, setup, startRedemption, verifySnapshot,
} from './protocol.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

const { values: options } = parseArgs({ options: {
  registered: { type: 'string', default: '1600' },
  active: { type: 'string', default: '0.01,0.1,1' },
  runs: { type: 'string', default: '3' },
  'policy-rounds': { type: 'string' },
  verifiers: { type: 'string', default: '2' },
  'client-workers': { type: 'string', default: '8' },
  output: { type: 'string' },
  'allow-algebra-test': { type: 'boolean', default: false },
} });
const positive = (s) => {
  assert.match(s, /^[1-9][0-9]*$/);
  const n = Number(s);
  assert(Number.isSafeInteger(n));
  return n;
};
const registered = positive(options.registered);
const runs = positive(options.runs);
const policyRounds = positive(options['policy-rounds'] ?? options.runs);
assert.ok(policyRounds >= runs, '--policy-rounds must cover every measured round');
const verifierCount = positive(options.verifiers);
const clientWorkers = positive(options['client-workers']);
const fractions = [...new Set(options.active.split(',').map(Number))];
assert(registered >= 2);
assert(fractions.every(x => Number.isFinite(x) && x > 0 && x <= 1));
assert(BACKEND === 'bls12-381' || options['allow-algebra-test']);
const names = ['da2one', 'epoch_signature', 'gvrf_on_demand'];
const oldTag = Buffer.from('demand/prepared-before-pause');
const visitTag = (trial) => Buffer.from('demand/eligible-first-visit-' + trial);
const spentTag = (trial) => Buffer.from('demand/alice-already-spent-' + trial);
const restoreTag = (trial) => Buffer.from('demand/alice-first-after-restoration-' + trial);
const warmTags = Array.from({ length: clientWorkers }, (_, i) => Buffer.from('demand/runtime-warmup-' + i));
const tags = [oldTag, ...warmTags, ...Array.from({ length: policyRounds * fractions.length }, (_, i) =>
  [visitTag(i), spentTag(i), restoreTag(i)]).flat()];
const policy = policyFor(...tags);

function timed(operation) {
  const started = performance.now();
  return { value: operation(), ms: performance.now() - started };
}
function distribution(values) {
  const a = [...values].sort((x, y) => x - y);
  const i = Math.floor(a.length / 2);
  return {
    samples: [...values], median: a.length % 2 ? a[i] : (a[i - 1] + a[i]) / 2,
    p50: a[Math.ceil(.5 * a.length) - 1], p95: a[Math.ceil(.95 * a.length) - 1],
    min: a[0], max: a.at(-1),
  };
}
function trip(codec, value) { return codec.decode(codec.encode(value)); }

function boardFixture(path, signed) {
  const storage = createSqliteStore(path, { signedAuthorization: signed });
  const deployment = setup({ storage, signedAuthorization: signed });
  const { issuer, issuerPublic, openerPublic, authorizationCrs, openingCrs } = deployment;
  const context = {
    issuerPublic, openerPublic, authorizationCrs, openingCrs,
    ...(signed ? { epochAuthorizationKey: deployment.epochAuthorizationKey } : {}),
  };
  const contextBytes = wire.publicContext.encode(context);
  const stores = Array.from({ length: verifierCount }, () => createSqliteStore(path, { signedAuthorization: signed }));
  const contexts = stores.map(store => createPublicDeployment(wire.publicContext.decode(contextBytes), store));
  const verifiers = contexts.map(createVerifier);
  // Long-term deployment authentication belongs to initial registration.
  // Distinct reader snapshots keep epoch validation private to each visitor.
  let activeReader;
  const client = createPublicDeployment(context, { read: epoch => activeReader.read(epoch) });
  const users = Array.from({ length: registered }, keygenUser);
  issuer.advanceEpoch(1);
  issuer.publishPolicy(policy);
  const preTokens = users.map(user =>
    acceptPreToken(issuerPublic, user, issuer.issue(user.publicKey, user.proof)));
  const userMessages = users.map((user, index) => ({
    userIndex: index, userKeyBytes: wire.value.encode(user.publicKey),
    secret: user.secret.toString(), signatureBytes: wire.issueResponse.encode(preTokens[index].signature),
  }));
  let epoch = 2;
  issuer.advanceEpoch(epoch);
  issuer.publishAuth();
  contexts.forEach(c => verifySnapshot(c, epoch));
  const firstCodec = signed ? wire.signedRedeemFirst : wire.redeemFirst;
  const headerCodec = signed ? wire.signedEpochHeader : wire.epochHeader;
  const entrySize = signed ? 224 : 80;
  let lastHeaderBytes = 0;
  let readerOpenMs = 0;
  const sessions = new Map();
  let nextSessionId = 1;

  function withReader(operation) {
    assert.equal(activeReader, undefined);
    const opened = timed(() => createSqliteStore(path, { signedAuthorization: signed }));
    activeReader = opened.value;
    readerOpenMs = opened.ms;
    try { return operation(); }
    finally { activeReader.close(); activeReader = undefined; }
  }
  function prepare(index, tag) {
    return withReader(() => startRedemption(client, expand(client, preTokens[index], tag, epoch), tag, policy, epoch));
  }
  function finish(index, prepared) {
    const firstBytes = firstCodec.encode(prepared.first);
    const session = verifiers[index].begin(firstCodec.decode(firstBytes));
    const challenge = wire.redeemChallenge.encode(session.nonce);
    const answer = prepared.respond(wire.redeemChallenge.decode(challenge));
    const response = wire.redeemResponse.encode(answer);
    const record = session.finish(wire.redeemResponse.decode(response));
    return { accepted: Boolean(record), redeem_payload_bytes: firstBytes.length + challenge.length + response.length };
  }
  return {
    poolInit: { scheme: signed ? 'epoch_signature' : 'da2one', path, contextBytes },
    clientTask(index, tag, verifier) {
      return { ...userMessages[index], epoch, tag, verifier, policy };
    },
    handleRpc(message, task) {
      assert.equal(message.userIndex, task.userIndex);
      assert.equal(message.verifier, task.verifier);
      if (message.operation === 'begin') {
        const pending = verifiers[task.verifier].begin(firstCodec.decode(message.payload));
        const sessionId = nextSessionId++;
        sessions.set(sessionId, pending);
        return { sessionId, payload: wire.redeemChallenge.encode(pending.nonce) };
      }
      assert.equal(message.operation, 'finish');
      const pending = sessions.get(message.sessionId);
      assert(pending, 'unknown redemption session');
      sessions.delete(message.sessionId);
      return Boolean(pending.finish(wire.redeemResponse.decode(message.payload)));
    },
    rpcReissues() { return 0; },
    original: index => preTokens[index],
    oldAttempt: index => prepare(index, oldTag),
    reject(attempt, verifier) {
      assert.throws(() => finish(verifier, attempt), /stale epoch or policy/);
    },
    pausedCannotAcquire() {
      assert.throws(() => prepare(0, oldTag), /no valid authorization update/);
    },
    transition(authorized) {
      const start = performance.now();
      epoch += 1;
      issuer.control(users[0].publicKey, authorized ? epoch : Infinity);
      issuer.advanceEpoch(epoch);
      const cutoff = performance.now() - start;
      const publication = timed(() => issuer.publishAuth());
      const installs = contexts.map(c => timed(() => verifySnapshot(c, epoch)).ms);
      const ready = performance.now() - start;
      const snapshot = publication.value;
      lastHeaderBytes = headerCodec.encode(snapshot).length;
      return {
        cutoff_since_start_ms: cutoff, elapsed_ms: ready,
        timing_ms: { publish_and_read_back: publication.ms, verifier_install: installs.reduce((a, b) => a + b, 0) },
        counts: { eligible: snapshot.entries.size, clients_contacting_issuer: 0, reissued: 0, invalidated_pre_tokens: 0 },
        bytes: {
          pbbHeader: lastHeaderBytes, pbbEntries: snapshot.entries.size * entrySize,
          verifierHeaderReads: lastHeaderBytes * verifierCount,
        },
      };
    },
    request(index, tag, verifier) {
      const started = performance.now();
      const prepared = timed(() => prepare(index, tag));
      const redeemed = timed(() => finish(verifier, prepared.value));
      assert(redeemed.value.accepted);
      return {
        accepted: true, elapsed_ms: performance.now() - started,
        client_prepare_ms: prepared.ms, redemption_ms: redeemed.ms,
        client_reader_open_ms: readerOpenMs,
        reissued: false, reissue_timing_ms: {},
        bytes: {
          issuer_context_to_client: 0, reissue_request: 0, reissue_reply: 0,
          pbb_header: lastHeaderBytes, pbb_entry: entrySize,
          redemption_payload: redeemed.value.redeem_payload_bytes,
        },
      };
    },
    spentCannotRedeem(tag) {
      const attempt = prepare(0, tag);
      assert.throws(() => finish(0, attempt), /tag already spent/);
    },
    close() {
      stores.forEach(s => s.close());
      storage.close();
    },
  };
}

function gvrfFixture(path) {
  const storage = createSqliteStore(path);
  const users = Array.from({ length: registered }, keygenBaselineUser);
  const baseline = createGvrfControlBaseline({
    users, tags,
    verifierCount, storage, reissueMode: 'on-demand', cutoffAtStart: true,
  });
  const userMessages = users.map((user, index) => ({
    userIndex: index, userKeyBytes: wire.value.encode(user.publicKey), secret: user.secret.toString(),
  }));
  let clientContext = baseline.publicContext();
  let rpcReissues = 0;
  return {
    poolInit: { scheme: 'gvrf', path, contextBytes: baseline.publicContext({ includeCrs: true }) },
    clientTask(index, tag, verifier) {
      return { ...userMessages[index], epoch: baseline.epoch, contextBytes: clientContext, tag, verifier, policy };
    },
    handleRpc(message, task) {
      assert.equal(message.userIndex, task.userIndex);
      assert.equal(message.verifier, task.verifier);
      if (message.operation === 'issue') {
        const response = baseline.issueFor(task.userIndex, message.payload);
        rpcReissues += 1;
        return response;
      }
      assert.equal(message.operation, 'redeem');
      const received = wire.baselineRedeem.decode(message.payload);
      assert.equal(received.x, hashScalar('GVRF-Control/tag', task.tag));
      return baseline.redeem(task.verifier, task.tag, received.token);
    },
    rpcReissues: () => rpcReissues,
    original: index => baseline.preToken(index),
    oldAttempt(index) { return baseline.expand(baseline.acquirePreToken(index).preToken, oldTag); },
    reject(token, verifier) { assert.equal(baseline.redeem(verifier, oldTag, token), false); },
    pausedCannotAcquire() { assert.throws(() => baseline.acquirePreToken(0), /suspended/); },
    transition(authorized) {
      const update = baseline.rotate([[0, authorized]]);
      rpcReissues = 0;
      clientContext = baseline.publicContext();
      return update;
    },
    request(index, tag, verifier) {
      const started = performance.now();
      const acquired = baseline.acquirePreToken(index);
      const prepared = timed(() => baseline.expand(acquired.preToken, tag));
      const redeemed = timed(() => baseline.redeem(verifier, tag, prepared.value));
      assert.equal(redeemed.value, true);
      return {
        accepted: true, elapsed_ms: performance.now() - started,
        client_prepare_ms: acquired.elapsed_ms + prepared.ms,
        redemption_ms: redeemed.ms, reissued: acquired.acquired,
        client_reader_open_ms: 0,
        reissue_timing_ms: acquired.timing_ms,
        bytes: {
          ...acquired.bytes, pbb_header: 0, pbb_entry: 0, redemption_payload: wire.baselineRedeem.encode({
            x: hashScalar('GVRF-Control/tag', tag), token: prepared.value,
          }).length,
        },
      };
    },
    spentCannotRedeem(tag) {
      const pre = baseline.acquirePreToken(0).preToken;
      assert.equal(baseline.redeem(0, tag, baseline.expand(pre, tag)), false);
    },
    close() { storage.close(); },
  };
}

function makeFixture(name, path) {
  return name === 'gvrf_on_demand' ? gvrfFixture(path) : boardFixture(path, name === 'epoch_signature');
}

const report = {
  benchmark: 'selective-control-on-demand-reissue',
  backend: BACKEND, usable_for_performance: BACKEND === 'bls12-381',
  command: ['node', 'bench-control-demand.mjs', ...process.argv.slice(2)],
  environment: {
    node: process.version, cpu: cpus()[0]?.model, platform: process.platform, release: release(),
    arch: process.arch, logical_parallelism: availableParallelism(),
    pairing_backend: PAIRING_BACKEND, vector_miller: VECTOR_MILLER_ENABLED,
    point_wasm: POINT_WASM_ENABLED, epoch_wasm: EPOCH_WASM_ENABLED,
    proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED, pbb_update_window: PBB_UPDATE_WINDOW,
  },
  config: { registered, eligible: registered - 1, active_fractions: fractions, runs,
    policy_tags: tags.length, verifier_contexts: verifierCount, client_workers: clientWorkers },
  scope: {
    topology: 'One host, independent client processes over Node IPC, one issuer event loop and two verifier contexts, SQLite WAL synchronous=FULL. No external network RTT.',
    arrivals: 'Every active client first request is offered at t=0, the pause-command boundary. A fixed-size pool dispatches queued users in index order after replacement material is ready. All schemes replay identical logical arrival times and user order.',
    latency: 'arrival_latency_ms includes context preparation, client-worker queueing, protocol IPC, client computations and server handling. service_ms measures each dispatched client request through acceptance, including IPC waits. Board client preparation includes opening its own SQLite connection, pragmas and schema checks. This is a bounded-client-process single-host burst, with no simulated WAN latency.',
    cutoff: 'Every scheme invalidates the previous epoch immediately after authorization edits and before new context construction. The cutoff offset is measured. New generation availability is reported separately.',
    setup: 'One roster per scheme is reused across rounds, with fresh epoch material and distinct tags for each trial. Registration and long-term key authentication are outside measured transitions. Initial GVRF issuance is eager; every subsequent rotation is on-demand.',
    restoration: 'Alice first successful fresh-tag redemption is measured before any restored-Alice correctness probe. Alice keeps her user secret. Historical spent tags remain rejected.',
    bytes: 'Canonical logical payloads. PBB client bytes are header and indexed entry representations, GVRF includes independent replacement-context delivery and issue request/reply. IP/TCP/TLS overhead is outside scope.',
  },
  trials: [],
};
function save() {
  if (!options.output) return;
  const staged = options.output + '.tmp';
  writeFileSync(staged, JSON.stringify(report, null, 2) + '\n');
  renameSync(staged, options.output);
}
const paths = ['bench-control-demand.mjs', 'demand-client-pool.mjs', 'demand-client-worker.mjs', 'gvrf-control-baseline.mjs', 'protocol.mjs', 'storage.mjs', 'baseline.mjs', 'wire.mjs', 'package-lock.json'];
report.source_sha256 = Object.fromEntries(paths.map(path => [
  path, createHash('sha256').update(readFileSync(new URL(path, import.meta.url))).digest('hex'),
]));

const directory = mkdtempSync(join(tmpdir(), 'da2one-demand-'));
const fixtures = new Map();
const pools = new Map();
try {
  for (let round = 0; round < runs; round += 1) {
    for (let point = 0; point < fractions.length; point += 1) {
      const fraction = fractions[point];
      const active = Math.ceil((registered - 1) * fraction);
      const trialId = round * fractions.length + point;
      const order = names.map((_, i) => names[(round + point + i) % names.length]);
      for (const name of order) {
        const path = join(directory, name + '.sqlite');
        let setupMs = null;
        if (!fixtures.has(name)) {
          const preparation = timed(() => makeFixture(name, path));
          setupMs = preparation.ms;
          fixtures.set(name, preparation.value);
          pools.set(name, await createDemandClientPool(clientWorkers, preparation.value.poolInit, preparation.value.handleRpc));
          await pools.get(name).run(clientWorkers,
            i => preparation.value.clientTask(i % (registered - 1) + 1, warmTags[i], i % verifierCount),
            performance.now(), () => {});
          process.stderr.write(name + ' roster initialized\n');
        }
          const fixture = fixtures.get(name);
          // A successful old-epoch spend by Alice, and unused old-epoch attempts.
          assert(fixture.request(0, spentTag(trialId), 0).accepted);
          const oldAlice = fixture.oldAttempt(0);
          const oldBob = fixture.oldAttempt(1);
          const originalAlice = fixture.original(0);
          const started = performance.now();
          const transition = fixture.transition(false);
          assert.equal(transition.counts.eligible, registered - 1);
          assert.equal(transition.counts.reissued, 0);
          const ready = performance.now() - started;
          const observations = await pools.get(name).run(active,
            i => fixture.clientTask(i + 1, visitTag(trialId), i % verifierCount), started,
            completed => process.stderr.write(name + ' run=' + (round + 1) + ' active=' + active + ' visitors=' + completed + '\n'));
          const byteTotals = {};
          let reissued = 0;
          for (const result of observations) {
            reissued += Number(result.reissued);
            for (const [key, bytes] of Object.entries(result.bytes)) byteTotals[key] = (byteTotals[key] ?? 0) + bytes;
          }
          // Correctness probes follow every measured normal request.
          for (let verifier = 0; verifier < verifierCount; verifier += 1) {
            fixture.reject(oldAlice, verifier);
            fixture.reject(oldBob, verifier);
          }
          fixture.pausedCannotAcquire();
          assert.equal(reissued, name === 'gvrf_on_demand' ? active : 0);
          assert.equal(fixture.rpcReissues(), reissued);
          const restoring = performance.now();
          const restoreUpdate = fixture.transition(true);
          const restoreReady = performance.now() - restoring;
          const alice = fixture.request(0, restoreTag(trialId), 0);
          const aliceCompleted = performance.now() - restoring;
          assert.equal(alice.reissued, name === 'gvrf_on_demand');
          assert.equal(fixture.original(0) === originalAlice, name !== 'gvrf_on_demand');
          fixture.spentCannotRedeem(spentTag(trialId));
          const trial = {
            run: round + 1, fraction, active_users: active, scheme: name, order,
            setup_ms: setupMs, transition,
            new_generation_ready_ms: ready,
            first_success_since_command_ms: Math.min(...observations.map(o => o.completion_ms)),
            last_success_since_command_ms: Math.max(...observations.map(o => o.completion_ms)),
            arrival_latency_ms: distribution(observations.map(o => o.arrival_latency_ms)),
            first_request_service_ms: distribution(observations.map(o => o.service_ms)),
            reissued, client_bytes: byteTotals, observations,
            restore_alice: {
              update: restoreUpdate, new_generation_ready_ms: restoreReady,
              first_success_since_command_ms: aliceCompleted, first_request: alice,
              original_pre_token_retained: fixture.original(0) === originalAlice,
            },
            checks: {
              all_active_requests_accepted: true, old_tokens_rejected_at_all_verifiers: true,
              suspended_alice_cannot_acquire: true, restored_alice_first_request_accepted: true,
              historical_spent_tag_rejected_after_restoration: true,
            },
          };
          report.trials.push(trial);
          save();
          process.stderr.write(name + ' run=' + (round + 1) + ' fraction=' + fraction + ' completed\n');
      }
    }
  }
} finally {
  for (const pool of pools.values()) await pool.close();
  for (const [name, fixture] of fixtures) {
    fixture.close();
    for (const suffix of ['', '-wal', '-shm']) rmSync(join(directory, name + '.sqlite') + suffix, { force: true });
  }
  rmdirSync(directory);
}
report.completed = true;
save();
if (!options.output) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
