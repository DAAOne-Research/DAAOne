import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { availableParallelism, cpus, release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { parseArgs } from 'node:util';

import { keygenBaselineUser } from './baseline.mjs';
import {
  BACKEND, G1, G2, PAIRING_BACKEND, POINT_WASM_ENABLED, VECTOR_MILLER_ENABLED,
} from './crypto.mjs';
import { EPOCH_WASM_ENABLED, RECONSTRUCT_BATCH_ENABLED } from './epoch-wasm.mjs';
import { createGvrfControlBaseline } from './gvrf-control-baseline.mjs';
import {
  PBB_UPDATE_WINDOW, acceptPreToken, createPublicDeployment, createVerifier, expand, keygenUser, policyFor,
  setup, startRedemption, verifySnapshot,
} from './protocol.mjs';
import { createSqliteStore } from './storage.mjs';
import { wire } from './wire.mjs';

const { values: options } = parseArgs({
  options: {
    registered: { type: 'string', default: '10,100' },
    changes: { type: 'string' },
    eligible: { type: 'string' },
    schemes: { type: 'string', default: 'da2one,epoch_signature,gvrf_key_rotation_reissue' },
    verifiers: { type: 'string', default: '2' },
    runs: { type: 'string', default: '3' },
    'reuse-registered': { type: 'boolean' },
    output: { type: 'string' },
    'allow-algebra-test': { type: 'boolean' },
  },
});

function positiveInteger(value) {
  assert.match(value, /^[1-9][0-9]*$/);
  const integer = Number(value);
  assert.ok(Number.isSafeInteger(integer));
  return integer;
}

const registeredSizes = [...new Set(options.registered.split(',').map(positiveInteger))];
const supportedSchemes = ['da2one', 'epoch_signature', 'gvrf_key_rotation_reissue'];
const schemes = [...new Set(options.schemes.split(','))];
assert.ok(schemes.every((scheme) => supportedSchemes.includes(scheme)), `Choose schemes from ${supportedSchemes.join(', ')}`);
const verifierCount = positiveInteger(options.verifiers);
const runs = positiveInteger(options.runs);
const reuseRegistered = Boolean(options['reuse-registered']);
const changes = options.changes ?? '1,10%';
const eligibleCounts = options.eligible === undefined ? null : [...new Set(
  options.eligible.split(',').map((value) => value === '0' ? 0 : positiveInteger(value)),
)].sort((a, b) => a - b);
if (eligibleCounts) {
  assert.equal(options.changes, undefined, '--eligible and --changes are separate experiments');
  assert.ok(!reuseRegistered, '--eligible already reuses one roster per scheme');
  assert.ok(eligibleCounts.at(-1) <= Math.min(...registeredSizes), 'eligible count must fit each registry');
}
const changeSizes = changes.split(',').map((value) => {
  if (!value.endsWith('%')) return { count: positiveInteger(value) };
  const percent = positiveInteger(value.slice(0, -1));
  assert.ok(percent < 100, 'a control trial needs an unaffected user');
  return { percent };
});
assert.ok(BACKEND !== 'algebra-test' || options['allow-algebra-test'],
  'Use real BLS12-381 for measurements; --allow-algebra-test permits a correctness smoke test.');

const changeProbeSets = Array.from({ length: reuseRegistered ? runs : 1 }, (_, run) => {
  const suffix = reuseRegistered ? `-${run}` : '';
  return {
    perVerifier: Array.from({ length: verifierCount }, (_, index) => ({
      stale: Buffer.from(`stale-${index}${suffix}`),
      pause: Buffer.from(`pause-${index}${suffix}`),
      restore: Buffer.from(`restore-${index}${suffix}`),
    })),
    spentTag: Buffer.from(`already-spent${suffix}`),
    retainedRestoreTag: Buffer.from(`retained-restore${suffix}`),
  };
});
const sweepTags = eligibleCounts ? Array.from({ length: runs * eligibleCounts.length }, (_, sample) =>
  Array.from({ length: verifierCount }, (_, verifier) => Buffer.from(`sweep-${sample}-${verifier}`))) : [];
const tags = [...changeProbeSets.flatMap(({ perVerifier, spentTag, retainedRestoreTag }) => [
  spentTag, retainedRestoreTag, ...perVerifier.flatMap(({ stale, pause, restore }) => [stale, pause, restore]),
]), ...sweepTags.flat()];
const policy = policyFor(...tags);

function timed(operation) {
  const start = performance.now();
  const value = operation();
  return { value, ms: performance.now() - start };
}

function roundTrip(codec, value) {
  return codec.decode(codec.encode(value));
}

function firstRedemption(fixture, user, tag, transitionStarted, updateReturned, administratorMs = 0, retained = true) {
  const started = performance.now();
  const prepared = timed(() => fixture.prepare(fixture.preToken(user), tag));
  const redeemed = timed(() => fixture.redeem(0, prepared.value));
  const accepted = performance.now();
  assert.equal(redeemed.value, true, 'the first eligible redemption was rejected');
  return {
    retained,
    since_transition_start_ms: accepted - transitionStarted - administratorMs,
    since_update_returned_ms: accepted - updateReturned,
    redemption_elapsed_ms: accepted - started,
    client_prepare_ms: prepared.ms,
    protocol_redemption_ms: redeemed.ms,
  };
}

function issuerVerifierPreparedMs(update) {
  return update.timing_ms.all_verifiers_proof_checked_since_start ?? update.elapsed_ms;
}

function bulletinBoardFixture(path, registered, signedAuthorization) {
  const sqlite = createSqliteStore(path, { signedAuthorization });
  let storagePublishMs;
  const storage = {
    ...sqlite,
    publish(snapshot) {
      const write = timed(() => sqlite.publish(snapshot));
      storagePublishMs = write.ms;
      return write.value;
    },
  };
  const readerStores = [];
  try {
    const deployment = setup({ storage, signedAuthorization });
    const { issuer, issuerPublic, openerPublic, authorizationCrs, openingCrs } = deployment;
    const publicContext = { issuerPublic, openerPublic, authorizationCrs, openingCrs };
    if (signedAuthorization) publicContext.epochAuthorizationKey = deployment.epochAuthorizationKey;
    const contextBytes = wire.publicContext.encode(publicContext);
    const redeemFirst = signedAuthorization ? wire.signedRedeemFirst : wire.redeemFirst;
    const epochHeader = signedAuthorization ? wire.signedEpochHeader : wire.epochHeader;
    const boardEntry = signedAuthorization ? wire.signedBoardEntry : wire.boardEntry;
    const update = signedAuthorization ? [G1, G1, G2] : G1;
    const entryBytes = boardEntry.encode({ index: Buffer.alloc(32), update }).length;
    const newReader = () => {
      const readerStore = createSqliteStore(path, { signedAuthorization });
      readerStores.push(readerStore);
      return createPublicDeployment(wire.publicContext.decode(contextBytes), readerStore);
    };
    const readers = Array.from({ length: verifierCount }, newReader);
    const verifiers = readers.map(createVerifier);
    // Like an independent client, this reader pins the public context at setup
    // and first discovers a new epoch header while expanding a token.
    const client = newReader();
    let epoch = 2;
    issuer.advanceEpoch(1);
    issuer.publishPolicy(policy);
    const users = Array.from({ length: registered }, keygenUser);
    const preTokens = users.map((user) => acceptPreToken(issuerPublic, user, issuer.issue(user.publicKey, user.proof)));
    issuer.advanceEpoch(epoch);
    issuer.publishAuth();
    readers.forEach((reader) => verifySnapshot(reader, epoch));

    return {
      preToken: (index) => preTokens[index],
      prepare(preToken, tag) {
        return startRedemption(client, expand(client, preToken, tag, epoch), tag, policy, epoch);
      },
      redeem(index, prepared) {
        const server = verifiers[index].begin(roundTrip(redeemFirst, prepared.first));
        const response = prepared.respond(roundTrip(wire.redeemChallenge, server.nonce));
        assert.ok(response, 'client did not answer the fresh challenge');
        return Boolean(server.finish(roundTrip(wire.redeemResponse, response)));
      },
      transition(indices, authorized) {
        const start = performance.now();
        epoch += 1;
        const control = timed(() => {
          for (const index of indices) issuer.control(users[index].publicKey, authorized ? epoch : Infinity);
        });
        const advance = timed(() => issuer.advanceEpoch(epoch));
        const publish = timed(() => issuer.publishAuth());
        const newVerifierHeaders = timed(() => readers.map((reader) => timed(() => verifySnapshot(reader, epoch)).ms));
        const elapsed = performance.now() - start;
        const snapshot = publish.value;
        const header = epochHeader.encode(snapshot).length;
        const entries = snapshot.entries.size * entryBytes;
        return {
          elapsed_ms: elapsed,
          counts: {
            eligible: snapshot.entries.size,
            clients_contacting_issuer: 0,
            invalidated_pre_tokens: 0,
          },
          timing_ms: {
            administrator: control.ms,
            advance_epoch: advance.ms,
            publish_and_read_back: publish.ms,
            publish_sqlite: storagePublishMs,
            verifier_install: newVerifierHeaders.ms,
            each_verifier_read_and_verify: newVerifierHeaders.value,
          },
          bytes: {
            pbbHeader: header,
            pbbEntries: entries,
            pbbSnapshot: header + entries,
            eachPbbEntry: entryBytes,
            verifierHeaderReads: header * verifierCount,
          },
        };
      },
      close() {
        for (const reader of readerStores) reader.close();
        storage.close();
      },
    };
  } catch (error) {
    for (const reader of readerStores) reader.close();
    storage.close();
    throw error;
  }
}

function gvrfFixture(path, registered) {
  const storage = createSqliteStore(path);
  try {
    const baseline = createGvrfControlBaseline({
      users: Array.from({ length: registered }, keygenBaselineUser), tags, verifierCount, storage,
    });
    return {
      preToken: (index) => baseline.preToken(index),
      prepare: (preToken, tag) => ({ tag, token: baseline.expand(preToken, tag) }),
      redeem: (index, { tag, token }) => baseline.redeem(index, tag, token),
      transition: (indices, authorized) => baseline.rotate(indices.map((index) => [index, authorized])),
      close: () => storage.close(),
    };
  } catch (error) {
    storage.close();
    throw error;
  }
}

function expectRejected(scheme, fixture, verifier, prepared, reason) {
  if (scheme === 'gvrf_key_rotation_reissue') assert.equal(fixture.redeem(verifier, prepared), false);
  else assert.throws(() => fixture.redeem(verifier, prepared), reason);
}

function createFixture(scheme, path, registered) {
  return scheme === 'gvrf_key_rotation_reissue'
    ? gvrfFixture(path, registered)
    : bulletinBoardFixture(path, registered, scheme === 'epoch_signature');
}

function schemeOrder(start) {
  const first = start % schemes.length;
  return [...schemes.slice(first), ...schemes.slice(0, first)];
}

function openControlTrial(scheme, registered) {
  const directory = mkdtempSync(join(tmpdir(), 'da2one-control-'));
  const path = join(directory, 'control.sqlite');
  let fixture;
  function close() {
    fixture?.close();
    for (const suffix of ['', '-wal', '-shm']) rmSync(path + suffix, { force: true });
    rmdirSync(directory);
  }
  try {
    const setupMeasurement = timed(() => createFixture(scheme, path, registered));
    fixture = setupMeasurement.value;
    return { fixture, setup_ms: setupMeasurement.ms, close };
  } catch (error) {
    close();
    throw error;
  }
}

function runControlTrial(scheme, registered, changed, fixture, setupMs, probeSet) {
  const rotatesKeys = scheme === 'gvrf_key_rotation_reissue';
  const { perVerifier, spentTag, retainedRestoreTag } = probeSet;
  const targets = Array.from({ length: changed }, (_, index) => index);
  const alice = targets[0];
  const bob = changed;
  const aliceOriginal = fixture.preToken(alice);
  const bobOriginal = fixture.preToken(bob);
  assert.equal(fixture.redeem(0, fixture.prepare(aliceOriginal, spentTag)), true);
  const oldAttempts = perVerifier.map(({ stale }) => fixture.prepare(aliceOriginal, stale));

  const suspendStarted = performance.now();
  const suspendUpdate = fixture.transition(targets, false);
  const suspendReturned = performance.now();
  const firstAfterSuspend = firstRedemption(fixture, bob, perVerifier[0].pause, suspendStarted, suspendReturned);
  assert.equal(suspendUpdate.counts.eligible, registered - changed);
  if (rotatesKeys) {
    for (const index of targets) assert.equal(fixture.preToken(index), null);
    assert.throws(() => fixture.prepare(bobOriginal, spentTag), /Invalid GVRF pre-token for this group/);
  } else {
    assert.throws(() => fixture.prepare(aliceOriginal, spentTag), /no valid authorization update/);
  }
  perVerifier.forEach(({ pause }, index) => {
    expectRejected(scheme, fixture, index, oldAttempts[index], /stale epoch or policy/);
    if (index > 0) assert.equal(fixture.redeem(index, fixture.prepare(fixture.preToken(bob), pause)), true);
  });
  const suspendChecked = performance.now();

  const restoreStarted = performance.now();
  const restoreUpdate = fixture.transition(targets, true);
  const restoreReturned = performance.now();
  const firstAfterRestore = firstRedemption(fixture, bob, retainedRestoreTag, restoreStarted, restoreReturned);
  assert.equal(restoreUpdate.counts.eligible, registered);
  for (const index of targets) assert.ok(fixture.preToken(index));
  if (rotatesKeys) assert.notEqual(fixture.preToken(alice), aliceOriginal);
  else assert.equal(fixture.preToken(alice), aliceOriginal);
  perVerifier.forEach(({ restore: tag }, index) => {
    assert.equal(fixture.redeem(index, fixture.prepare(fixture.preToken(alice), tag)), true);
  });
  expectRejected(scheme, fixture, 0, fixture.prepare(fixture.preToken(alice), spentTag), /tag already spent/);
  const restoreChecked = performance.now();

  return {
    setup_ms: setupMs,
    suspend: {
      update: suspendUpdate,
      issuer_verifiers_prepared_ms: issuerVerifierPreparedMs(suspendUpdate),
      first_eligible_redemption: firstAfterSuspend,
      probe_ms: suspendChecked - suspendReturned,
      to_checked_effect_ms: suspendChecked - suspendStarted,
    },
    restore: {
      update: restoreUpdate,
      issuer_verifiers_prepared_ms: issuerVerifierPreparedMs(restoreUpdate),
      first_eligible_redemption: firstAfterRestore,
      probe_ms: restoreChecked - restoreReturned,
      to_checked_effect_ms: restoreChecked - restoreStarted,
    },
    checks: { old_token_rejected: true, unaffected_user_accepted: true, restored_user_accepted: true, spent_stays_spent: true },
  };
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const lower = sorted[Math.floor((sorted.length - 1) / 2)];
  const upper = sorted[Math.floor(sorted.length / 2)];
  return { median: (lower + upper) / 2, min: sorted[0], max: sorted.at(-1), samples };
}

function summarizeTransition(results, direction) {
  const samples = results.map((result) => result[direction]);
  return {
    update_ready_ms: summarize(samples.map(({ update }) => update.elapsed_ms)),
    issuer_verifiers_prepared_ms: summarize(samples.map((sample) => sample.issuer_verifiers_prepared_ms)),
    first_eligible_redemption_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_transition_start_ms)),
    first_retained_redemption_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_transition_start_ms)),
    first_redemption_after_update_return_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_update_returned_ms)),
    checked_effect_ms: summarize(samples.map(({ to_checked_effect_ms }) => to_checked_effect_ms)),
    probe_ms: summarize(samples.map(({ probe_ms }) => probe_ms)),
  };
}

function runChangeCases(cases, registered) {
  const changedCounts = [...new Set(changeSizes.map(({ count, percent }) => count ?? Math.ceil(registered * percent / 100)))];
  assert.ok(changedCounts.every((count) => count < registered), 'each trial requires an unaffected user');
  for (const changed of changedCounts) {
    const samples = Object.fromEntries(schemes.map((scheme) => [scheme, []]));
    const retainedFixtures = new Map();
    try {
      for (let run = 0; run < runs; run += 1) {
        const probeSet = changeProbeSets[reuseRegistered ? run : 0];
        for (const scheme of schemeOrder(run + cases.length)) {
          const existing = retainedFixtures.get(scheme);
          const state = existing ?? openControlTrial(scheme, registered);
          if (reuseRegistered) retainedFixtures.set(scheme, state);
          try {
            const trial = runControlTrial(scheme, registered, changed, state.fixture, existing ? null : state.setup_ms, probeSet);
            samples[scheme].push(trial);
            process.stderr.write(`N=${registered} changes=${changed} ${scheme} ${run + 1}/${runs} completed\n`);
          } finally {
            if (!reuseRegistered) state.close();
          }
        }
      }
    } finally {
      for (const state of retainedFixtures.values()) state.close();
    }
    cases.push({
      registered,
      changed,
      schemes: Object.fromEntries(schemes.map((scheme) => [scheme, {
        suspend: summarizeTransition(samples[scheme], 'suspend'),
        restore: summarizeTransition(samples[scheme], 'restore'),
        samples: samples[scheme],
      }])),
    });
  }
  return cases;
}

function checkSweepUpdate(scheme, fixture, oldAttempts, currentTags, eligible, registered, update) {
  const rotatesKeys = scheme === 'gvrf_key_rotation_reissue';
  assert.equal(update.counts.eligible, eligible);
  assert.equal(update.counts.clients_contacting_issuer, rotatesKeys ? eligible : 0);
  if (eligible < registered) {
    const suspended = fixture.preToken(eligible);
    if (rotatesKeys) assert.equal(suspended, null);
    else assert.throws(() => fixture.prepare(suspended, currentTags[0]), /no valid authorization update/);
  }
  currentTags.forEach((tag, verifier) => {
    expectRejected(scheme, fixture, verifier, oldAttempts[verifier], /stale epoch or policy/);
    if (eligible > 0 && verifier > 0) assert.equal(fixture.redeem(verifier, fixture.prepare(fixture.preToken(0), tag)), true);
  });
  return {
    stale_rejected_at_all_verifiers: true,
    current_accepted_at_all_verifiers: eligible > 0 ? true : null,
    suspended_user_blocked: eligible < registered ? true : null,
  };
}

function runEligibleSweep(registered) {
  const directory = mkdtempSync(join(tmpdir(), 'da2one-eligible-'));
  const paths = new Map(schemes.map((scheme) => [scheme, join(directory, `${scheme}.sqlite`)]));
  const fixtures = new Map();
  const points = eligibleCounts.map((eligible) => ({
    eligible, samples: Object.fromEntries(schemes.map((scheme) => [scheme, []])),
  }));
  try {
    for (const [scheme, path] of paths) {
      const setup = timed(() => createFixture(scheme, path, registered));
      const fixture = setup.value;
      const state = { fixture, setup_ms: setup.ms };
      fixtures.set(scheme, state);
      state.oldAttempts = changeProbeSets[0].perVerifier.map(({ stale }) => fixture.prepare(fixture.preToken(0), stale));
      process.stderr.write(`N=${registered} ${scheme} roster initialized\n`);
    }

    let previous = registered;
    for (let run = 0; run < runs; run += 1) {
      const order = run % 2 === 0 ? points : [...points].reverse();
      for (const [index, point] of order.entries()) {
        const { eligible, samples } = point;
        const indices = Array.from({ length: Math.abs(eligible - previous) }, (_, offset) =>
          Math.min(eligible, previous) + offset);
        const currentTags = sweepTags[run * points.length + index];
        for (const scheme of schemeOrder(run + index)) {
          const { fixture, oldAttempts } = fixtures.get(scheme);
          const transitionStarted = performance.now();
          const update = fixture.transition(indices, eligible >= previous);
          const returned = performance.now();
          const administratorMs = update.timing_ms.administrator ?? update.timing_ms.authorization_change;
          const first = eligible > 0
            ? firstRedemption(fixture, 0, currentTags[0], transitionStarted, returned, administratorMs, previous > 0)
            : null;
          const probes = timed(() => checkSweepUpdate(scheme, fixture, oldAttempts, currentTags, eligible, registered, update));
          samples[scheme].push({
            from_eligible: previous,
            changed: indices.length,
            update_ready_ms: update.elapsed_ms - administratorMs,
            issuer_verifiers_prepared_ms: issuerVerifierPreparedMs(update) - administratorMs,
            first_eligible_redemption: first,
            update,
            probe_ms: probes.ms + (first?.since_update_returned_ms ?? 0),
            checks: probes.value,
          });
          process.stderr.write(`N=${registered} m=${eligible} ${scheme} ${run + 1}/${runs} completed\n`);
        }
        previous = eligible;
      }
    }

    return {
      setup_ms: Object.fromEntries([...fixtures].map(([scheme, state]) => [scheme, state.setup_ms])),
      cases: points.map(({ eligible, samples }) => ({
        registered,
        eligible,
        schemes: Object.fromEntries(schemes.map((scheme) => {
          const observations = samples[scheme];
          const first = observations.flatMap(({ first_eligible_redemption: attempt }) => attempt ? [attempt] : []);
          const retained = first.filter((attempt) => attempt.retained);
          return [scheme, {
            update_ready_ms: summarize(observations.map((sample) => sample.update_ready_ms)),
            issuer_verifiers_prepared_ms: summarize(observations.map((sample) => sample.issuer_verifiers_prepared_ms)),
            first_eligible_redemption_ms: first.length ? summarize(first.map((attempt) => attempt.since_transition_start_ms)) : null,
            first_retained_redemption_ms: retained.length ? summarize(retained.map((attempt) => attempt.since_transition_start_ms)) : null,
            first_redemption_after_update_return_ms: first.length ? summarize(first.map((attempt) => attempt.since_update_returned_ms)) : null,
            samples: observations,
          }];
        })),
      })),
    };
  } finally {
    for (const { fixture } of fixtures.values()) fixture.close();
    for (const path of paths.values()) {
      for (const suffix of ['', '-wal', '-shm']) rmSync(path + suffix, { force: true });
    }
    rmdirSync(directory);
  }
}

const sweeps = eligibleCounts ? registeredSizes.map(runEligibleSweep) : null;
const report = {
  benchmark: 'DA2One selective control, fixed-key epoch signatures, and GVRF issuer-key rotation',
  backend: BACKEND,
  usable_for_performance: BACKEND === 'bls12-381',
  environment: {
    node: process.version, platform: process.platform, arch: process.arch, release: release(),
    cpu: cpus()[0]?.model ?? 'unknown', logical_parallelism: availableParallelism(),
    bit_verification_backend: EPOCH_WASM_ENABLED ? 'mcl-wasm' : '@noble/curves',
    pairing_backend: PAIRING_BACKEND,
    vector_miller: VECTOR_MILLER_ENABLED,
    point_wasm: POINT_WASM_ENABLED,
    proof_reconstruction_batch: RECONSTRUCT_BATCH_ENABLED,
    pbb_update_window: PBB_UPDATE_WINDOW,
  },
  config: {
    schemes, runs_per_scheme: runs, verifier_contexts: verifierCount,
    ...(eligibleCounts ? { eligible_counts: eligibleCounts } : { changes, reuse_registered: reuseRegistered }),
  },
  command: ['node', 'bench-control.mjs', ...process.argv.slice(2)],
  scope: {
    setup: 'Registered users, independent verifier and PBB client contexts, shared local SQLite WAL with synchronous=FULL. Setup and initial issuance are outside the transitions.',
    update_ready: eligibleCounts
      ? 'Local wall-clock time from the prepared authorization list to availability of the update material and readiness of all verifier contexts. PBB variants publish one entry per eligible user; per-user retrieval and verification take place in Expand. GVRF activates after every eligible user locally accepts a reissued pre-token.'
      : 'Local wall-clock time from administrator action to updates and active context installed. The two PBB variants publish one entry per eligible user; GVRF reissues to every eligible user.',
    issuer_verifiers_prepared: 'PBB publication and verifier installation completed, or candidate GVRF issuer proof verified by every verifier before client reissues and activation.',
    first_eligible_redemption: 'On the same timing origin as update-ready, a designated eligible user immediately prepares and completes one local redemption at verifier 0 after update return, before correctness probes. The PBB client reads and verifies a previously unread epoch header during Expand. GVRF uses the reissued pre-token after activation. On an empty roster there is no eligible redemption; a transition out of zero has no retained eligible user. In the suspend/restore trial the first user stays eligible across both transitions.',
    epoch_signature: 'Independent fixed SPS-EQ authorization verification key pinned at setup. The signed variant uses an epoch-only header and checks a same-user authorization signature at redemption.',
    checked_effect: eligibleCounts
      ? 'Outside update-ready timing, every verifier rejects a previously prepared token and accepts a current token when an eligible user exists. When a suspended user exists, the first suspended user cannot obtain the material needed to prepare a new token.'
      : 'Local update plus serial protocol probes at every verifier. Suspension checks stale rejection and unaffected acceptance; restoration checks restored acceptance and fresh derivation of an already-spent tag.',
    timing: 'Independent verifier contexts are processed serially on one host. The next epoch boundary is immediate. External distribution, RTT and time waiting for a scheduled boundary are outside the benchmark.',
    bytes: 'Canonical protocol payloads; reports separate board publication, verifier header or issuer context copies, and individual reissuance messages where applicable.',
    order: eligibleCounts
      ? 'One roster per scheme and registry size. Each round visits the eligible counts in ascending or descending order, alternating by round. The starting scheme rotates by position and round.'
      : reuseRegistered
        ? 'One roster and SQLite history per scheme and case reused across rounds. Each round suspends and restores the same users and uses distinct tags. setup_ms is recorded on first use. The starting scheme rotates by case and run.'
        : 'Fresh fixtures for each trial; the starting scheme rotates by case and run.',
  },
  ...(sweeps ? { setup_ms_by_registered: Object.fromEntries(registeredSizes.map((n, i) => [n, sweeps[i].setup_ms])) } : {}),
  cases: sweeps ? sweeps.flatMap(({ cases }) => cases) : registeredSizes.reduce(runChangeCases, []),
};
const output = `${JSON.stringify(report, null, 2)}\n`;
if (options.output) writeFileSync(options.output, output);
else process.stdout.write(output);
